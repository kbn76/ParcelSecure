package com.securityapp.network

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.IBinder
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Socket
import java.util.Locale

const val LOCAL_FILTER_ACTION_STOP = "com.securityapp.network.action.STOP_LOCAL_FILTER"

class LocalFilterVpnService : VpnService() {
    @Volatile
    private var running = false

    @Volatile
    private var tunnel: ParcelFileDescriptor? = null

    @Volatile
    private var packetThread: Thread? = null

    private lateinit var blockedIpv4Addresses: Set<String>
    private lateinit var blockedDomains: Set<String>

    override fun onBind(intent: android.content.Intent?): IBinder? = super.onBind(intent)

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopFiltering()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (running) return START_STICKY

        return try {
            startAsForegroundService()
            blockedIpv4Addresses = loadBlockedIpv4Addresses()
                .filter { parseIpv4Address(it) != null }
                .toSet()
            blockedDomains = loadBlockedDomains()
                .mapNotNull(::normalizeDomain)
                .toSet()

            val newTunnel = establishLocalTunnel() ?: run {
                stopSelf(startId)
                return START_NOT_STICKY
            }
            tunnel = newTunnel
            running = true
            packetThread = Thread(::inspectPackets, "ParcelSecure-VpnFilter").apply {
                isDaemon = true
                start()
            }
            START_STICKY
        } catch (_: Exception) {
            stopFiltering()
            stopSelf(startId)
            START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        stopFiltering()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopFiltering()
        super.onDestroy()
    }

    fun protectSocket(socket: Socket): Boolean = super.protect(socket)

    fun protectSocket(socket: DatagramSocket): Boolean = super.protect(socket)

    private fun establishLocalTunnel(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("ParcelSecure local filter")
            .setMtu(VPN_MTU)
            .addAddress(VPN_ADDRESS, VPN_PREFIX_LENGTH)
            .addDnsServer(VPN_DNS_ADDRESS)
            .addRoute(VPN_SUBNET, VPN_SUBNET_PREFIX_LENGTH)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }

        blockedIpv4Addresses.forEach { address ->
            builder.addRoute(address, IPV4_HOST_PREFIX_LENGTH)
        }

        return builder.establish()
    }

    private fun startAsForegroundService() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    NOTIFICATION_CHANNEL_ID,
                    "Local network filter",
                    NotificationManager.IMPORTANCE_LOW,
                ),
            )
        }

        val notification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("ParcelSecure is filtering local traffic")
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun inspectPackets() {
        val activeTunnel = tunnel ?: return
        val input = FileInputStream(activeTunnel.fileDescriptor)
        val output = FileOutputStream(activeTunnel.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET_SIZE)

        try {
            while (running) {
                val packetLength = input.read(buffer)
                if (packetLength <= 0) continue
                inspectPacket(buffer.copyOf(packetLength), output)
            }
        } catch (_: IOException) {
            if (running) stopSelf()
        }
    }

    private fun inspectPacket(packet: ByteArray, output: FileOutputStream) {
        val ipv4 = parseIpv4Packet(packet) ?: return
        val destinationAddress = ipv4.destinationAddress.toIpv4String()
        if (ipv4.protocol == IP_PROTOCOL_TCP) {
            val tcp = parseTcpPacket(packet, ipv4) ?: return
            if (tcp.destinationPort == DNS_OVER_TLS_PORT) return
            if (tcp.destinationPort == HTTPS_PORT) {
                val sni = packet.copyOfRange(tcp.payloadOffset, tcp.payloadOffset + tcp.payloadLength)
                    .let(::parseClientHelloSni)
                if (sni != null && normalizeDomain(sni)?.let(::isBlockedDomain) == true) return
            }
            if (destinationAddress in blockedIpv4Addresses) return
            return
        }
        if (destinationAddress in blockedIpv4Addresses) return
        if (ipv4.protocol != IP_PROTOCOL_UDP) return

        val udp = parseUdpPacket(packet, ipv4) ?: return
        if (udp.destinationPort != DNS_PORT) return

        val dnsQuery = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
        val queryName = parseDnsQuestionName(dnsQuery) ?: return
        val normalizedName = normalizeDomain(queryName) ?: return

        // Private DNS over TLS (DoT) or HTTPS (DoH) does not use UDP port 53 and can bypass this filter.
        val dnsResponse = if (isBlockedDomain(normalizedName)) {
            buildNameErrorResponse(dnsQuery)
        } else {
            forwardDnsQuery(dnsQuery)
        } ?: return

        val responsePacket = buildIpv4UdpResponse(
            request = ipv4,
            sourcePort = udp.destinationPort,
            destinationPort = udp.sourcePort,
            payload = dnsResponse,
        )
        try {
            output.write(responsePacket)
        } catch (_: IOException) {
            stopSelf()
        }
    }

    private fun isBlockedDomain(domain: String): Boolean = blockedDomains.any { blocked ->
        domain == blocked || domain.endsWith(".$blocked")
    }

    private fun forwardDnsQuery(query: ByteArray): ByteArray? {
        val upstreamDns = findUpstreamDnsServer() ?: return null
        val socket = DatagramSocket()
        try {
            if (!protectSocket(socket)) return null
            socket.soTimeout = DNS_TIMEOUT_MS
            socket.connect(upstreamDns, DNS_PORT)
            socket.send(DatagramPacket(query, query.size))

            val responseBuffer = ByteArray(MAX_DNS_PACKET_SIZE)
            val response = DatagramPacket(responseBuffer, responseBuffer.size)
            socket.receive(response)
            return response.data.copyOfRange(response.offset, response.offset + response.length)
        } catch (_: IOException) {
            return null
        } finally {
            socket.close()
        }
    }

    private fun findUpstreamDnsServer(): Inet4Address? {
        val connectivityManager =
            getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        @Suppress("DEPRECATION")
        val candidates: List<Network> = connectivityManager.allNetworks.toList()

        for (network: Network in candidates) {
            val capabilities = connectivityManager.getNetworkCapabilities(network)
            if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) continue
            val dnsServer = connectivityManager.getLinkProperties(network)
                ?.dnsServers
                ?.firstOrNull { it is Inet4Address }
            if (dnsServer is Inet4Address) return dnsServer
        }
        return null
    }

    private fun parseIpv4Packet(packet: ByteArray): Ipv4Packet? {
        if (packet.size < IPV4_MIN_HEADER_SIZE) return null
        val version = packet[0].toInt().ushr(4) and 0x0f
        if (version != IPV4_VERSION) return null

        val headerLength = (packet[0].toInt() and 0x0f) * 4
        val totalLength = readUnsignedShort(packet, 2)
        if (headerLength < IPV4_MIN_HEADER_SIZE || totalLength < headerLength || totalLength > packet.size) {
            return null
        }

        return Ipv4Packet(
            totalLength = totalLength,
            headerLength = headerLength,
            protocol = packet[9].toInt() and 0xff,
            typeOfService = packet[1],
            sourceAddress = packet.copyOfRange(12, 16),
            destinationAddress = packet.copyOfRange(16, 20),
        )
    }

    private fun parseUdpPacket(packet: ByteArray, ipv4: Ipv4Packet): UdpPacket? {
        val offset = ipv4.headerLength
        if (ipv4.totalLength < offset + UDP_HEADER_SIZE) return null

        val sourcePort = readUnsignedShort(packet, offset)
        val destinationPort = readUnsignedShort(packet, offset + 2)
        val udpLength = readUnsignedShort(packet, offset + 4)
        if (udpLength < UDP_HEADER_SIZE || offset + udpLength > ipv4.totalLength) return null

        return UdpPacket(
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            payloadOffset = offset + UDP_HEADER_SIZE,
            payloadLength = udpLength - UDP_HEADER_SIZE,
        )
    }

    private fun parseTcpPacket(packet: ByteArray, ipv4: Ipv4Packet): TcpPacket? {
        val offset = ipv4.headerLength
        if (ipv4.totalLength < offset + TCP_MIN_HEADER_SIZE) return null
        val headerLength = ((packet[offset + TCP_DATA_OFFSET_INDEX].toInt() ushr TCP_DATA_OFFSET_SHIFT) and 0x0f) * 4
        if (headerLength < TCP_MIN_HEADER_SIZE || offset + headerLength > ipv4.totalLength) return null
        return TcpPacket(
            destinationPort = readUnsignedShort(packet, offset + TCP_DESTINATION_PORT_OFFSET),
            payloadOffset = offset + headerLength,
            payloadLength = ipv4.totalLength - offset - headerLength,
        )
    }

    private fun parseClientHelloSni(payload: ByteArray): String? {
        if (payload.size < TLS_RECORD_HEADER_SIZE + TLS_HANDSHAKE_HEADER_SIZE) return null
        if ((payload[0].toInt() and 0xff) != TLS_HANDSHAKE_RECORD_TYPE) return null
        if ((payload[1].toInt() and 0xff) != TLS_MAJOR_VERSION) return null

        val recordLength = readUnsignedShort(payload, TLS_RECORD_LENGTH_OFFSET)
        if (recordLength + TLS_RECORD_HEADER_SIZE > payload.size) return null
        val handshakeOffset = TLS_RECORD_HEADER_SIZE
        if ((payload[handshakeOffset].toInt() and 0xff) != TLS_CLIENT_HELLO_TYPE) return null
        val handshakeLength = ((payload[handshakeOffset + 1].toInt() and 0xff) shl 16) or
            ((payload[handshakeOffset + 2].toInt() and 0xff) shl 8) or
            (payload[handshakeOffset + 3].toInt() and 0xff)
        val handshakeEnd = handshakeOffset + TLS_HANDSHAKE_HEADER_SIZE + handshakeLength
        if (handshakeEnd > TLS_RECORD_HEADER_SIZE + recordLength) return null

        var offset = handshakeOffset + TLS_HANDSHAKE_HEADER_SIZE
        if (offset + TLS_CLIENT_VERSION_RANDOM_SIZE + 1 > handshakeEnd) return null
        offset += TLS_CLIENT_VERSION_RANDOM_SIZE
        offset += payload[offset].toInt() and 0xff
        if (offset + 2 > handshakeEnd) return null
        val cipherSuitesLength = readUnsignedShort(payload, offset)
        offset += 2 + cipherSuitesLength
        if (offset + 1 > handshakeEnd) return null
        val compressionMethodsLength = payload[offset++].toInt() and 0xff
        offset += compressionMethodsLength
        if (offset + 2 > handshakeEnd) return null
        val extensionsLength = readUnsignedShort(payload, offset)
        offset += 2
        val extensionsEnd = (offset + extensionsLength).coerceAtMost(handshakeEnd)

        while (offset + TLS_EXTENSION_HEADER_SIZE <= extensionsEnd) {
            val extensionType = readUnsignedShort(payload, offset)
            val extensionLength = readUnsignedShort(payload, offset + 2)
            val extensionData = offset + TLS_EXTENSION_HEADER_SIZE
            val extensionEnd = extensionData + extensionLength
            if (extensionEnd > extensionsEnd) return null
            if (extensionType == TLS_SERVER_NAME_EXTENSION && extensionLength >= TLS_SERVER_NAME_MIN_SIZE) {
                val namesEnd = extensionData + 2 + readUnsignedShort(payload, extensionData)
                var nameOffset = extensionData + 2
                while (nameOffset + TLS_SERVER_NAME_ENTRY_HEADER_SIZE <= minOf(namesEnd, extensionEnd)) {
                    val nameType = payload[nameOffset].toInt() and 0xff
                    val nameLength = readUnsignedShort(payload, nameOffset + 1)
                    nameOffset += TLS_SERVER_NAME_ENTRY_HEADER_SIZE
                    if (nameOffset + nameLength > minOf(namesEnd, extensionEnd)) return null
                    if (nameType == TLS_HOST_NAME_TYPE) {
                        return String(payload, nameOffset, nameLength, Charsets.US_ASCII)
                    }
                    nameOffset += nameLength
                }
                return null
            }
            offset = extensionEnd
        }
        return null
    }

    private fun parseDnsQuestionName(dnsPacket: ByteArray): String? {
        if (dnsPacket.size < DNS_HEADER_SIZE + 5 || readUnsignedShort(dnsPacket, 4) == 0) return null

        val labels = mutableListOf<String>()
        var offset = DNS_HEADER_SIZE
        while (offset < dnsPacket.size) {
            val labelLength = dnsPacket[offset++].toInt() and 0xff
            if (labelLength == 0) break
            if (labelLength and DNS_COMPRESSION_MASK != 0 || labelLength > MAX_DNS_LABEL_LENGTH) {
                return null
            }
            if (offset + labelLength > dnsPacket.size) return null
            labels += String(dnsPacket, offset, labelLength, Charsets.US_ASCII)
            offset += labelLength
        }

        if (labels.isEmpty() || offset + DNS_QUESTION_TRAILER_SIZE > dnsPacket.size) return null
        return labels.joinToString(".").lowercase(Locale.ROOT)
    }

    private fun buildNameErrorResponse(query: ByteArray): ByteArray? {
        if (parseDnsQuestionName(query) == null) return null
        var offset = DNS_HEADER_SIZE
        while (offset < query.size) {
            val length = query[offset++].toInt() and 0xff
            if (length == 0) break
            offset += length
        }
        val responseLength = offset + DNS_QUESTION_TRAILER_SIZE
        if (responseLength > query.size) return null

        val response = query.copyOf(responseLength)
        val queryFlags = readUnsignedShort(query, 2)
        val responseFlags = (queryFlags and DNS_PRESERVED_QUERY_FLAGS) or DNS_NXDOMAIN_RESPONSE_FLAGS
        writeUnsignedShort(response, 2, responseFlags)
        writeUnsignedShort(response, 6, 0)
        writeUnsignedShort(response, 8, 0)
        writeUnsignedShort(response, 10, 0)
        return response
    }

    private fun buildIpv4UdpResponse(
        request: Ipv4Packet,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val udpLength = UDP_HEADER_SIZE + payload.size
        val totalLength = IPV4_MIN_HEADER_SIZE + udpLength
        val response = ByteArray(totalLength)
        response[0] = IPV4_VERSION_AND_IHL.toByte()
        response[1] = request.typeOfService
        writeUnsignedShort(response, 2, totalLength)
        response[6] = IPV4_DONT_FRAGMENT_HIGH.toByte()
        response[8] = DEFAULT_TTL.toByte()
        response[9] = IP_PROTOCOL_UDP.toByte()
        request.destinationAddress.copyInto(response, 12)
        request.sourceAddress.copyInto(response, 16)
        writeUnsignedShort(response, IPV4_MIN_HEADER_SIZE, sourcePort)
        writeUnsignedShort(response, IPV4_MIN_HEADER_SIZE + 2, destinationPort)
        writeUnsignedShort(response, IPV4_MIN_HEADER_SIZE + 4, udpLength)
        payload.copyInto(response, IPV4_MIN_HEADER_SIZE + UDP_HEADER_SIZE)
        writeUnsignedShort(response, 10, ipv4HeaderChecksum(response))
        return response
    }

    private fun ipv4HeaderChecksum(packet: ByteArray): Int {
        var sum = 0
        for (offset in 0 until IPV4_MIN_HEADER_SIZE step 2) {
            sum += readUnsignedShort(packet, offset)
        }
        while (sum ushr 16 != 0) {
            sum = (sum and 0xffff) + (sum ushr 16)
        }
        return sum.inv() and 0xffff
    }

    private fun readUnsignedShort(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)

    private fun writeUnsignedShort(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value ushr 8).toByte()
        bytes[offset + 1] = value.toByte()
    }

    private fun ByteArray.toIpv4String(): String =
        joinToString(".") { (it.toInt() and 0xff).toString() }

    private fun normalizeDomain(domain: String): String? {
        val normalized = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (normalized.isEmpty() || normalized.length > MAX_DOMAIN_LENGTH) return null
        if (normalized.split('.').any { it.isEmpty() || it.length > MAX_DNS_LABEL_LENGTH }) return null
        return normalized
    }

    private fun parseIpv4Address(address: String): ByteArray? {
        val octets = address.split('.')
        if (octets.size != IPV4_OCTET_COUNT) return null
        val parsed = octets.map { octet ->
            if (octet.isEmpty() || octet.any { !it.isDigit() }) return null
            octet.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
        }
        return ByteArray(IPV4_OCTET_COUNT) { parsed[it].toByte() }
    }

    private fun loadBlockedIpv4Addresses(): Set<String> {
        // Load verified IPv4 entries from a local threat feed or maintained blocklist here.
        return PLACEHOLDER_BLOCKED_IPV4_ADDRESSES
    }

    private fun loadBlockedDomains(): Set<String> {
        // Load normalized domain entries from a local threat feed or maintained blocklist here.
        return LocalDomainBlocklist.domains
    }

    private fun stopFiltering() {
        running = false
        try {
            tunnel?.close()
        } catch (_: IOException) {
            // The TUN file descriptor may already be closed by the packet thread.
        }
        tunnel = null
        packetThread?.interrupt()
        packetThread = null
        stopForeground(Service.STOP_FOREGROUND_REMOVE)
    }

    private data class Ipv4Packet(
        val totalLength: Int,
        val headerLength: Int,
        val protocol: Int,
        val typeOfService: Byte,
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
    )

    private data class UdpPacket(
        val sourcePort: Int,
        val destinationPort: Int,
        val payloadOffset: Int,
        val payloadLength: Int,
    )

    private data class TcpPacket(
        val destinationPort: Int,
        val payloadOffset: Int,
        val payloadLength: Int,
    )

    private companion object {
        const val ACTION_STOP = LOCAL_FILTER_ACTION_STOP
        const val NOTIFICATION_CHANNEL_ID = "parcelsecure_local_filter"
        const val NOTIFICATION_ID = 4101
        const val VPN_MTU = 1500
        const val VPN_ADDRESS = "10.111.0.1"
        const val VPN_DNS_ADDRESS = "10.111.0.2"
        const val VPN_SUBNET = "10.111.0.0"
        const val VPN_PREFIX_LENGTH = 24
        const val VPN_SUBNET_PREFIX_LENGTH = 24
        const val IPV4_HOST_PREFIX_LENGTH = 32
        const val IPV4_VERSION = 4
        const val IPV4_VERSION_AND_IHL = 0x45
        const val IPV4_MIN_HEADER_SIZE = 20
        const val IPV4_DONT_FRAGMENT_HIGH = 0x40
        const val IPV4_OCTET_COUNT = 4
        const val IP_PROTOCOL_UDP = 17
        const val IP_PROTOCOL_TCP = 6
        const val UDP_HEADER_SIZE = 8
        const val DNS_PORT = 53
        const val DNS_OVER_TLS_PORT = 853
        const val HTTPS_PORT = 443
        const val TCP_MIN_HEADER_SIZE = 20
        const val TCP_DATA_OFFSET_INDEX = 12
        const val TCP_DATA_OFFSET_SHIFT = 4
        const val TCP_DESTINATION_PORT_OFFSET = 2
        const val DNS_HEADER_SIZE = 12
        const val DNS_QUESTION_TRAILER_SIZE = 4
        const val DNS_COMPRESSION_MASK = 0xc0
        const val DNS_PRESERVED_QUERY_FLAGS = 0x7900
        const val DNS_NXDOMAIN_RESPONSE_FLAGS = 0x8083
        const val MAX_DNS_LABEL_LENGTH = 63
        const val MAX_DOMAIN_LENGTH = 253
        const val MAX_PACKET_SIZE = 32 * 1024
        const val MAX_DNS_PACKET_SIZE = 4096
        const val DNS_TIMEOUT_MS = 2500
        const val DEFAULT_TTL = 64
        const val TLS_RECORD_HEADER_SIZE = 5
        const val TLS_HANDSHAKE_HEADER_SIZE = 4
        const val TLS_HANDSHAKE_RECORD_TYPE = 22
        const val TLS_MAJOR_VERSION = 3
        const val TLS_RECORD_LENGTH_OFFSET = 3
        const val TLS_CLIENT_HELLO_TYPE = 1
        const val TLS_CLIENT_VERSION_RANDOM_SIZE = 34
        const val TLS_EXTENSION_HEADER_SIZE = 4
        const val TLS_SERVER_NAME_EXTENSION = 0
        const val TLS_SERVER_NAME_MIN_SIZE = 5
        const val TLS_SERVER_NAME_ENTRY_HEADER_SIZE = 3
        const val TLS_HOST_NAME_TYPE = 0

        val PLACEHOLDER_BLOCKED_IPV4_ADDRESSES = setOf("203.0.113.10")
    }
}