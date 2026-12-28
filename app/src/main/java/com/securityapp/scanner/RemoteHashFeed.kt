package com.securityapp.scanner

import com.securityapp.data.RemoteApiKeys
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

data class RemoteHashLookup(
    val isKnownThreat: Boolean,
    val sources: List<String>,
    val summary: String,
)

class RemoteHashFeed {
    private val cache = ConcurrentHashMap<String, RemoteHashLookup>()

    fun lookup(sha256: String, apiKeys: RemoteApiKeys): RemoteHashLookup {
        val normalizedHash = sha256.trim().lowercase()
        if (!SHA256_PATTERN.matches(normalizedHash)) {
            return RemoteHashLookup(false, emptyList(), "Invalid SHA-256 digest")
        }

        val bazaarKey = apiKeys.malwareBazaar.trim()
        val virusTotalKey = apiKeys.virusTotal.trim()
        if (bazaarKey.isEmpty() && virusTotalKey.isEmpty()) {
            return RemoteHashLookup(false, emptyList(), "No remote API key configured")
        }

        val cacheKey = "$normalizedHash:${keyFingerprint(bazaarKey, virusTotalKey)}"
        cache[cacheKey]?.let { return it }

        val sources = mutableListOf<String>()
        var knownThreat = false
        val messages = mutableListOf<String>()

        if (bazaarKey.isNotEmpty()) {
            runCatching { queryMalwareBazaar(normalizedHash, bazaarKey) }
                .onSuccess { found ->
                    if (found) {
                        knownThreat = true
                        sources += "MalwareBazaar"
                    }
                }
                .onFailure { messages += "MalwareBazaar lookup unavailable" }
        }

        if (virusTotalKey.isNotEmpty()) {
            runCatching { queryVirusTotal(normalizedHash, virusTotalKey) }
                .onSuccess { found ->
                    if (found) {
                        knownThreat = true
                        sources += "VirusTotal"
                    }
                }
                .onFailure { messages += "VirusTotal lookup unavailable" }
        }

        val result = RemoteHashLookup(
            isKnownThreat = knownThreat,
            sources = sources,
            summary = when {
                knownThreat -> "Hash reported by ${sources.joinToString()}"
                messages.isNotEmpty() -> messages.joinToString("; ")
                else -> "No threat report found"
            },
        )
        cache[cacheKey] = result
        return result
    }

    private fun queryMalwareBazaar(sha256: String, apiKey: String): Boolean {
        val encodedHash = URLEncoder.encode(sha256, Charsets.UTF_8.name())
        val connection = (URL(MALWARE_BAZAAR_URL).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
            doOutput = true
            setRequestProperty("Auth-Key", apiKey)
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        }
        return connection.useConnection {
            connection.outputStream.bufferedWriter(Charsets.UTF_8).use { writer ->
                writer.write("query=get_info&hash=$encodedHash")
            }
            if (connection.responseCode !in HTTP_OK_MIN..HTTP_OK_MAX) return@useConnection false
            val response = connection.inputStream.bufferedReader(Charsets.UTF_8).use(BufferedReader::readText)
            val json = JSONObject(response)
            json.optString("query_status") == "ok" && json.optJSONArray("data")?.length()?.let { it > 0 } == true
        }
    }

    private fun queryVirusTotal(sha256: String, apiKey: String): Boolean {
        val connection = (URL("$VIRUS_TOTAL_URL$sha256").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
            setRequestProperty("x-apikey", apiKey)
            setRequestProperty("Accept", "application/json")
        }
        return connection.useConnection {
            if (connection.responseCode !in HTTP_OK_MIN..HTTP_OK_MAX) return@useConnection false
            val response = connection.inputStream.bufferedReader(Charsets.UTF_8).use(BufferedReader::readText)
            val stats = JSONObject(response)
                .optJSONObject("data")
                ?.optJSONObject("attributes")
                ?.optJSONObject("last_analysis_stats")
            (stats?.optInt("malicious", 0) ?: 0) > 0
        }
    }

    private fun <T> HttpURLConnection.useConnection(block: () -> T): T = try {
        block()
    } finally {
        disconnect()
    }

    private fun keyFingerprint(malwareBazaar: String, virusTotal: String): String {
        val bytes = "$malwareBazaar\u0000$virusTotal".toByteArray(Charsets.UTF_8)
        return MessageDigest.getInstance("SHA-256").digest(bytes).take(8)
            .joinToString("") { "%02x".format(it) }
    }

    private companion object {
        const val MALWARE_BAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
        const val VIRUS_TOTAL_URL = "https://www.virustotal.com/api/v3/files/"
        const val TIMEOUT_MS = 8_000
        const val HTTP_OK_MIN = 200
        const val HTTP_OK_MAX = 299
        val SHA256_PATTERN = Regex("[a-f0-9]{64}")
    }
}