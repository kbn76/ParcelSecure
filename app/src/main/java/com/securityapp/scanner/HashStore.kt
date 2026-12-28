package com.securityapp.scanner

import java.util.Locale

class HashStore(initialHashes: Iterable<String> = PLACEHOLDER_HASHES) {
    private val lock = Any()
    private val hashes = LinkedHashSet<String>()

    init {
        initialHashes.asSequence()
            .mapNotNull(::normalize)
            .take(MAX_HASHES)
            .forEach(hashes::add)
    }

    val size: Int
        get() = synchronized(lock) { hashes.size }

    fun contains(hash: String?): Boolean {
        val normalized = normalize(hash) ?: return false
        return synchronized(lock) { normalized in hashes }
    }

    fun add(hash: String): Boolean {
        val normalized = normalize(hash) ?: return false
        return synchronized(lock) {
            if (normalized in hashes) {
                true
            } else if (hashes.size >= MAX_HASHES) {
                false
            } else {
                hashes.add(normalized)
            }
        }
    }

    private fun normalize(hash: String?): String? {
        val normalized = hash?.trim()?.lowercase(Locale.ROOT) ?: return null
        if (normalized.length != SHA256_HEX_LENGTH) return null
        if (normalized.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
        return normalized
    }

    companion object {
        const val MAX_HASHES = 1_000
        private const val SHA256_HEX_LENGTH = 64

        // Replace these harmless format examples with verified threat-feed hashes.
        private val PLACEHOLDER_HASHES = listOf(
            "0".repeat(SHA256_HEX_LENGTH),
            "1".repeat(SHA256_HEX_LENGTH),
            "abcdef0123456789".repeat(4),
        )

        // Load real threat feeds or maintained hash lists here when available.
    }
}