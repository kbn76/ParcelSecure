package com.securityapp.network

import java.util.Locale

object LocalDomainBlocklist {
    val domains: Set<String> = setOf("malware.example.invalid")

    fun containsHost(host: String?): Boolean {
        val normalized = host?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT) ?: return false
        return domains.any { blocked -> normalized == blocked || normalized.endsWith(".$blocked") }
    }

    fun containsHostIn(text: String): Boolean {
        val candidates = HOST_CANDIDATE.findAll(text).map { it.groupValues[1] }
        return candidates.any(::containsHost)
    }

    private val HOST_CANDIDATE = Regex("(?:https?://)?([^\\s/:?#]+)", RegexOption.IGNORE_CASE)
}