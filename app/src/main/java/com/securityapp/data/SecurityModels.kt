package com.securityapp.data

enum class SecurityMode {
    STANDBY,
    ARMED,
}

enum class RiskLevel {
    LOW,
    MEDIUM,
    HIGH,
}

data class RemoteApiKeys(
    val malwareBazaar: String = "",
    val virusTotal: String = "",
)

data class LayerStatus(
    val name: String,
    val description: String,
    val isEnabled: Boolean,
)

data class SecurityAlert(
    val id: String,
    val title: String,
    val description: String,
    val riskLevel: RiskLevel,
    val timestamp: Long,
    val isResolved: Boolean = false,
)

data class PostureReport(
    val score: Int,
    val riskLevel: RiskLevel,
    val findings: List<String>,
    val checkedAt: Long,
)

data class ApkScanReport(
    val scannedCount: Int,
    val threatsFound: Int,
    val alerts: List<SecurityAlert>,
    val scannedAt: Long,
    val packageName: String? = null,
    val fileSha256: String? = null,
    val signingCertificateSha256: List<String> = emptyList(),
    val requestedPermissions: List<String> = emptyList(),
    val installerPackageName: String? = null,
    val initiatingPackageName: String? = null,
    val originatingPackageName: String? = null,
)

data class VaultItemMeta(
    val id: String,
    val originalName: String,
    val mimeType: String,
    val sizeBytes: Long,
    val encryptedAt: Long,
)