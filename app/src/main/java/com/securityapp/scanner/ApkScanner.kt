package com.securityapp.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.securityapp.data.ApkScanReport
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.Locale

class ApkScanner(
    context: Context,
    private val hashStore: HashStore,
) {
    private val packageManager = context.packageManager

    @Throws(IOException::class)
    fun scanApk(apkFile: File): ApkScanReport {
        require(apkFile.isFile && apkFile.canRead()) { "APK file must exist and be readable" }

        val fileSha256 = sha256File(apkFile)
        val packageInfo = getPackageArchiveInfo(apkFile.absolutePath)
        if (packageInfo == null) {
            val alerts = mutableListOf<SecurityAlert>()
                addKnownHashAlert(alerts, fileSha256)
            alerts += SecurityAlert(
                id = "unreadable-apk:${apkFile.name}",
                title = "APK metadata unavailable",
                description = "Android could not read package metadata from this APK.",
                riskLevel = RiskLevel.MEDIUM,
                timestamp = System.currentTimeMillis(),
            )
            return ApkScanReport(
                scannedCount = 1,
                threatsFound = alerts.size,
                alerts = alerts,
                scannedAt = System.currentTimeMillis(),
                fileSha256 = fileSha256,
            )
        }

        packageInfo.applicationInfo?.let { appInfo ->
            appInfo.sourceDir = apkFile.absolutePath
            appInfo.publicSourceDir = apkFile.absolutePath
        }
        return buildReport(
            packageInfo = packageInfo,
            fileSha256 = fileSha256,
            installSource = null,
        )
    }

    @Throws(PackageManager.NameNotFoundException::class)
    fun scanInstalledPackage(packageName: String): ApkScanReport {
        require(packageName.isNotBlank()) { "Package name must not be blank" }

        val packageInfo = getInstalledPackageInfo(packageName)
        val sourceFile = packageInfo.applicationInfo?.sourceDir?.let(::File)
        val fileSha256 = sourceFile
            ?.takeIf { it.isFile && it.canRead() }
            ?.let { runCatching { sha256File(it) }.getOrNull() }

        return buildReport(
            packageInfo = packageInfo,
            fileSha256 = fileSha256,
            installSource = getInstallSource(packageName),
        )
    }

    private fun buildReport(
        packageInfo: PackageInfo,
        fileSha256: String?,
        installSource: InstallSource?,
    ): ApkScanReport {
        val now = System.currentTimeMillis()
        val appInfo = packageInfo.applicationInfo
        val packageName = packageInfo.packageName
        val requestedPermissions = packageInfo.requestedPermissions
            ?.filterNotNull()
            .orEmpty()
            .distinct()
        val signingCertificateDigests = signingCertificateDigests(packageInfo)
        val alerts = mutableListOf<SecurityAlert>()

            addKnownHashAlert(alerts, fileSha256, now)

        if (appInfo != null && isUtilityStyle(appInfo, packageName)) {
            requestedPermissions
                .filter { it in SENSITIVE_PERMISSIONS }
                .forEach { permission ->
                    alerts += SecurityAlert(
                        id = "permission:$packageName:$permission",
                        title = "Sensitive permission requested",
                        description = "A utility-style app requests ${permission.substringAfterLast('.')}.",
                        riskLevel = if (permission in HIGH_RISK_PERMISSIONS) {
                            RiskLevel.HIGH
                        } else {
                            RiskLevel.MEDIUM
                        },
                        timestamp = now,
                    )
                }
        }

        return ApkScanReport(
            scannedCount = 1,
            threatsFound = alerts.size,
            alerts = alerts,
            scannedAt = now,
            packageName = packageName,
            fileSha256 = fileSha256,
            signingCertificateSha256 = signingCertificateDigests,
            requestedPermissions = requestedPermissions,
            installerPackageName = installSource?.installerPackageName,
            initiatingPackageName = installSource?.initiatingPackageName,
            originatingPackageName = installSource?.originatingPackageName,
        )
    }

    private fun addKnownHashAlert(
        alerts: MutableList<SecurityAlert>,
        fileSha256: String?,
        timestamp: Long = System.currentTimeMillis(),
    ) {
        if (hashStore.contains(fileSha256)) {
            alerts += SecurityAlert(
                id = "known-hash:${fileSha256.orEmpty()}",
                title = "Known threat hash",
                description = "The APK SHA-256 digest matches an entry in the local hash store.",
                riskLevel = RiskLevel.HIGH,
                timestamp = timestamp,
            )
        }
    }

    private fun isUtilityStyle(appInfo: ApplicationInfo, packageName: String): Boolean {
        if (appInfo.category == ApplicationInfo.CATEGORY_PRODUCTIVITY) return true

        val label = runCatching { packageManager.getApplicationLabel(appInfo).toString() }
            .getOrDefault("")
            .lowercase(Locale.ROOT)
        val searchableName = "$packageName $label".lowercase(Locale.ROOT)
        return UTILITY_TERMS.any(searchableName::contains)
    }

    private fun signingCertificateDigests(packageInfo: PackageInfo): List<String> {
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageInfo.signingInfo?.apkContentsSigners?.toList().orEmpty()
        } else {
            @Suppress("DEPRECATION")
            packageInfo.signatures?.toList().orEmpty()
        }

        return signatures.map { signature -> sha256(signature.toByteArray()) }.distinct()
    }

    private fun getPackageArchiveInfo(apkPath: String): PackageInfo? {
        val flags = packageInfoFlags()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getPackageArchiveInfo(
                apkPath,
                PackageManager.PackageInfoFlags.of(flags.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageArchiveInfo(apkPath, flags)
        }
    }

    @Throws(PackageManager.NameNotFoundException::class)
    private fun getInstalledPackageInfo(packageName: String): PackageInfo {
        val flags = packageInfoFlags()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(flags.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, flags)
        }
    }

    private fun packageInfoFlags(): Int {
        val permissions = PackageManager.GET_PERMISSIONS
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            permissions or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            permissions or PackageManager.GET_SIGNATURES
        }
    }

    private fun getInstallSource(packageName: String): InstallSource? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val info = packageManager.getInstallSourceInfo(packageName)
                InstallSource(
                    installerPackageName = info.installingPackageName,
                    initiatingPackageName = info.initiatingPackageName,
                    originatingPackageName = info.originatingPackageName,
                )
            } else {
                @Suppress("DEPRECATION")
                InstallSource(
                    installerPackageName = packageManager.getInstallerPackageName(packageName),
                    initiatingPackageName = null,
                    originatingPackageName = null,
                )
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    private fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(BUFFER_SIZE)
            while (true) {
                val bytesRead = input.read(buffer)
                if (bytesRead < 0) break
                digest.update(buffer, 0, bytesRead)
            }
        }
        return digest.digest().toLowercaseHex()
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toLowercaseHex()

    private fun ByteArray.toLowercaseHex(): String = joinToString(separator = "") { byte ->
        "%02x".format(byte.toInt() and 0xff)
    }

    private data class InstallSource(
        val installerPackageName: String?,
        val initiatingPackageName: String?,
        val originatingPackageName: String?,
    )

    private companion object {
        const val BUFFER_SIZE = 16 * 1024

        val SENSITIVE_PERMISSIONS = setOf(
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.RECORD_AUDIO",
        )

        val HIGH_RISK_PERMISSIONS = setOf(
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
        )

        val UTILITY_TERMS = listOf(
            "utility",
            "utilities",
            "tool",
            "toolbox",
            "cleaner",
            "file manager",
            "filemanager",
            "optimizer",
            "flashlight",
            "calculator",
            "launcher",
            "qr scanner",
        )
    }
}