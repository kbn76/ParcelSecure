package com.securityapp.posture

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import com.securityapp.data.PostureReport
import com.securityapp.data.RiskLevel
import java.time.LocalDate
import java.time.temporal.ChronoUnit

class PostureChecker(context: Context) {
    private val appContext = context.applicationContext

    fun check(): PostureReport {
        val findings = mutableListOf<String>()
        var score = MAX_SCORE

        val keyguardManager = appContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val deviceSecure = keyguardManager?.isDeviceSecure == true
        if (!deviceSecure) {
            findings += "A secure lock screen is not enabled."
            score -= LOCK_SCREEN_PENALTY
        }

        val adbEnabled = Settings.Global.getInt(
            appContext.contentResolver,
            Settings.Global.ADB_ENABLED,
            0,
        ) == 1
        if (adbEnabled) {
            findings += "USB debugging is enabled."
            score -= ADB_PENALTY
        }

        val developerSettingsEnabled = Settings.Global.getInt(
            appContext.contentResolver,
            Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
            0,
        ) == 1
        if (developerSettingsEnabled) {
            findings += "Developer settings are enabled."
            score -= DEVELOPER_SETTINGS_PENALTY
        }

        val patchLevel = Build.VERSION.SECURITY_PATCH
        val patchDate = patchLevel
            .takeIf(String::isNotBlank)
            ?.let { runCatching { LocalDate.parse(it) }.getOrNull() }

        when {
            patchDate == null -> {
                findings += "The Android security patch level is unavailable or unrecognized."
                score -= PATCH_LEVEL_PENALTY
            }
            ChronoUnit.DAYS.between(patchDate, LocalDate.now()) > PATCH_STALE_AFTER_DAYS -> {
                findings += "The Android security patch is older than 90 days ($patchLevel)."
                score -= PATCH_LEVEL_PENALTY
            }
        }

        if (findings.isEmpty()) {
            findings += "No posture issues were detected."
        }

        val finalScore = score.coerceIn(MIN_SCORE, MAX_SCORE)
        val riskLevel = when {
            finalScore < HIGH_RISK_SCORE_THRESHOLD -> RiskLevel.HIGH
            finalScore < MEDIUM_RISK_SCORE_THRESHOLD -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        return PostureReport(
            score = finalScore,
            riskLevel = riskLevel,
            findings = findings,
            checkedAt = System.currentTimeMillis(),
        )
    }

    private companion object {
        const val MAX_SCORE = 100
        const val MIN_SCORE = 0
        const val LOCK_SCREEN_PENALTY = 40
        const val ADB_PENALTY = 25
        const val DEVELOPER_SETTINGS_PENALTY = 10
        const val PATCH_LEVEL_PENALTY = 25
        const val PATCH_STALE_AFTER_DAYS = 90L
        const val HIGH_RISK_SCORE_THRESHOLD = 50
        const val MEDIUM_RISK_SCORE_THRESHOLD = 80
    }
}