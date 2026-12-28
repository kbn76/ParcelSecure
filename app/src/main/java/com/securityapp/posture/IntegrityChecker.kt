package com.securityapp.posture

import android.os.Build
import android.os.Debug
import java.io.File

data class IntegrityResult(
    val compromised: Boolean,
    val findings: List<String>,
)

class IntegrityChecker {
    fun check(): IntegrityResult {
        val findings = buildList {
            if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
                add("A debugger is connected to the app.")
            }
            if (Build.TAGS?.contains("test-keys", ignoreCase = true) == true) {
                add("The operating system build uses test keys.")
            }
            if (SU_PATHS.any { File(it).exists() }) {
                add("A common superuser binary is present.")
            }
            if (HOOK_PATHS.any { File(it).exists() } || hasHookFrameworkClass()) {
                add("A known instrumentation or hook-framework indicator was detected.")
            }
        }
        return IntegrityResult(compromised = findings.isNotEmpty(), findings = findings)
    }

    private fun hasHookFrameworkClass(): Boolean = try {
        Class.forName(XPOSED_BRIDGE_CLASS, false, javaClass.classLoader)
        true
    } catch (_: ClassNotFoundException) {
        false
    } catch (_: LinkageError) {
        false
    }

    private companion object {
        const val XPOSED_BRIDGE_CLASS = "de.robv.android.xposed.XposedBridge"
        val SU_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/app/Superuser.apk",
            "/system/bin/.ext/.su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
        )
        val HOOK_PATHS = listOf(
            "/system/framework/XposedBridge.jar",
            "/system/lib/libsubstrate.so",
            "/system/lib64/libsubstrate.so",
            "/data/local/tmp/re.frida.server",
        )
    }
}