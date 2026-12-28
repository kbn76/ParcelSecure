package com.securityapp

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import com.securityapp.data.SecurityMode
import com.securityapp.network.LOCAL_FILTER_ACTION_STOP
import com.securityapp.network.LocalFilterVpnService
import com.securityapp.scanner.ApkScanner
import com.securityapp.scanner.HashStore
import com.securityapp.ui.DashboardScreen
import com.securityapp.ui.PermissionSetupScreen
import com.securityapp.ui.SecurityViewModel
import com.securityapp.vault.VaultCrypto
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private lateinit var securityViewModel: SecurityViewModel
    private val scanExecutor = Executors.newSingleThreadExecutor()

    private var mediaAccessGranted by mutableStateOf(false)
    private var notificationsGranted by mutableStateOf(false)
    private var vpnConsentGranted by mutableStateOf(false)
    private var showSetup by mutableStateOf(false)
    private var vaultUnlocked by mutableStateOf(false)

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        updatePermissionState()
    }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        vpnConsentGranted = result.resultCode == RESULT_OK
        if (vpnConsentGranted) startLocalVpn() else securityViewModel.addAlert(
            title = "VPN consent not granted",
            description = "Local network filtering remains off until you approve Android's VPN prompt.",
        )
    }

    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scanPickedApk(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.decorView.filterTouchesWhenObscured = true
        securityViewModel = ViewModelProvider(this)[SecurityViewModel::class.java]
        updatePermissionState()

        setContent {
            val state by securityViewModel.state.collectAsState()
            MaterialTheme(colorScheme = secureColorScheme()) {
                if (!state.onboardingCompleted || showSetup) {
                    PermissionSetupScreen(
                        mediaAccessGranted = mediaAccessGranted,
                        notificationsGranted = notificationsGranted,
                        vpnConsentGranted = vpnConsentGranted,
                        onRequestMediaAccess = ::requestMediaAccess,
                        onRequestNotifications = ::requestNotificationPermission,
                        onRequestVpnConsent = ::requestVpnConsent,
                        onSkip = ::finishSetup,
                        onFinish = ::finishSetup,
                    )
                } else {
                    DashboardScreen(
                        state = state,
                        vaultUnlocked = vaultUnlocked,
                        onToggleSecurity = ::toggleSecurity,
                        onScanApk = { authenticateSensitive("Scan an APK") { launchApkPicker() } },
                        onUnlockVault = {
                            if (vaultUnlocked) vaultUnlocked = false
                            else authenticateSensitive("Unlock the vault") { vaultUnlocked = true }
                        },
                        onRefreshPosture = securityViewModel::refreshPosture,
                        onOpenSetup = { showSetup = true },
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        updatePermissionState()
    }

    override fun onDestroy() {
        scanExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun finishSetup() {
        showSetup = false
        securityViewModel.completeOnboarding()
    }

    private fun updatePermissionState() {
        mediaAccessGranted = hasMediaAccess()
        notificationsGranted = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            hasPermission(Manifest.permission.POST_NOTIFICATIONS)
        vpnConsentGranted = VpnService.prepare(this) == null
    }

    private fun requestMediaAccess() {
        val requestedPermissions = when {
            Build.VERSION.SDK_INT >= 34 -> listOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
            )
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> listOf(Manifest.permission.READ_MEDIA_IMAGES)
            else -> listOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        }.filterNot(::hasPermission)

        if (requestedPermissions.isEmpty()) {
            mediaAccessGranted = hasMediaAccess()
        } else {
            permissionLauncher.launch(requestedPermissions.toTypedArray())
        }
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            hasPermission(Manifest.permission.POST_NOTIFICATIONS)
        ) {
            notificationsGranted = true
        } else {
            permissionLauncher.launch(arrayOf(Manifest.permission.POST_NOTIFICATIONS))
        }
    }

    private fun requestVpnConsent() {
        val consentIntent = VpnService.prepare(this)
        if (consentIntent == null) {
            vpnConsentGranted = true
            return
        }
        vpnConsentLauncher.launch(consentIntent)
    }

    private fun toggleSecurity() {
        if (securityViewModel.state.value.mode == SecurityMode.ARMED) {
            stopLocalVpn()
        } else {
            val consentIntent = VpnService.prepare(this)
            if (consentIntent == null) startLocalVpn() else vpnConsentLauncher.launch(consentIntent)
        }
    }

    private fun startLocalVpn() {
        try {
            val intent = Intent(this, LocalFilterVpnService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ContextCompat.startForegroundService(this, intent)
            } else {
                startService(intent)
            }
            securityViewModel.arm()
            vpnConsentGranted = true
        } catch (error: Exception) {
            securityViewModel.disarm()
            securityViewModel.addAlert(
                title = "Local filtering could not start",
                description = error.message ?: "Android could not start the local VPN service.",
            )
        }
    }

    private fun stopLocalVpn() {
        try {
            startService(
                Intent(this, LocalFilterVpnService::class.java)
                    .setAction(LOCAL_FILTER_ACTION_STOP),
            )
        } catch (error: Exception) {
            securityViewModel.addAlert(
                title = "Local filtering could not stop cleanly",
                description = error.message ?: "Android could not stop the local VPN service.",
            )
        } finally {
            securityViewModel.disarm()
        }
    }

    private fun authenticateSensitive(title: String, onAuthenticated: () -> Unit) {
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_WEAK
        if (BiometricManager.from(this).canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            securityViewModel.addAlert(
                title = "Biometric authentication unavailable",
                description = "Set up a supported screen lock or biometric before opening this section.",
            )
            return
        }

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onAuthenticated()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_CANCELED
                    ) {
                        securityViewModel.addAlert("Authentication failed", errString.toString())
                    }
                }
            },
        )
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle("Confirm your identity on this device")
            .setAllowedAuthenticators(authenticators)
            .setNegativeButtonText("Cancel")
            .build()
        prompt.authenticate(promptInfo)
    }

    private fun launchApkPicker() {
        apkPicker.launch(arrayOf("*/*"))
    }

    private fun scanPickedApk(uri: android.net.Uri) {
        scanExecutor.execute {
            val temporaryApk = File(cacheDir, "selected-${UUID.randomUUID()}.apk")
            try {
                val displayName = contentResolver.query(
                    uri,
                    arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),
                    null,
                    null,
                    null,
                )?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val index = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                        if (index >= 0) cursor.getString(index) else null
                    } else null
                }.orEmpty()

                if (!displayName.endsWith(".apk", ignoreCase = true) &&
                    contentResolver.getType(uri) != "application/vnd.android.package-archive"
                ) {
                    throw IllegalArgumentException("Choose an Android APK file to scan.")
                }

                val input = contentResolver.openInputStream(uri)
                    ?: throw IllegalStateException("Android could not open that file.")
                input.use { source ->
                    FileOutputStream(temporaryApk).use { output -> source.copyTo(output) }
                }
                val report = ApkScanner(this, HashStore()).scanApk(temporaryApk)
                runOnUiThread {
                    if (report.alerts.isEmpty()) {
                        securityViewModel.addAlert(
                            SecurityAlert(
                                id = UUID.randomUUID().toString(),
                                title = "APK scan complete",
                                description = "No local hash or sensitive-permission findings were detected.",
                                riskLevel = RiskLevel.LOW,
                                timestamp = System.currentTimeMillis(),
                            ),
                        )
                    } else {
                        securityViewModel.addAlerts(report.alerts)
                    }
                }
            } catch (error: Exception) {
                runOnUiThread {
                    securityViewModel.addAlert(
                        title = "APK scan could not complete",
                        description = error.message ?: "The selected package could not be inspected.",
                    )
                    Toast.makeText(this, error.message ?: "APK scan failed", Toast.LENGTH_LONG).show()
                }
            } finally {
                temporaryApk.delete()
            }
        }
    }

    private fun hasMediaAccess(): Boolean = when {
        Build.VERSION.SDK_INT >= 34 -> hasPermission(Manifest.permission.READ_MEDIA_IMAGES) ||
            hasPermission(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED)
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> hasPermission(Manifest.permission.READ_MEDIA_IMAGES)
        else -> hasPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED
}

@Composable
private fun secureColorScheme() = darkColorScheme(
    primary = androidx.compose.ui.graphics.Color(0xFF4EDBD2),
    secondary = androidx.compose.ui.graphics.Color(0xFF70E3B2),
    background = androidx.compose.ui.graphics.Color(0xFF101619),
    surface = androidx.compose.ui.graphics.Color(0xFF1A252A),
    onPrimary = androidx.compose.ui.graphics.Color(0xFF101619),
)