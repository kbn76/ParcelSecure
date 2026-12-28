package com.securityapp

import android.Manifest
import android.content.Intent
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.material3.AlertDialog
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import com.securityapp.data.RemoteApiKeys
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import com.securityapp.data.SecurityMode
import com.securityapp.network.LOCAL_FILTER_ACTION_STOP
import com.securityapp.network.LocalDomainBlocklist
import com.securityapp.network.LocalFilterVpnService
import com.securityapp.posture.IntegrityChecker
import com.securityapp.scanner.ApkAutoScanObserver
import com.securityapp.scanner.ApkScanner
import com.securityapp.scanner.HashStore
import com.securityapp.scanner.RemoteHashFeed
import com.securityapp.ui.DashboardScreen
import com.securityapp.ui.PermissionSetupScreen
import com.securityapp.ui.SecurityViewModel
import com.securityapp.vault.MediaAutoEncryptObserver
import com.securityapp.vault.VaultCrypto
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.Executors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

class MainActivity : AppCompatActivity() {
    private lateinit var securityViewModel: SecurityViewModel
    private val scanExecutor = Executors.newSingleThreadExecutor()
    private val setupPreferences by lazy { com.securityapp.data.SetupPreferences(applicationContext) }
    private val vaultCrypto by lazy { VaultCrypto(applicationContext) }
    private val apkScanner by lazy { ApkScanner(applicationContext, HashStore()) }
    private val remoteHashFeed by lazy { RemoteHashFeed() }
    private val integrityChecker by lazy { IntegrityChecker() }

    private var mediaAccessGranted by mutableStateOf(false)
    private var notificationsGranted by mutableStateOf(false)
    private var vpnConsentGranted by mutableStateOf(false)
    private var showSetup by mutableStateOf(false)
    private var vaultUnlocked by mutableStateOf(false)
    private var showApiKeySettings by mutableStateOf(false)
    private var startVpnAfterConsent = false
    private var lastClipboardWarningAt = 0L
    private var mediaObserver: MediaAutoEncryptObserver? = null
    private var apkAutoScanObserver: ApkAutoScanObserver? = null

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        updatePermissionState()
    }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        vpnConsentGranted = result.resultCode == RESULT_OK
        if (vpnConsentGranted && startVpnAfterConsent) {
            startLocalVpn()
        } else if (!vpnConsentGranted) {
            securityViewModel.addAlert(
                title = "VPN consent not granted",
                description = "Local network filtering remains off until you approve Android's VPN prompt.",
            )
        }
        startVpnAfterConsent = false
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
                            if (vaultUnlocked) {
                                vaultUnlocked = false
                            } else {
                                authenticateSensitive("Unlock the vault") {
                                    vaultUnlocked = true
                                    loadVaultItems()
                                }
                            }
                        },
                        onRestoreVaultItem = ::restoreVaultItem,
                        onOpenSetup = { showSetup = true },
                        onOpenApiKeySettings = { showApiKeySettings = true },
                        onObscuredTouch = ::reportObscuredTouch,
                    )
                }
                if (showApiKeySettings) {
                    ApiKeySettingsDialog(
                        keys = state.remoteApiKeys,
                        clipboardMonitorEnabled = state.clipboardRiskMonitoringEnabled,
                        onSave = { keys ->
                            securityViewModel.saveRemoteApiKeys(keys)
                            showApiKeySettings = false
                        },
                        onClipboardMonitorChanged = securityViewModel::setClipboardRiskMonitoringEnabled,
                        onDismiss = { showApiKeySettings = false },
                    )
                }
            }
        }

        lifecycleScope.launch {
            securityViewModel.state
                .map { it.mode }
                .distinctUntilChanged()
                .collect { mode ->
                    if (mode == SecurityMode.ARMED) startArmedObservers() else stopArmedObservers()
                }
        }
    }

    override fun onResume() {
        super.onResume()
        updatePermissionState()
        if (::securityViewModel.isInitialized) {
            securityViewModel.refreshPosture()
            if (securityViewModel.state.value.mode == SecurityMode.ARMED) {
                startArmedObservers()
                runIntegrityCheck()
            }
            if (securityViewModel.state.value.clipboardRiskMonitoringEnabled) inspectClipboard()
        }
    }

    override fun onDestroy() {
        stopArmedObservers()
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
        startVpnAfterConsent = false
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
            if (consentIntent == null) {
                startLocalVpn()
            } else {
                startVpnAfterConsent = true
                vpnConsentLauncher.launch(consentIntent)
            }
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
            securityViewModel.refreshPosture()
            startArmedObservers()
            runIntegrityCheck()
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
        lifecycleScope.launch(Dispatchers.IO) {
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
                val report = apkScanner.scanApk(temporaryApk)
                val alerts = report.alerts.toMutableList()
                val keys = setupPreferences.remoteApiKeys.first()
                val sha256 = report.fileSha256
                if (sha256 != null && (keys.malwareBazaar.isNotBlank() || keys.virusTotal.isNotBlank())) {
                    val result = remoteHashFeed.lookup(sha256, keys)
                    if (result.isKnownThreat) {
                        alerts += SecurityAlert(
                            id = "remote-hash:$sha256",
                            title = "Remote threat-feed match",
                            description = result.summary,
                            riskLevel = RiskLevel.HIGH,
                            timestamp = System.currentTimeMillis(),
                        )
                    }
                }
                if (alerts.isEmpty()) {
                    alerts += SecurityAlert(
                        id = UUID.randomUUID().toString(),
                        title = "APK scan complete",
                        description = "No local-rule or configured remote-feed match was detected.",
                        riskLevel = RiskLevel.LOW,
                        timestamp = System.currentTimeMillis(),
                    )
                }
                withContext(Dispatchers.Main) { securityViewModel.addAlerts(alerts) }
            } catch (error: Exception) {
                withContext(Dispatchers.Main) {
                    securityViewModel.addAlert(
                        title = "APK scan could not complete",
                        description = error.message ?: "The selected package could not be inspected.",
                    )
                    Toast.makeText(this@MainActivity, error.message ?: "APK scan failed", Toast.LENGTH_LONG).show()
                }
            } finally {
                temporaryApk.delete()
            }
        }
    }

    private fun startArmedObservers() {
        if (securityViewModel.state.value.mode != SecurityMode.ARMED) return
        if (mediaObserver == null && hasMediaAccess()) {
            val observer = MediaAutoEncryptObserver(
                context = applicationContext,
                securityMode = { securityViewModel.state.value.mode },
                vaultCrypto = vaultCrypto,
                onEncrypted = securityViewModel::addVaultItem,
                onError = { error ->
                    securityViewModel.addAlert(
                        "Media encryption failed",
                        error.message ?: "A permitted image could not be encrypted.",
                    )
                },
            )
            try {
                observer.start()
                mediaObserver = observer
            } catch (error: Exception) {
                observer.close()
                securityViewModel.addAlert(
                    "Media observation unavailable",
                    error.message ?: "Could not observe permitted images.",
                )
            }
        }
        if (apkAutoScanObserver == null) {
            val observer = ApkAutoScanObserver(
                context = applicationContext,
                scanner = apkScanner,
                remoteHashFeed = remoteHashFeed,
                apiKeys = { setupPreferences.remoteApiKeys.first() },
                onAlerts = securityViewModel::addAlerts,
                onError = { error ->
                    securityViewModel.addAlert(
                        "Automatic APK scan failed",
                        error.message ?: "A downloaded package could not be scanned.",
                    )
                },
            )
            try {
                observer.start()
                apkAutoScanObserver = observer
            } catch (error: Exception) {
                observer.close()
                securityViewModel.addAlert(
                    "APK observation unavailable",
                    error.message ?: "Could not observe permitted downloads.",
                )
            }
        }
    }

    private fun stopArmedObservers() {
        mediaObserver?.close()
        mediaObserver = null
        apkAutoScanObserver?.close()
        apkAutoScanObserver = null
    }

    private fun loadVaultItems() {
        scanExecutor.execute {
            val items = try {
                vaultCrypto.listVaultItems()
            } catch (error: Exception) {
                runOnUiThread {
                    securityViewModel.addAlert(
                        "Vault index unavailable",
                        error.message ?: "Could not list encrypted files.",
                    )
                }
                emptyList()
            }
            runOnUiThread { securityViewModel.replaceVaultItems(items) }
        }
    }

    private fun restoreVaultItem(item: com.securityapp.data.VaultItemMeta) {
        if (!vaultUnlocked) {
            authenticateSensitive("Unlock the vault") {
                vaultUnlocked = true
                restoreVaultItem(item)
            }
            return
        }
        scanExecutor.execute {
            try {
                val restored = vaultCrypto.restoreToVault(item)
                runOnUiThread {
                    Toast.makeText(this@MainActivity, "Restored to ${restored.name}", Toast.LENGTH_LONG).show()
                }
            } catch (error: Exception) {
                runOnUiThread {
                    securityViewModel.addAlert(
                        "Vault restore failed",
                        error.message ?: "The encrypted item could not be restored.",
                    )
                }
            }
        }
    }

    private fun runIntegrityCheck() {
        scanExecutor.execute {
            val result = integrityChecker.check()
            if (result.compromised) {
                val alerts = result.findings.map { finding ->
                    SecurityAlert(
                        id = "integrity:${finding.lowercase().replace(Regex("[^a-z0-9]+"), "-")}",
                        title = "Root or tamper indicator",
                        description = finding,
                        riskLevel = RiskLevel.HIGH,
                        timestamp = System.currentTimeMillis(),
                    )
                }
                runOnUiThread { securityViewModel.addAlerts(alerts) }
            }
        }
    }

    private fun inspectClipboard() {
        if (System.currentTimeMillis() - lastClipboardWarningAt < CLIPBOARD_WARNING_COOLDOWN_MS) return
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val value = clipboard.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.text
            ?.toString()
            ?.take(MAX_CLIPBOARD_CHECK_LENGTH) ?: return
        if (HTTP_URL_PATTERN.containsMatchIn(value) ||
            IP_LITERAL_URL_PATTERN.containsMatchIn(value) ||
            LocalDomainBlocklist.containsHostIn(value)
        ) {
            lastClipboardWarningAt = System.currentTimeMillis()
            securityViewModel.addAlert(
                "Clipboard link needs review",
                "A suspicious or locally blocked link was detected. Clipboard contents were not saved.",
            )
        }
    }

    private fun reportObscuredTouch() {
        securityViewModel.addAlert(
            SecurityAlert(
                id = "obscured-touch:${System.currentTimeMillis() / 1_000}",
                title = "Obscured touch blocked",
                description = "Android flagged a touch on a sensitive control as obscured.",
                riskLevel = RiskLevel.HIGH,
                timestamp = System.currentTimeMillis(),
            ),
        )
    }

    private fun hasMediaAccess(): Boolean = when {
        Build.VERSION.SDK_INT >= 34 -> hasPermission(Manifest.permission.READ_MEDIA_IMAGES) ||
            hasPermission(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED)
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> hasPermission(Manifest.permission.READ_MEDIA_IMAGES)
        else -> hasPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    private companion object {
        const val CLIPBOARD_WARNING_COOLDOWN_MS = 60 * 60 * 1000L
        const val MAX_CLIPBOARD_CHECK_LENGTH = 2_048
        val HTTP_URL_PATTERN = Regex("https?://", RegexOption.IGNORE_CASE)
        val IP_LITERAL_URL_PATTERN = Regex(
            "https?://(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?(?:/|$)",
            RegexOption.IGNORE_CASE,
        )
    }
}

@Composable
private fun secureColorScheme() = darkColorScheme(
    primary = androidx.compose.ui.graphics.Color(0xFF4EDBD2),
    secondary = androidx.compose.ui.graphics.Color(0xFF70E3B2),
    background = androidx.compose.ui.graphics.Color(0xFF101619),
    surface = androidx.compose.ui.graphics.Color(0xFF1A252A),
    onPrimary = androidx.compose.ui.graphics.Color(0xFF101619),
)

@Composable
private fun ApiKeySettingsDialog(
    keys: RemoteApiKeys,
    clipboardMonitorEnabled: Boolean,
    onSave: (RemoteApiKeys) -> Unit,
    onClipboardMonitorChanged: (Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    var malwareBazaarKey by androidx.compose.runtime.remember(keys.malwareBazaar) {
        mutableStateOf(keys.malwareBazaar)
    }
    var virusTotalKey by androidx.compose.runtime.remember(keys.virusTotal) {
        mutableStateOf(keys.virusTotal)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("API Key Settings") },
        text = {
            Column(Modifier.padding(top = 4.dp)) {
                Text("Keys stay in this app's private preferences and are sent only to their configured HTTPS provider.")
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = malwareBazaarKey,
                    onValueChange = { malwareBazaarKey = it },
                    label = { Text("MalwareBazaar Auth-Key") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = virusTotalKey,
                    onValueChange = { virusTotalKey = it },
                    label = { Text("VirusTotal API key") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
                Spacer(Modifier.height(8.dp))
                androidx.compose.material3.ListItem(
                    headlineContent = { Text("Clipboard link checks") },
                    supportingContent = { Text("Check links when ParcelSecure returns to the foreground.") },
                    trailingContent = {
                        androidx.compose.material3.Switch(
                            checked = clipboardMonitorEnabled,
                            onCheckedChange = onClipboardMonitorChanged,
                        )
                    },
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(RemoteApiKeys(malwareBazaarKey, virusTotalKey)) }) {
                Text("Save")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}