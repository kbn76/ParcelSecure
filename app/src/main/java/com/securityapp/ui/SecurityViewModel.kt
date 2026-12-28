package com.securityapp.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.securityapp.data.PostureReport
import com.securityapp.data.RemoteApiKeys
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import com.securityapp.data.SecurityMode
import com.securityapp.data.SetupPreferences
import com.securityapp.data.VaultItemMeta
import com.securityapp.posture.PostureChecker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

data class SecurityUiState(
    val mode: SecurityMode = SecurityMode.STANDBY,
    val onboardingCompleted: Boolean = false,
    val remoteApiKeys: RemoteApiKeys = RemoteApiKeys(),
    val clipboardRiskMonitoringEnabled: Boolean = false,
    val postureReport: PostureReport? = null,
    val vaultItems: List<VaultItemMeta> = emptyList(),
    val alerts: List<SecurityAlert> = emptyList(),
    val isRefreshingPosture: Boolean = false,
)

class SecurityViewModel(application: Application) : AndroidViewModel(application) {
    private val setupPreferences = SetupPreferences(application.applicationContext)
    private val postureChecker = PostureChecker(application.applicationContext)
    private val mutableState = MutableStateFlow(SecurityUiState())

    val state = mutableState.asStateFlow()

    init {
        viewModelScope.launch {
            setupPreferences.onboardingCompleted
                .catch { error ->
                    addAlert(
                        title = "Setup status unavailable",
                        description = error.message ?: "Could not read onboarding status.",
                    )
                    emit(false)
                }
                .collect { completed ->
                    mutableState.update { it.copy(onboardingCompleted = completed) }
                }
        }
        viewModelScope.launch {
            setupPreferences.remoteApiKeys
                .catch { error ->
                    addAlert(
                        title = "API key settings unavailable",
                        description = error.message ?: "Could not read remote lookup settings.",
                    )
                    emit(RemoteApiKeys())
                }
                .collect { keys ->
                    mutableState.update { it.copy(remoteApiKeys = keys) }
                }
        }
        viewModelScope.launch {
            setupPreferences.clipboardRiskMonitoringEnabled
                .catch { error ->
                    addAlert(
                        title = "Clipboard monitor setting unavailable",
                        description = error.message ?: "Could not read the clipboard-monitor setting.",
                    )
                    emit(false)
                }
                .collect { enabled ->
                    mutableState.update { it.copy(clipboardRiskMonitoringEnabled = enabled) }
                }
        }
        refreshPosture()
    }

    fun setSecurityMode(mode: SecurityMode) {
        mutableState.update { it.copy(mode = mode) }
    }

    fun arm() = setSecurityMode(SecurityMode.ARMED)

    fun disarm() = setSecurityMode(SecurityMode.STANDBY)

    fun completeOnboarding() {
        viewModelScope.launch {
            runCatching { setupPreferences.setOnboardingCompleted(true) }
                .onFailure { error ->
                    if (error is CancellationException) throw error
                    addAlert(
                        title = "Setup status could not be saved",
                        description = error.message ?: "Please try again.",
                    )
                }
        }
    }

    fun saveRemoteApiKeys(keys: RemoteApiKeys) {
        viewModelScope.launch {
            try {
                setupPreferences.setRemoteApiKeys(keys)
            } catch (error: Exception) {
                addAlert(
                    title = "API key settings could not be saved",
                    description = error.message ?: "Please try again.",
                )
            }
        }
    }

    fun setClipboardRiskMonitoringEnabled(enabled: Boolean) {
        viewModelScope.launch {
            try {
                setupPreferences.setClipboardRiskMonitoringEnabled(enabled)
            } catch (error: Exception) {
                addAlert(
                    title = "Clipboard monitor setting could not be saved",
                    description = error.message ?: "Please try again.",
                )
            }
        }
    }

    fun refreshPosture() {
        viewModelScope.launch {
            mutableState.update { it.copy(isRefreshingPosture = true) }
            try {
                val report = withContext(Dispatchers.IO) { postureChecker.check() }
                mutableState.update { it.copy(postureReport = report) }
                addAlerts(
                    report.findings
                        .filterNot { it == NO_POSTURE_ISSUES }
                        .map { finding ->
                            SecurityAlert(
                                id = "posture:${finding.lowercase().replace(Regex("[^a-z0-9]+"), "-")}",
                                title = "Device posture finding",
                                description = finding,
                                riskLevel = report.riskLevel,
                                timestamp = report.checkedAt,
                            )
                        },
                )
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                addAlert(
                    title = "Security posture check failed",
                    description = error.message ?: "Could not check device security posture.",
                )
            } finally {
                mutableState.update { it.copy(isRefreshingPosture = false) }
            }
        }
    }

    fun addVaultItem(item: VaultItemMeta) {
        mutableState.update { current ->
            current.copy(vaultItems = (current.vaultItems.filterNot { it.id == item.id } + item)
                .sortedByDescending(VaultItemMeta::encryptedAt))
        }
    }

    fun removeVaultItem(itemId: String) {
        mutableState.update { current ->
            current.copy(vaultItems = current.vaultItems.filterNot { it.id == itemId })
        }
    }

    fun replaceVaultItems(items: List<VaultItemMeta>) {
        mutableState.update { current ->
            current.copy(vaultItems = items.distinctBy(VaultItemMeta::id)
                .sortedByDescending(VaultItemMeta::encryptedAt))
        }
    }

    fun addAlert(alert: SecurityAlert) {
        mutableState.update { current ->
            current.copy(alerts = (current.alerts + alert).takeLast(MAX_ALERTS))
        }
    }

    fun addAlert(title: String, description: String) {
        addAlert(
            SecurityAlert(
                id = UUID.randomUUID().toString(),
                title = title,
                description = description,
                riskLevel = RiskLevel.MEDIUM,
                timestamp = System.currentTimeMillis(),
            ),
        )
    }

    fun addAlerts(alerts: Iterable<SecurityAlert>) {
        mutableState.update { current ->
            current.copy(alerts = (current.alerts + alerts).distinctBy(SecurityAlert::id).takeLast(MAX_ALERTS))
        }
    }

    fun clearAlerts() {
        mutableState.update { it.copy(alerts = emptyList()) }
    }

    private companion object {
        const val MAX_ALERTS = 200
        const val NO_POSTURE_ISSUES = "No posture issues were detected."
    }
}