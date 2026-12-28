package com.securityapp.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.setupPreferencesDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "setup_preferences",
)

class SetupPreferences(context: Context) {
    private val dataStore = context.setupPreferencesDataStore

    val onboardingCompleted: Flow<Boolean> = dataStore.data.map { preferences ->
        preferences[ONBOARDING_COMPLETED] ?: false
    }

    val remoteApiKeys: Flow<RemoteApiKeys> = dataStore.data.map { preferences ->
        RemoteApiKeys(
            malwareBazaar = preferences[MALWARE_BAZAAR_API_KEY].orEmpty(),
            virusTotal = preferences[VIRUS_TOTAL_API_KEY].orEmpty(),
        )
    }

    val clipboardRiskMonitoringEnabled: Flow<Boolean> = dataStore.data.map { preferences ->
        preferences[CLIPBOARD_RISK_MONITORING_ENABLED] ?: false
    }

    suspend fun setOnboardingCompleted(completed: Boolean) {
        dataStore.edit { preferences ->
            preferences[ONBOARDING_COMPLETED] = completed
        }
    }

    suspend fun setRemoteApiKeys(keys: RemoteApiKeys) {
        dataStore.edit { preferences ->
            preferences[MALWARE_BAZAAR_API_KEY] = keys.malwareBazaar.trim()
            preferences[VIRUS_TOTAL_API_KEY] = keys.virusTotal.trim()
        }
    }

    suspend fun setClipboardRiskMonitoringEnabled(enabled: Boolean) {
        dataStore.edit { preferences ->
            preferences[CLIPBOARD_RISK_MONITORING_ENABLED] = enabled
        }
    }

    private companion object {
        val ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed")
        val MALWARE_BAZAAR_API_KEY = stringPreferencesKey("malwarebazaar_api_key")
        val VIRUS_TOTAL_API_KEY = stringPreferencesKey("virustotal_api_key")
        val CLIPBOARD_RISK_MONITORING_ENABLED = booleanPreferencesKey("clipboard_risk_monitoring_enabled")
    }
}