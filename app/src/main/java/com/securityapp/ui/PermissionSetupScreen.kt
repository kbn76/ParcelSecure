package com.securityapp.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val SetupBackground = Color(0xFF101619)
private val SetupPanel = Color(0xFF1A252A)
private val SetupCyan = Color(0xFF4EDBD2)
private val SetupEmerald = Color(0xFF70E3B2)
private val SetupMuted = Color(0xFF9AADB2)

@Composable
fun PermissionSetupScreen(
    mediaAccessGranted: Boolean,
    notificationsGranted: Boolean,
    vpnConsentGranted: Boolean,
    onRequestMediaAccess: () -> Unit,
    onRequestNotifications: () -> Unit,
    onRequestVpnConsent: () -> Unit,
    onSkip: () -> Unit,
    onFinish: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val steps = remember {
        listOf(
            SetupStep(
                title = "Your photos stay yours",
                body = "Media access lets ParcelSecure encrypt images you choose or add while protection is armed. The app reads media through Android's media provider and does not browse other apps' private folders.",
                kind = SetupStepKind.MEDIA,
            ),
            SetupStep(
                title = "Security notices",
                body = "Android may ask to show notifications so an active protection service can remain visible. Notifications are only requested on Android versions that require this permission.",
                kind = SetupStepKind.NOTIFICATIONS,
            ),
            SetupStep(
                title = "Inspecting app packages",
                body = "When you choose an APK to scan, ParcelSecure checks its package details and declared permissions. Android controls which installed packages can be seen; no package is changed or removed.",
                kind = SetupStepKind.APP_INSPECTION,
            ),
            SetupStep(
                title = "Private unlocks",
                body = "Android can confirm your fingerprint, face, or other supported biometric when you open sensitive sections. ParcelSecure never receives or stores your biometric data.",
                kind = SetupStepKind.BIOMETRICS,
            ),
            SetupStep(
                title = "Local network filtering",
                body = "Android will ask you to approve a local VPN connection. It inspects selected traffic on this device only; there is no remote VPN server. Private DNS using DoT or DoH can bypass standard port-53 filtering.",
                kind = SetupStepKind.VPN,
            ),
        )
    }
    var stepIndex by rememberSaveable { mutableIntStateOf(0) }
    val currentStep = steps.getOrNull(stepIndex)
    val currentStepComplete = when (currentStep?.kind) {
        SetupStepKind.MEDIA -> mediaAccessGranted
        SetupStepKind.NOTIFICATIONS -> notificationsGranted
        SetupStepKind.VPN -> vpnConsentGranted
        else -> false
    }

    LaunchedEffect(stepIndex, currentStepComplete) {
        if (currentStepComplete) stepIndex = (stepIndex + 1).coerceAtMost(steps.size)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(SetupBackground)
            .padding(horizontal = 24.dp, vertical = 22.dp),
        verticalArrangement = Arrangement.SpaceBetween,
    ) {
        Column {
            Text(
                text = "PARCELSECURE  /  SETUP",
                color = SetupCyan,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.height(18.dp))
            Text(
                text = if (currentStep == null) "Ready when you are" else currentStep.title,
                color = Color.White,
                fontSize = 29.sp,
                lineHeight = 34.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = if (currentStep == null) {
                    "Setup is complete. You can change these choices later."
                } else {
                    "Step ${stepIndex + 1} of ${steps.size}"
                },
                color = SetupMuted,
                fontSize = 14.sp,
            )
            Spacer(Modifier.height(24.dp))
            Card(
                shape = RoundedCornerShape(8.dp),
                colors = CardDefaults.cardColors(containerColor = SetupPanel),
            ) {
                Column(Modifier.padding(20.dp)) {
                    Text(
                        text = currentStep?.body
                            ?: "You can revisit setup from the dashboard at any time.",
                        color = Color(0xFFE0EAEC),
                        fontSize = 16.sp,
                        lineHeight = 24.sp,
                    )
                    if (currentStep != null && currentStepComplete) {
                        Spacer(Modifier.height(14.dp))
                        Text("Already allowed", color = SetupEmerald, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (currentStep == null) {
                Button(
                    onClick = onFinish,
                    modifier = Modifier.fillMaxWidth().height(54.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = SetupEmerald),
                    shape = RoundedCornerShape(8.dp),
                ) {
                    Text("Finish setup", color = SetupBackground, fontWeight = FontWeight.Bold)
                }
            } else {
                Button(
                    onClick = {
                        when (currentStep.kind) {
                            SetupStepKind.MEDIA -> onRequestMediaAccess()
                            SetupStepKind.NOTIFICATIONS -> onRequestNotifications()
                            SetupStepKind.VPN -> onRequestVpnConsent()
                            SetupStepKind.APP_INSPECTION,
                            SetupStepKind.BIOMETRICS -> stepIndex++
                        }
                    },
                    modifier = Modifier.fillMaxWidth().height(54.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = SetupCyan),
                    shape = RoundedCornerShape(8.dp),
                ) {
                    val buttonText = when (currentStep.kind) {
                        SetupStepKind.MEDIA -> if (mediaAccessGranted) "Continue" else "Allow media access"
                        SetupStepKind.NOTIFICATIONS -> if (notificationsGranted) "Continue" else "Allow notifications"
                        SetupStepKind.VPN -> if (vpnConsentGranted) "Continue" else "Review VPN consent"
                        SetupStepKind.APP_INSPECTION,
                        SetupStepKind.BIOMETRICS -> "Continue"
                    }
                    Text(buttonText, color = SetupBackground, fontWeight = FontWeight.Bold)
                }
            }

            OutlinedButton(
                onClick = onSkip,
                modifier = Modifier.fillMaxWidth().height(50.dp),
                shape = RoundedCornerShape(8.dp),
            ) {
                Text("Skip setup", color = SetupMuted)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                repeat(steps.size) { index ->
                    val color = when {
                        index < stepIndex -> SetupEmerald
                        index == stepIndex -> SetupCyan
                        else -> Color(0xFF405056)
                    }
                    Spacer(
                        Modifier
                            .padding(horizontal = 3.dp)
                            .weight(1f)
                            .height(3.dp)
                            .background(color, RoundedCornerShape(2.dp)),
                    )
                }
            }
        }
    }
}

private data class SetupStep(
    val title: String,
    val body: String,
    val kind: SetupStepKind,
)

private enum class SetupStepKind {
    MEDIA,
    NOTIFICATIONS,
    APP_INSPECTION,
    BIOMETRICS,
    VPN,
}