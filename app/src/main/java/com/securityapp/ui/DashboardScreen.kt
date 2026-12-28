package com.securityapp.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import com.securityapp.data.SecurityMode

private val DashboardBackground = Color(0xFF101619)
private val DashboardPanel = Color(0xFF1A252A)
private val DashboardPanelAlt = Color(0xFF202D32)
private val DashboardCyan = Color(0xFF4EDBD2)
private val DashboardEmerald = Color(0xFF70E3B2)
private val DashboardMuted = Color(0xFF9AADB2)

@Composable
fun DashboardScreen(
    state: SecurityUiState,
    vaultUnlocked: Boolean,
    onToggleSecurity: () -> Unit,
    onScanApk: () -> Unit,
    onUnlockVault: () -> Unit,
    onRefreshPosture: () -> Unit,
    onOpenSetup: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val armed = state.mode == SecurityMode.ARMED
    val layers = listOf(
        LayerCardData(
            name = "APK screening",
            status = "Ready",
            detail = "On-demand package and hash checks",
            accent = DashboardCyan,
        ),
        LayerCardData(
            name = "Local network filter",
            status = if (armed) "Armed" else "Standby",
            detail = "Local IPv4 and standard DNS filtering",
            accent = if (armed) DashboardEmerald else DashboardMuted,
        ),
        LayerCardData(
            name = "Device posture",
            status = state.postureReport?.let { "${it.score} / 100 · ${it.riskLevel}" } ?: "Checking",
            detail = state.postureReport?.findings?.firstOrNull() ?: "Lock screen, debugging and patch level",
            accent = state.postureReport?.riskLevel?.let(::riskColor) ?: DashboardMuted,
        ),
        LayerCardData(
            name = "Encrypted media vault",
            status = "${state.vaultItems.size} items",
            detail = if (vaultUnlocked) "Vault unlocked for this session" else "Protected by device authentication",
            accent = if (vaultUnlocked) DashboardEmerald else DashboardCyan,
        ),
        LayerCardData(
            name = "Biometric access",
            status = if (vaultUnlocked) "Unlocked" else "Protected",
            detail = "System authentication gates sensitive sections",
            accent = if (vaultUnlocked) DashboardEmerald else DashboardCyan,
        ),
    )

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 20.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("PARCELSECURE", color = DashboardCyan, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    Text("Security console", color = Color.White, fontSize = 26.sp, fontWeight = FontWeight.SemiBold)
                }
                Text(if (armed) "● ARMED" else "● STANDBY", color = if (armed) DashboardEmerald else DashboardMuted, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }

        item {
            Button(
                onClick = onToggleSecurity,
                modifier = Modifier.fillMaxWidth().height(78.dp),
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (armed) DashboardPanelAlt else DashboardEmerald,
                    contentColor = if (armed) Color.White else DashboardBackground,
                ),
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(if (armed) "Deactivate Security" else "Activate Security", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                    Text(if (armed) "Local protection is active" else "Arm the on-device protection layers", fontSize = 12.sp)
                }
            }
        }

        item {
            SectionHeading("Protection layers", "5 checks")
            Spacer(Modifier.height(9.dp))
            layers.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    rowItems.forEach { layer ->
                        LayerCard(layer, Modifier.weight(1f))
                    }
                    if (rowItems.size == 1) Spacer(Modifier.weight(1f))
                }
                Spacer(Modifier.height(9.dp))
            }
        }

        item {
            SectionHeading("Quick actions", "")
            Spacer(Modifier.height(9.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                ActionButton("Scan APK", onScanApk, Modifier.weight(1f))
                ActionButton(if (vaultUnlocked) "Lock vault" else "Unlock vault", onUnlockVault, Modifier.weight(1f))
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                ActionButton(
                    if (state.isRefreshingPosture) "Checking…" else "Refresh posture",
                    onRefreshPosture,
                    Modifier.weight(1f),
                    enabled = !state.isRefreshingPosture,
                )
                OutlinedButton(
                    onClick = onOpenSetup,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(8.dp),
                ) {
                    Text("Reopen setup", color = DashboardCyan)
                }
            }
        }

        item {
            Card(
                shape = RoundedCornerShape(8.dp),
                colors = CardDefaults.cardColors(containerColor = DashboardPanelAlt),
            ) {
                Column(Modifier.padding(15.dp)) {
                    Text("DNS visibility limit", color = DashboardCyan, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(5.dp))
                    Text(
                        "Private DNS over TLS (DoT) or HTTPS (DoH) can bypass standard port-53 filtering.",
                        color = DashboardMuted,
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                    )
                }
            }
        }

        item { SectionHeading("Recent alerts", "${state.alerts.size} / 200") }
        if (state.alerts.isEmpty()) {
            item {
                Text("No alerts recorded", color = DashboardMuted, modifier = Modifier.padding(vertical = 8.dp))
            }
        } else {
            items(state.alerts.takeLast(200).asReversed(), key = SecurityAlert::id) { alert ->
                AlertRow(alert)
            }
        }

        item {
            Text(
                "ON-DEVICE STATUS  ·  PRIVATE BY DESIGN",
                color = DashboardMuted,
                fontSize = 10.sp,
                modifier = Modifier.padding(top = 5.dp, bottom = 8.dp),
            )
        }
    }
}

@Composable
private fun SectionHeading(title: String, trailing: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(title, color = Color.White, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
        if (trailing.isNotEmpty()) Text(trailing, color = DashboardMuted, fontSize = 12.sp)
    }
}

@Composable
private fun LayerCard(data: LayerCardData, modifier: Modifier = Modifier) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        colors = CardDefaults.cardColors(containerColor = DashboardPanel),
    ) {
        Column(Modifier.padding(13.dp)) {
            Text(data.name, color = DashboardMuted, fontSize = 12.sp)
            Spacer(Modifier.height(7.dp))
            Text(data.status, color = data.accent, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text(data.detail, color = Color(0xFFC5D2D5), fontSize = 11.sp, lineHeight = 15.sp)
        }
    }
}

@Composable
private fun ActionButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(48.dp),
        shape = RoundedCornerShape(8.dp),
    ) {
        Text(label, color = if (enabled) DashboardCyan else DashboardMuted, fontSize = 12.sp)
    }
}

@Composable
private fun AlertRow(alert: SecurityAlert) {
    Card(
        shape = RoundedCornerShape(8.dp),
        colors = CardDefaults.cardColors(containerColor = DashboardPanel),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(13.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top,
        ) {
            Column(Modifier.weight(1f)) {
                Text(alert.title, color = Color.White, fontWeight = FontWeight.Medium)
                Spacer(Modifier.height(4.dp))
                Text(alert.description, color = DashboardMuted, fontSize = 12.sp, lineHeight = 17.sp)
            }
            Text(alert.riskLevel.name, color = riskColor(alert.riskLevel), fontSize = 10.sp, fontWeight = FontWeight.Bold)
        }
    }
}

private fun riskColor(risk: RiskLevel): Color = when (risk) {
    RiskLevel.LOW -> DashboardEmerald
    RiskLevel.MEDIUM -> Color(0xFFF0C66A)
    RiskLevel.HIGH -> Color(0xFFFF7B72)
}

private data class LayerCardData(
    val name: String,
    val status: String,
    val detail: String,
    val accent: Color,
)