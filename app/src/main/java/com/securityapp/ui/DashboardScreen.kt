package com.securityapp.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.input.pointer.pointerInteropFilter
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalView
import com.securityapp.data.RiskLevel
import com.securityapp.data.SecurityAlert
import com.securityapp.data.SecurityMode
import com.securityapp.data.VaultItemMeta
import kotlin.math.min

private val Obsidian = Color(0xFF080C10)
private val Panel = Color(0xCC111A20)
private val Cyan = Color(0xFF00F0FF)
private val Emerald = Color(0xFF00FFA3)
private val TextMuted = Color(0xFF8DA0AA)

@Composable
fun DashboardScreen(
    state: SecurityUiState,
    vaultUnlocked: Boolean,
    onToggleSecurity: () -> Unit,
    onScanApk: () -> Unit,
    onUnlockVault: () -> Unit,
    onRestoreVaultItem: (VaultItemMeta) -> Unit,
    onOpenSetup: () -> Unit,
    onOpenApiKeySettings: () -> Unit,
    onObscuredTouch: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val view = LocalView.current
    SideEffect { view.filterTouchesWhenObscured = true }
    var menuOpen by rememberSaveable { mutableStateOf(false) }
    val armed = state.mode == SecurityMode.ARMED

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(Obsidian)
            .drawBehind {
                drawRect(
                    Brush.radialGradient(
                        colors = listOf(Color(0x1921D9E5), Color.Transparent),
                        center = Offset(size.width * 0.52f, size.height * 0.22f),
                        radius = size.maxDimension * 0.72f,
                    ),
                )
                val gridColor = Color(0x0E62DDE5)
                val spacing = 34.dp.toPx()
                var x = 0f
                while (x <= size.width) {
                    drawLine(gridColor, Offset(x, 0f), Offset(x, size.height), 1f)
                    x += spacing
                }
                var y = 0f
                while (y <= size.height) {
                    drawLine(gridColor, Offset(0f, y), Offset(size.width, y), 1f)
                    y += spacing
                }
            },
        contentPadding = PaddingValues(horizontal = 22.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("PARCELSECURE", color = Cyan, fontFamily = FontFamily.Monospace, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    Text("LOCAL DEFENSE SYSTEM", color = TextMuted, fontFamily = FontFamily.Monospace, fontSize = 9.sp)
                }
                Box {
                    Text(
                        "MENU  ⋮",
                        color = Cyan,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .clickable { menuOpen = true }
                            .padding(10.dp),
                    )
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text("Scan APK") },
                            onClick = { menuOpen = false; onScanApk() },
                        )
                        DropdownMenuItem(
                            text = { Text("Reopen setup") },
                            onClick = { menuOpen = false; onOpenSetup() },
                        )
                        DropdownMenuItem(
                            text = { Text("API Key Settings") },
                            onClick = { menuOpen = false; onOpenApiKeySettings() },
                        )
                    }
                }
            }
        }

        item {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                Spacer(Modifier.height(8.dp))
                Text(
                    if (armed) "ARMED" else "STANDBY",
                    color = if (armed) Emerald else TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    fontSize = 14.sp,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    if (armed) "ON-DEVICE MONITORING ACTIVE" else "SYSTEM READY · LOCAL ONLY",
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 9.sp,
                )
                Spacer(Modifier.height(16.dp))
                ActivateOrbButton(armed = armed, onClick = onToggleSecurity)
                Spacer(Modifier.height(12.dp))
                Text(
                    if (armed) "TAP TO DISARM" else "TAP TO ACTIVATE SECURITY",
                    color = if (armed) Emerald else Cyan,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                )
            }
        }

        item {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = onUnlockVault,
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = RoundedCornerShape(6.dp),
                ) {
                    Text(
                        if (vaultUnlocked) "LOCK VAULT" else "UNLOCK VAULT",
                        color = if (vaultUnlocked) Emerald else Cyan,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                    )
                }
                if (vaultUnlocked) {
                    Spacer(Modifier.height(8.dp))
                    if (state.vaultItems.isEmpty()) {
                        Text("NO ENCRYPTED ITEMS", color = TextMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                    } else {
                        state.vaultItems.forEach { item ->
                            VaultItemRow(item, onRestoreVaultItem, onObscuredTouch)
                        }
                    }
                }
            }
        }

        item {
            Column {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("RECENT ALERTS", color = Color.White, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    Text("${state.alerts.size.coerceAtMost(MAX_ALERTS).toString().padStart(3, '0')} / 200", color = TextMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "Private DNS (DoT/DoH) and Chrome HTTPS payloads cannot be decrypted on-device.",
                    color = TextMuted,
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0x33101F25), RoundedCornerShape(5.dp))
                        .padding(10.dp),
                )
            }
        }
        if (state.alerts.isEmpty()) {
            item {
                Text("No alerts recorded.", color = TextMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp, modifier = Modifier.padding(vertical = 8.dp))
            }
        } else {
            items(state.alerts.takeLast(MAX_ALERTS).asReversed(), key = SecurityAlert::id) { alert ->
                AlertRow(alert)
            }
        }
    }
}

@Composable
private fun ActivateOrbButton(armed: Boolean, onClick: () -> Unit) {
    val transition = rememberInfiniteTransition(label = "orb")
    val pulse by transition.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.035f,
        animationSpec = infiniteRepeatable(tween(1700), RepeatMode.Reverse),
        label = "orb-pulse",
    )
    val sweep by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(8000)),
        label = "orb-sweep",
    )
    val accent = if (armed) Emerald else Cyan
    Box(
        modifier = Modifier
            .size(252.dp)
            .graphicsLayer { scaleX = pulse; scaleY = pulse }
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val radius = min(size.width, size.height) / 2f
            drawCircle(
                brush = Brush.radialGradient(
                    listOf(accent.copy(alpha = 0.2f), accent.copy(alpha = 0.025f), Color.Transparent),
                    center = center,
                    radius = radius * 0.92f,
                ),
                radius = radius * 0.92f,
                center = center,
            )
            drawCircle(accent.copy(alpha = 0.18f), radius * 0.88f, center, style = Stroke(1.dp.toPx()))
            drawCircle(accent.copy(alpha = 0.28f), radius * 0.76f, center, style = Stroke(1.dp.toPx()))
            drawCircle(accent.copy(alpha = 0.12f), radius * 0.63f, center, style = Stroke(1.dp.toPx()))
            rotate(sweep, center) {
                drawArc(
                    brush = Brush.sweepGradient(listOf(Color.Transparent, accent, Color.Transparent), center),
                    startAngle = 0f,
                    sweepAngle = 88f,
                    useCenter = false,
                    topLeft = Offset(center.x - radius * 0.88f, center.y - radius * 0.88f),
                    size = androidx.compose.ui.geometry.Size(radius * 1.76f, radius * 1.76f),
                    style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
                )
            }
        }
        Box(
            Modifier
                .size(158.dp)
                .background(Color(0xFF0D151A), CircleShape)
                .drawBehind {
                    drawCircle(
                        Brush.radialGradient(listOf(accent.copy(alpha = 0.28f), Color.Transparent)),
                        radius = size.minDimension * 0.62f,
                    )
                    drawCircle(accent.copy(alpha = 0.75f), style = Stroke(1.3.dp.toPx()))
                },
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(if (armed) "SECURITY" else "ACTIVATE", color = Color.White, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text(if (armed) "RUNNING" else "SYSTEM", color = accent, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
            }
        }
    }
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun VaultItemRow(
    item: VaultItemMeta,
    onRestore: (VaultItemMeta) -> Unit,
    onObscuredTouch: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth().padding(top = 5.dp),
        shape = RoundedCornerShape(5.dp),
        colors = CardDefaults.cardColors(containerColor = Panel),
    ) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(item.originalName, color = Color.White, fontSize = 12.sp, maxLines = 1)
                Text("${item.mimeType} · ${item.sizeBytes} B", color = TextMuted, fontFamily = FontFamily.Monospace, fontSize = 9.sp)
            }
            OutlinedButton(
                onClick = { onRestore(item) },
                modifier = Modifier
                    .height(36.dp)
                    .pointerInteropFilter { event ->
                        val obscured = event.flags and
                            (android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED or
                                android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
                        if (obscured) {
                            if (event.actionMasked == android.view.MotionEvent.ACTION_DOWN) onObscuredTouch()
                            true
                        } else {
                            false
                        }
                    },
                shape = RoundedCornerShape(5.dp),
            ) { Text("RESTORE", color = Cyan, fontFamily = FontFamily.Monospace, fontSize = 10.sp) }
        }
    }
}

@Composable
private fun AlertRow(alert: SecurityAlert) {
    val severity = when (alert.riskLevel) {
        RiskLevel.LOW -> Emerald
        RiskLevel.MEDIUM -> Color(0xFFFFC857)
        RiskLevel.HIGH -> Color(0xFFFF5364)
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(5.dp),
        colors = CardDefaults.cardColors(containerColor = Panel),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(11.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Text(alert.riskLevel.name, color = severity, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 9.sp)
            Column(Modifier.weight(1f)) {
                Text(alert.title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                Spacer(Modifier.height(3.dp))
                Text(alert.description, color = TextMuted, fontSize = 11.sp, lineHeight = 15.sp)
            }
        }
    }
}

private const val MAX_ALERTS = 200