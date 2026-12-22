package dev.strata.fencepost.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.NetworkPing
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.strata.fencepost.R
import dev.strata.fencepost.model.PeerUi
import dev.strata.fencepost.model.VpnUiState
import dev.strata.fencepost.ui.theme.FencepostColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
    uiState: VpnUiState,
    onToggleVpn: () -> Unit,
    onSyncNow: () -> Unit,
    onPingPeer: (String) -> Unit,
    onSelectStrataCluster: (String) -> Unit,
    onSelectExitNode: (String) -> Unit,
    onResetEnrollment: () -> Unit,
    onCopied: (String) -> Unit,
    onDismissBanner: () -> Unit
) {
    val st = uiState.status
    val clipboard = LocalClipboardManager.current
    var tabIndex by remember { mutableIntStateOf(0) }
    var showResetDialog by remember { mutableStateOf(false) }

    if (showResetDialog) {
        AlertDialog(
            onDismissRequest = { showResetDialog = false },
            containerColor = FencepostColors.Surface,
            title = { Text("Leave Network?", color = FencepostColors.TextPrimary) },
            text = {
                Text(
                    "This disconnects the VPN and clears this device's saved enrollment keys and cached netmap.",
                    color = FencepostColors.TextMuted
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showResetDialog = false
                        onResetEnrollment()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = FencepostColors.Danger)
                ) {
                    Text("Reset", color = Color.White, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showResetDialog = false }) {
                    Text("Cancel", color = FencepostColors.TextMuted)
                }
            }
        )
    }

    val stateColor = when {
        st.revoked || st.keyRejected || st.cacheExpired -> FencepostColors.Danger
        uiState.tunnelRunning && st.connected -> FencepostColors.Connected
        uiState.tunnelRunning -> FencepostColors.Warning
        else -> FencepostColors.Offline
    }
    val stateLabel = when {
        st.revoked -> "Node revoked"
        st.keyRejected -> "Key rejected"
        st.cacheExpired -> "Cache expired"
        uiState.tunnelRunning && st.connected -> "Connected"
        uiState.tunnelRunning -> "Connecting…"
        else -> "Disconnected"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0xFF0A2033), FencepostColors.Background, FencepostColors.Background)
                )
            )
            .padding(top = 12.dp)
    ) {
        // Top hero header.
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box {
                    Image(
                        painter = painterResource(R.drawable.fencepost_logo),
                        contentDescription = "Fencepost logo",
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .border(1.dp, FencepostColors.Cyan.copy(alpha = 0.35f), RoundedCornerShape(10.dp))
                    )
                    Box(
                        modifier = Modifier
                            .size(13.dp)
                            .align(Alignment.BottomEnd)
                            .clip(CircleShape)
                            .background(FencepostColors.Background)
                            .padding(2.dp)
                            .clip(CircleShape)
                            .background(stateColor)
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column {
                    Text("Fencepost", color = FencepostColors.TextPrimary, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Text(
                        "${st.tenantId.ifBlank { "default" }} · ${st.hostname.ifBlank { "android" }}",
                        color = FencepostColors.TextMuted,
                        fontSize = 12.sp
                    )
                }
            }
            IconButton(onClick = onSyncNow, enabled = uiState.tunnelRunning && !uiState.busy) {
                Icon(
                    Icons.Default.Sync,
                    contentDescription = "Sync now",
                    tint = if (uiState.tunnelRunning) FencepostColors.Cyan else FencepostColors.Offline
                )
            }
        }

        if (uiState.bannerMessage != null) {
            Box(modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp)) {
                StatusBanner(
                    message = uiState.bannerMessage,
                    isError = uiState.bannerIsError,
                    onDismiss = onDismissBanner
                )
            }
        }

        TabRow(
            selectedTabIndex = tabIndex,
            containerColor = Color.Transparent,
            contentColor = FencepostColors.Cyan,
            modifier = Modifier.padding(horizontal = 12.dp)
        ) {
            Tab(selected = tabIndex == 0, onClick = { tabIndex = 0 }, text = { Text("Mesh") })
            Tab(selected = tabIndex == 1, onClick = { tabIndex = 1 }, text = { Text("Diagnostics") })
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (tabIndex == 0) {
                // Connection toggle card.
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                    border = BorderStroke(1.dp, stateColor.copy(alpha = 0.4f))
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(
                                        modifier = Modifier
                                            .size(9.dp)
                                            .clip(CircleShape)
                                            .background(stateColor)
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        stateLabel,
                                        color = stateColor,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 15.sp
                                    )
                                }
                                if (st.ipv4.isNotBlank()) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier.clickable {
                                            clipboard.setText(AnnotatedString(st.ipv4))
                                            onCopied("Copied ${st.ipv4}")
                                        }
                                    ) {
                                        Text(
                                            st.ipv4,
                                            color = FencepostColors.TextPrimary,
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 20.sp,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        Spacer(Modifier.width(8.dp))
                                        Icon(
                                            Icons.Default.ContentCopy,
                                            contentDescription = "Copy IP",
                                            tint = FencepostColors.TextMuted,
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                            }
                            Button(
                                onClick = onToggleVpn,
                                enabled = !uiState.busy,
                                shape = CircleShape,
                                modifier = Modifier.size(62.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = if (uiState.tunnelRunning) FencepostColors.Danger.copy(alpha = 0.2f) else FencepostColors.Cyan
                                ),
                                border = BorderStroke(
                                    1.5.dp,
                                    if (uiState.tunnelRunning) FencepostColors.Danger else FencepostColors.CyanSoft
                                )
                            ) {
                                Icon(
                                    Icons.Default.PowerSettingsNew,
                                    contentDescription = if (uiState.tunnelRunning) "Disconnect" else "Connect",
                                    tint = if (uiState.tunnelRunning) FencepostColors.Danger else Color(0xFF04131E),
                                    modifier = Modifier.size(28.dp)
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            InfoPill("MeshDNS", st.meshDnsIp, Modifier.weight(1f))
                            InfoPill("Peers", "${st.peerList.size}", Modifier.weight(0.6f))
                        }
                    }
                }

                // Strata cluster selector.
                if (st.strataClusters.isNotEmpty()) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                        border = BorderStroke(1.dp, FencepostColors.Border)
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.Dns, contentDescription = null, tint = FencepostColors.Cyan, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Strata Cluster (*.strata.local)", color = FencepostColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                            }
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                st.strataClusters.forEach { cluster ->
                                    FilterChip(
                                        selected = cluster.name == st.activeCluster,
                                        onClick = { onSelectStrataCluster(cluster.name) },
                                        enabled = uiState.tunnelRunning && !uiState.busy,
                                        label = { Text(cluster.name) },
                                        colors = FilterChipDefaults.filterChipColors(
                                            selectedContainerColor = FencepostColors.Cyan.copy(alpha = 0.2f),
                                            selectedLabelColor = FencepostColors.CyanSoft
                                        )
                                    )
                                }
                            }
                        }
                    }
                }

                // Exit node selector.
                val exitNodes = st.peerList.filter { it.exitNode }
                if (exitNodes.isNotEmpty() || st.exitNode.isNotBlank()) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                        border = BorderStroke(1.dp, FencepostColors.Border)
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.Tune, contentDescription = null, tint = FencepostColors.Cyan, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Exit Node", color = FencepostColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                            }
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FilterChip(
                                    selected = st.exitNode.isBlank(),
                                    onClick = { onSelectExitNode("none") },
                                    enabled = !uiState.busy,
                                    label = { Text("None (Split Tunnel)") }
                                )
                                exitNodes.forEach { node ->
                                    val selected = st.exitNode == node.id || st.exitNode.equals(node.hostname, ignoreCase = true)
                                    FilterChip(
                                        selected = selected,
                                        onClick = { onSelectExitNode(node.id) },
                                        enabled = !uiState.busy,
                                        label = { Text(node.hostname) }
                                    )
                                }
                            }
                        }
                    }
                }

                // Ping result.
                if (uiState.lastPingResult != null) {
                    Text(
                        uiState.lastPingResult,
                        color = FencepostColors.CyanSoft,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(FencepostColors.SurfaceElevated)
                            .border(1.dp, FencepostColors.Border, RoundedCornerShape(10.dp))
                            .padding(12.dp)
                    )
                }

                // Peers list.
                Text("Peers", color = FencepostColors.TextMuted, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                if (st.peerList.isEmpty()) {
                    Text("No peers discovered yet.", color = FencepostColors.TextMuted, fontSize = 13.sp)
                } else {
                    st.peerList.forEach { peer ->
                        PeerCard(
                            peer = peer,
                            canPing = uiState.tunnelRunning,
                            onPing = { onPingPeer(peer.id.ifBlank { peer.hostname }) }
                        )
                    }
                }
            } else {
                // Diagnostics & Settings tab.
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                    border = BorderStroke(1.dp, FencepostColors.Border)
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Tunnel Details", color = FencepostColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                        DiagRow("Control URL", st.controlUrl)
                        DiagRow("Node ID", st.nodeId)
                        DiagRow("Domain", st.domain)
                        DiagRow("Version", st.version)
                        DiagRow("Reflexive", st.reflexiveEndpoint.ifBlank { "—" })
                        DiagRow("NAT Mapping", st.natMapping.ifBlank { "—" })
                        DiagRow("Data Plane", if (st.dataPlaneActive) "active (${st.dataPlanePeers} peer(s))" else st.dataPlane.ifBlank { "inactive" })
                        if (st.dnsDomains.isNotEmpty()) {
                            DiagRow("Split DNS", st.dnsDomains.joinToString(", "))
                        }
                        if (st.routes.isNotEmpty()) {
                            DiagRow("Routes", st.routes.joinToString(", "))
                        }
                        if (st.lastError.isNotBlank()) {
                            DiagRow("Last Error", st.lastError)
                        }
                    }
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                    border = BorderStroke(1.dp, FencepostColors.Border)
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Recent Events", color = FencepostColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                        if (uiState.logs.isEmpty()) {
                            Text("No events yet.", color = FencepostColors.TextMuted, fontSize = 12.sp)
                        } else {
                            val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
                            uiState.logs.asReversed().take(20).forEach { entry ->
                                Text(
                                    "[${fmt.format(Date(entry.timestamp))}] ${entry.message}",
                                    color = if (entry.level == "error") FencepostColors.Danger else FencepostColors.TextMuted,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }
                }

                OutlinedButton(
                    onClick = { showResetDialog = true },
                    enabled = !uiState.busy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, FencepostColors.Danger.copy(alpha = 0.6f))
                ) {
                    Icon(Icons.Default.DeleteOutline, contentDescription = null, tint = FencepostColors.Danger)
                    Spacer(Modifier.width(8.dp))
                    Text("Leave Network & Reset Device", color = FencepostColors.Danger)
                }
            }
        }
    }
}

@Composable
private fun InfoPill(label: String, value: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(FencepostColors.SurfaceElevated)
            .padding(horizontal = 12.dp, vertical = 8.dp)
    ) {
        Text(label, color = FencepostColors.TextMuted, fontSize = 11.sp)
        Text(value, color = FencepostColors.TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 13.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun PeerCard(peer: PeerUi, canPing: Boolean, onPing: () -> Unit) {
    val pathColor = when (peer.path.lowercase(Locale.US)) {
        "lan" -> FencepostColors.Connected
        "wan" -> FencepostColors.Cyan
        "relay" -> FencepostColors.Warning
        else -> FencepostColors.Offline
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
        border = BorderStroke(1.dp, FencepostColors.Border)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(peer.hostname, color = FencepostColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                Text(
                    peer.ipv4.ifBlank { "—" },
                    color = FencepostColors.TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (peer.path.isNotBlank()) {
                        Text(
                            peer.path.uppercase(Locale.US) + if (peer.rttMs > 0) " ${peer.rttMs}ms" else "",
                            color = pathColor,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    if (peer.exitNode) {
                        Text("EXIT", color = FencepostColors.CyanSoft, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                    }
                    if (peer.advertiseRoutes.isNotEmpty()) {
                        Text(peer.advertiseRoutes.joinToString(","), color = FencepostColors.TextMuted, fontSize = 10.sp)
                    }
                }
            }
            IconButton(onClick = onPing, enabled = canPing) {
                Icon(
                    Icons.Default.NetworkPing,
                    contentDescription = "Ping ${peer.hostname}",
                    tint = if (canPing) FencepostColors.Cyan else FencepostColors.Offline
                )
            }
        }
    }
}

@Composable
private fun DiagRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, color = FencepostColors.TextMuted, fontSize = 12.sp, modifier = Modifier.width(108.dp))
        Text(
            value.ifBlank { "—" },
            color = FencepostColors.TextPrimary,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            modifier = Modifier.weight(1f)
        )
    }
}
