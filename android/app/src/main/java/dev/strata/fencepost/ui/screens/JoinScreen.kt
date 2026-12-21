package dev.strata.fencepost.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.strata.fencepost.R
import dev.strata.fencepost.model.InvitePreview
import dev.strata.fencepost.model.VpnUiState
import dev.strata.fencepost.ui.theme.FencepostColors

@Composable
fun JoinScreen(
    uiState: VpnUiState,
    defaultHostname: String,
    pendingInvite: InvitePreview?,
    onDismissPendingInvite: () -> Unit,
    onConfirmPendingInvite: (InvitePreview) -> Unit,
    onEnrollInvite: (invite: String, hostname: String) -> Unit,
    onEnrollAuthKey: (controlUrl: String, authKey: String, hostname: String) -> Unit,
    onOpenScanner: () -> Unit,
    onDismissBanner: () -> Unit
) {
    var inviteInput by remember { mutableStateOf("") }
    var hostname by remember { mutableStateOf(defaultHostname) }
    var showAdvanced by remember { mutableStateOf(false) }
    var controlUrl by remember { mutableStateOf("") }
    var authKey by remember { mutableStateOf("") }

    if (pendingInvite != null) {
        AlertDialog(
            onDismissRequest = onDismissPendingInvite,
            containerColor = FencepostColors.Surface,
            title = { Text("Join Fencepost Mesh?", color = FencepostColors.TextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Verify the destination server and tenant before enrolling this device:",
                        color = FencepostColors.TextMuted,
                        fontSize = 14.sp
                    )
                    Text("Server: ${pendingInvite.controlHost}", color = FencepostColors.CyanSoft, fontWeight = FontWeight.SemiBold)
                    Text("Tenant: ${pendingInvite.tenant}", color = FencepostColors.TextPrimary)
                }
            },
            confirmButton = {
                Button(
                    onClick = { onConfirmPendingInvite(pendingInvite) },
                    colors = ButtonDefaults.buttonColors(containerColor = FencepostColors.Cyan)
                ) {
                    Text("Join Network", color = Color(0xFF04131E), fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissPendingInvite) {
                    Text("Cancel", color = FencepostColors.TextMuted)
                }
            }
        )
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0xFF0B2236), FencepostColors.Background, FencepostColors.Background)
                )
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 32.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Image(
                painter = painterResource(R.drawable.fencepost_logo),
                contentDescription = "Fencepost logo",
                modifier = Modifier
                    .size(96.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .border(1.dp, FencepostColors.Cyan.copy(alpha = 0.35f), RoundedCornerShape(22.dp))
            )
            Spacer(Modifier.height(16.dp))
            Text(
                text = "Fencepost VPN",
                color = FencepostColors.TextPrimary,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Zero-config peer-to-peer mesh VPN with embedded MeshDNS for your Strata and private networks.",
                color = FencepostColors.TextMuted,
                fontSize = 14.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 8.dp)
            )

            if (uiState.bannerMessage != null) {
                Spacer(Modifier.height(16.dp))
                StatusBanner(
                    message = uiState.bannerMessage,
                    isError = uiState.bannerIsError,
                    onDismiss = onDismissBanner
                )
            }

            Spacer(Modifier.height(24.dp))

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                border = androidx.compose.foundation.BorderStroke(1.dp, FencepostColors.Border)
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        "Join with Invite Link",
                        color = FencepostColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 16.sp
                    )
                    OutlinedTextField(
                        value = inviteInput,
                        onValueChange = { inviteInput = it },
                        label = { Text("Invite link (fencepost://join?...)") },
                        leadingIcon = { Icon(Icons.Default.Link, contentDescription = null, tint = FencepostColors.Cyan) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = fencepostFieldColors()
                    )
                    OutlinedTextField(
                        value = hostname,
                        onValueChange = { hostname = it },
                        label = { Text("Device hostname") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        colors = fencepostFieldColors()
                    )
                    Button(
                        onClick = { onEnrollInvite(inviteInput, hostname) },
                        enabled = !uiState.busy && inviteInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = FencepostColors.Cyan)
                    ) {
                        if (uiState.busy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = Color(0xFF04131E)
                            )
                        } else {
                            Text("Join Network", color = Color(0xFF04131E), fontWeight = FontWeight.Bold)
                        }
                    }

                    OutlinedButton(
                        onClick = onOpenScanner,
                        enabled = !uiState.busy,
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, FencepostColors.Cyan.copy(alpha = 0.6f))
                    ) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = null, tint = FencepostColors.Cyan)
                        Spacer(Modifier.width(8.dp))
                        Text("Scan Invite QR Code", color = FencepostColors.CyanSoft, fontWeight = FontWeight.Medium)
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = FencepostColors.Surface),
                border = androidx.compose.foundation.BorderStroke(1.dp, FencepostColors.Border)
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    TextButton(
                        onClick = { showAdvanced = !showAdvanced },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.Key, contentDescription = null, tint = FencepostColors.TextMuted, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Advanced: Control URL & Auth Key", color = FencepostColors.TextPrimary)
                            }
                            Icon(
                                if (showAdvanced) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                                contentDescription = null,
                                tint = FencepostColors.TextMuted
                            )
                        }
                    }
                    AnimatedVisibility(visible = showAdvanced) {
                        Column(
                            modifier = Modifier.padding(top = 8.dp, start = 4.dp, end = 4.dp, bottom = 4.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            OutlinedTextField(
                                value = controlUrl,
                                onValueChange = { controlUrl = it },
                                label = { Text("Control URL (https://vpn.example.com)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                colors = fencepostFieldColors()
                            )
                            OutlinedTextField(
                                value = authKey,
                                onValueChange = { authKey = it },
                                label = { Text("Auth Key") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                colors = fencepostFieldColors()
                            )
                            Button(
                                onClick = { onEnrollAuthKey(controlUrl, authKey, hostname) },
                                enabled = !uiState.busy && controlUrl.isNotBlank() && authKey.isNotBlank(),
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(10.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = FencepostColors.SurfaceElevated)
                            ) {
                                Text("Enroll with Auth Key", color = FencepostColors.CyanSoft)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun StatusBanner(message: String, isError: Boolean, onDismiss: () -> Unit) {
    val accent = if (isError) FencepostColors.Danger else FencepostColors.Connected
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(accent.copy(alpha = 0.14f))
            .border(1.dp, accent.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = message,
            color = if (isError) Color(0xFFFFB4B4) else Color(0xFFA7F3D0),
            fontSize = 13.sp,
            modifier = Modifier.weight(1f)
        )
        TextButton(onClick = onDismiss) {
            Text("OK", color = FencepostColors.TextPrimary, fontSize = 12.sp)
        }
    }
}

@Composable
internal fun fencepostFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = FencepostColors.Cyan,
    unfocusedBorderColor = FencepostColors.Border,
    focusedTextColor = FencepostColors.TextPrimary,
    unfocusedTextColor = FencepostColors.TextPrimary,
    focusedLabelColor = FencepostColors.Cyan,
    unfocusedLabelColor = FencepostColors.TextMuted,
    cursorColor = FencepostColors.Cyan
)
