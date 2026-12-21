package dev.strata.fencepost

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import dev.strata.fencepost.model.InvitePreview
import dev.strata.fencepost.model.StatusParser
import dev.strata.fencepost.ui.screens.DashboardScreen
import dev.strata.fencepost.ui.screens.JoinScreen
import dev.strata.fencepost.ui.screens.QrScannerScreen
import dev.strata.fencepost.ui.theme.FencepostTheme
import dev.strata.fencepost.vpn.FencepostVpnService
import dev.strata.fencepost.vpn.VpnControllerHolder
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private var pendingInviteState = mutableStateOf<InvitePreview?>(null)
    private var showScannerState = mutableStateOf(false)

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            FencepostVpnService.connect(this)
        } else {
            VpnControllerHolder.showBanner("VPN permission was denied.", isError = true)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission */ }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            showScannerState.value = true
        } else {
            VpnControllerHolder.showBanner("Camera permission is required to scan QR codes.", isError = true)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        VpnControllerHolder.ensureInitialized(this)
        requestNotificationPermissionIfNeeded()
        handleIncomingIntent(intent)

        setContent {
            FencepostTheme {
                val uiState by VpnControllerHolder.state.collectAsState()
                val pendingInvite by pendingInviteState
                val showScanner by showScannerState
                val scope = rememberCoroutineScope()
                val defaultHostname = remember { VpnControllerHolder.defaultHostname() }

                if (showScanner) {
                    QrScannerScreen(
                        onScanned = { code ->
                            showScannerState.value = false
                            pendingInviteState.value = StatusParser.parseInvitePreview(code)
                        },
                        onClose = { showScannerState.value = false }
                    )
                } else if (!uiState.status.enrolled) {
                    JoinScreen(
                        uiState = uiState,
                        defaultHostname = defaultHostname,
                        pendingInvite = pendingInvite,
                        onDismissPendingInvite = { pendingInviteState.value = null },
                        onConfirmPendingInvite = { invite ->
                            pendingInviteState.value = null
                            scope.launch {
                                val res = VpnControllerHolder.enrollInvite(this@MainActivity, invite.raw, defaultHostname)
                                if (res.isSuccess) {
                                    startVpnWithConsent()
                                }
                            }
                        },
                        onEnrollInvite = { link, host ->
                            scope.launch {
                                val res = VpnControllerHolder.enrollInvite(this@MainActivity, link, host)
                                if (res.isSuccess) {
                                    startVpnWithConsent()
                                }
                            }
                        },
                        onEnrollAuthKey = { url, key, host ->
                            scope.launch {
                                val res = VpnControllerHolder.enrollAuthKey(this@MainActivity, url, key, host)
                                if (res.isSuccess) {
                                    startVpnWithConsent()
                                }
                            }
                        },
                        onOpenScanner = { openScannerWithPermission() },
                        onDismissBanner = { VpnControllerHolder.clearBanner() }
                    )
                } else {
                    DashboardScreen(
                        uiState = uiState,
                        onToggleVpn = {
                            if (uiState.tunnelRunning) {
                                FencepostVpnService.disconnect(this@MainActivity)
                            } else {
                                startVpnWithConsent()
                            }
                        },
                        onSyncNow = {
                            scope.launch { VpnControllerHolder.syncNow(this@MainActivity) }
                        },
                        onPingPeer = { target ->
                            scope.launch { VpnControllerHolder.pingPeer(this@MainActivity, target) }
                        },
                        onSelectStrataCluster = { cluster ->
                            scope.launch { VpnControllerHolder.useStrataCluster(this@MainActivity, cluster) }
                        },
                        onSelectExitNode = { target ->
                            scope.launch {
                                val wasRunning = uiState.tunnelRunning
                                val res = VpnControllerHolder.useExitNode(this@MainActivity, target)
                                if (res.isSuccess && wasRunning) {
                                    FencepostVpnService.reconnect(this@MainActivity)
                                }
                            }
                        },
                        onResetEnrollment = {
                            scope.launch { VpnControllerHolder.resetEnrollment(this@MainActivity) }
                        },
                        onCopied = { msg -> VpnControllerHolder.showBanner(msg) },
                        onDismissBanner = { VpnControllerHolder.clearBanner() }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme.equals("fencepost", ignoreCase = true)) {
            pendingInviteState.value = StatusParser.parseInvitePreview(data.toString())
        }
    }

    private fun startVpnWithConsent() {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnPermissionLauncher.launch(prepare)
        } else {
            FencepostVpnService.connect(this)
        }
    }

    private fun openScannerWithPermission() {
        val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) {
            showScannerState.value = true
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
