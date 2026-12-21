package dev.strata.fencepost.vpn

import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class FencepostTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val state = VpnControllerHolder.state.value
        val ctrl = VpnControllerHolder.ensureInitialized(this)
        if (!ctrl.isEnrolled()) {
            refreshTile()
            return
        }
        if (state.tunnelRunning) {
            FencepostVpnService.disconnect(this)
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                prepare.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        android.app.PendingIntent.getActivity(
                            this,
                            0,
                            prepare,
                            android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                        )
                    )
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(prepare)
                }
            } else {
                FencepostVpnService.connect(this)
            }
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val ui = VpnControllerHolder.state.value
        tile.label = "Fencepost"
        tile.state = when {
            !ui.status.enrolled -> Tile.STATE_UNAVAILABLE
            ui.tunnelRunning -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                !ui.status.enrolled -> "Not enrolled"
                ui.tunnelRunning && ui.status.ipv4.isNotBlank() -> ui.status.ipv4
                ui.tunnelRunning -> "Connected"
                else -> "Disconnected"
            }
        }
        tile.updateTile()
    }
}
