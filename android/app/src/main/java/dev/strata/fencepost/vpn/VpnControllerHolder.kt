package dev.strata.fencepost.vpn

import android.content.Context
import android.os.Build
import dev.strata.fencepost.mobile.fencepostmobile.Callback
import dev.strata.fencepost.mobile.fencepostmobile.Controller
import dev.strata.fencepost.mobile.fencepostmobile.Fencepostmobile
import dev.strata.fencepost.model.LogEntry
import dev.strata.fencepost.model.StatusParser
import dev.strata.fencepost.model.TunnelConfigUi
import dev.strata.fencepost.model.VpnUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import java.io.File

object VpnControllerHolder {
    private const val MAX_LOGS = 80

    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

    @Volatile
    private var controller: Controller? = null

    fun ensureInitialized(context: Context): Controller {
        controller?.let { return it }
        synchronized(this) {
            controller?.let { return it }
            val stateDir = File(context.applicationContext.filesDir, "fencepost")
            stateDir.mkdirs()
            val cb = object : Callback {
                override fun onStatusChanged(statusJSON: String?) {
                    val parsed = StatusParser.parseStatus(statusJSON)
                    _state.update { it.copy(status = parsed) }
                }

                override fun onLog(level: String?, message: String?) {
                    appendLog(level ?: "info", message ?: "")
                }
            }
            val created = Fencepostmobile.newController(stateDir.absolutePath, cb)
            controller = created
            val initial = StatusParser.parseStatus(created.statusJSON())
            _state.update { it.copy(status = initial) }
            return created
        }
    }

    fun setTunnelRunning(running: Boolean) {
        _state.update { it.copy(tunnelRunning = running) }
    }

    fun clearBanner() {
        _state.update { it.copy(bannerMessage = null, bannerIsError = false) }
    }

    fun showBanner(message: String, isError: Boolean = false) {
        _state.update { it.copy(bannerMessage = message, bannerIsError = isError) }
    }

    fun appendLog(level: String, message: String) {
        if (message.isBlank()) return
        val entry = LogEntry(System.currentTimeMillis(), level, message)
        _state.update { cur ->
            val next = (cur.logs + entry).takeLast(MAX_LOGS)
            cur.copy(logs = next)
        }
    }

    fun defaultHostname(): String {
        val raw = "${Build.MANUFACTURER}-${Build.MODEL}"
            .lowercase()
            .replace(Regex("[^a-z0-9-]+"), "-")
            .trim('-')
        return if (raw.isBlank()) "android-device" else raw.take(40)
    }

    fun readTunnelConfig(context: Context): TunnelConfigUi {
        val ctrl = ensureInitialized(context)
        return StatusParser.parseTunnelConfig(ctrl.tunnelConfigJSON())
    }

    suspend fun enrollInvite(context: Context, inviteLink: String, hostname: String): Result<Unit> =
        runBusy(context, "Enrolled with Fencepost control plane") { ctrl ->
            val raw = ctrl.enrollInvite(inviteLink.trim(), hostname.trim().ifBlank { defaultHostname() })
            _state.update { it.copy(status = StatusParser.parseStatus(raw)) }
        }

    suspend fun enrollAuthKey(
        context: Context,
        controlUrl: String,
        authKey: String,
        hostname: String
    ): Result<Unit> = runBusy(context, "Enrolled with auth key") { ctrl ->
        val raw = ctrl.enrollAuthKey(
            controlUrl.trim(),
            authKey.trim(),
            hostname.trim().ifBlank { defaultHostname() }
        )
        _state.update { it.copy(status = StatusParser.parseStatus(raw)) }
    }

    suspend fun syncNow(context: Context): Result<String> = withContext(Dispatchers.IO) {
        _state.update { it.copy(busy = true, bannerMessage = null) }
        runCatching {
            val ctrl = ensureInitialized(context)
            val msg = ctrl.syncNow()
            appendLog("info", msg)
            _state.update {
                it.copy(
                    busy = false,
                    status = StatusParser.parseStatus(ctrl.statusJSON()),
                    bannerMessage = msg.ifBlank { "Mesh netmap refreshed" },
                    bannerIsError = false
                )
            }
            msg
        }.onFailure { err ->
            appendLog("error", "Sync failed: ${err.message}")
            _state.update {
                it.copy(
                    busy = false,
                    bannerMessage = err.message ?: "Sync failed",
                    bannerIsError = true
                )
            }
        }
    }

    suspend fun pingPeer(context: Context, target: String): Result<String> = withContext(Dispatchers.IO) {
        _state.update { it.copy(lastPingResult = "Pinging $target…") }
        runCatching {
            val ctrl = ensureInitialized(context)
            val msg = ctrl.ping(target)
            appendLog("info", msg)
            _state.update { it.copy(lastPingResult = msg) }
            msg
        }.onFailure { err ->
            val msg = err.message ?: "Ping failed"
            appendLog("error", msg)
            _state.update { it.copy(lastPingResult = "Ping error: $msg") }
        }
    }

    suspend fun useStrataCluster(context: Context, cluster: String): Result<Unit> =
        runBusy(context, "Switched Strata cluster to $cluster") { ctrl ->
            val msg = ctrl.useStrataCluster(cluster)
            appendLog("info", msg)
            _state.update { it.copy(status = StatusParser.parseStatus(ctrl.statusJSON())) }
        }

    suspend fun useExitNode(context: Context, target: String): Result<Unit> =
        runBusy(context, if (target == "none") "Exit node cleared" else "Exit node set to $target") { ctrl ->
            val msg = ctrl.useExitNode(target)
            appendLog("info", msg)
            _state.update { it.copy(status = StatusParser.parseStatus(ctrl.statusJSON())) }
        }

    suspend fun resetEnrollment(context: Context): Result<Unit> =
        runBusy(context, "Enrollment cleared") { ctrl ->
            ctrl.resetEnrollment()
            _state.update {
                it.copy(
                    tunnelRunning = false,
                    lastPingResult = null,
                    status = StatusParser.parseStatus(ctrl.statusJSON())
                )
            }
        }

    private suspend fun runBusy(
        context: Context,
        successMessage: String,
        block: (Controller) -> Unit
    ): Result<Unit> = withContext(Dispatchers.IO) {
        _state.update { it.copy(busy = true, bannerMessage = null) }
        runCatching {
            val ctrl = ensureInitialized(context)
            block(ctrl)
            appendLog("info", successMessage)
            _state.update {
                it.copy(busy = false, bannerMessage = successMessage, bannerIsError = false)
            }
        }.onFailure { err ->
            val msg = err.message ?: "Operation failed"
            appendLog("error", msg)
            _state.update {
                it.copy(busy = false, bannerMessage = msg, bannerIsError = true)
            }
        }
    }
}
