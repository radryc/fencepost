package dev.strata.fencepost.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import dev.strata.fencepost.MainActivity
import dev.strata.fencepost.R
import java.net.Inet4Address
import java.util.concurrent.Executors

class FencepostVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "dev.strata.fencepost.action.CONNECT"
        const val ACTION_DISCONNECT = "dev.strata.fencepost.action.DISCONNECT"
        const val ACTION_RECONNECT = "dev.strata.fencepost.action.RECONNECT"

        private const val CHANNEL_ID = "fencepost_vpn"
        private const val NOTIFICATION_ID = 41820

        fun connect(context: Context) {
            val intent = Intent(context, FencepostVpnService::class.java).setAction(ACTION_CONNECT)
            context.startForegroundService(intent)
        }

        fun disconnect(context: Context) {
            val intent = Intent(context, FencepostVpnService::class.java).setAction(ACTION_DISCONNECT)
            context.startService(intent)
        }

        fun reconnect(context: Context) {
            val intent = Intent(context, FencepostVpnService::class.java).setAction(ACTION_RECONNECT)
            context.startForegroundService(intent)
        }
    }

    private val executor = Executors.newSingleThreadExecutor()
    private var vpnInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                executor.execute {
                    stopTunnel()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_RECONNECT -> {
                startForeground(NOTIFICATION_ID, buildNotification("Reconnecting…"))
                executor.execute {
                    stopTunnel()
                    startTunnel()
                }
                return START_STICKY
            }
            else -> {
                startForeground(NOTIFICATION_ID, buildNotification("Connecting…"))
                executor.execute {
                    startTunnel()
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        executor.execute {
            stopTunnel()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun startTunnel() {
        val ctrl = VpnControllerHolder.ensureInitialized(this)
        if (!ctrl.isEnrolled()) {
            VpnControllerHolder.showBanner("Enroll this device before connecting.", isError = true)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        if (vpnInterface != null) {
            return
        }
        try {
            val tc = VpnControllerHolder.readTunnelConfig(this)
            val upstreamDnsCsv = collectSystemDnsCsv()

            val builder = Builder()
                .setSession("Fencepost")
                .setMtu(tc.mtu)
                .addAddress(tc.ipv4, tc.prefixLength)
                .addDnsServer(tc.dnsServer)

            tc.searchDomains.forEach { domain ->
                runCatching { builder.addSearchDomain(domain) }
            }
            tc.routes.forEach { cidr ->
                val parts = cidr.split('/')
                if (parts.size == 2) {
                    val prefix = parts[1].toIntOrNull()
                    if (prefix != null) {
                        runCatching { builder.addRoute(parts[0], prefix) }
                    }
                }
            }
            // Prevent our own WireGuard/control-plane sockets from routing back into the TUN.
            runCatching { builder.addDisallowedApplication(packageName) }

            val pfd = builder.establish()
                ?: error("Android denied VPN interface creation. Please approve the VPN prompt.")
            vpnInterface = pfd
            val fd = pfd.detachFd()
            // After detachFd(), Go owns closing the fd.
            vpnInterface = null

            ctrl.start(fd.toLong(), upstreamDnsCsv)
            VpnControllerHolder.setTunnelRunning(true)
            VpnControllerHolder.appendLog(
                "info",
                "VPN established (${tc.ipv4}, DNS ${tc.dnsServer}, ${tc.routes.size} route(s))"
            )
            registerNetworkWatcher()
            updateNotification("Connected · ${tc.ipv4}")
        } catch (err: Throwable) {
            val msg = err.message ?: "Failed to start VPN"
            VpnControllerHolder.appendLog("error", msg)
            VpnControllerHolder.showBanner(msg, isError = true)
            VpnControllerHolder.setTunnelRunning(false)
            runCatching { vpnInterface?.close() }
            vpnInterface = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun stopTunnel() {
        unregisterNetworkWatcher()
        runCatching {
            val ctrl = VpnControllerHolder.ensureInitialized(this)
            ctrl.stop()
        }
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        VpnControllerHolder.setTunnelRunning(false)
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val dnsCsv = collectSystemDnsCsv(network)
                VpnControllerHolder.ensureInitialized(this@FencepostVpnService).updateNetwork(dnsCsv)
                VpnControllerHolder.appendLog("info", "Network changed; refreshing endpoints")
            }

            override fun onLost(network: Network) {
                val dnsCsv = collectSystemDnsCsv()
                VpnControllerHolder.ensureInitialized(this@FencepostVpnService).updateNetwork(dnsCsv)
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
        networkCallback = null
    }

    private fun collectSystemDnsCsv(preferred: Network? = null): String {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return ""
        val net = preferred ?: cm.activeNetwork ?: return ""
        val props = cm.getLinkProperties(net) ?: return ""
        return props.dnsServers
            .filterIsInstance<Inet4Address>()
            .mapNotNull { it.hostAddress }
            .filterNot { it.startsWith("100.120.") }
            .joinToString(",")
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, FencepostVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_fencepost_qs)
            .setContentTitle("Fencepost VPN")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, "Disconnect", stopIntent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }
}
