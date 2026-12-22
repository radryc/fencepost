package dev.strata.fencepost.model

import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject

data class PeerUi(
    val id: String,
    val hostname: String,
    val ipv4: String = "",
    val ipv6: String = "",
    val os: String = "",
    val tags: List<String> = emptyList(),
    val path: String = "",
    val pathEndpoint: String = "",
    val rttMs: Int = 0,
    val clusterName: String = "",
    val advertiseRoutes: List<String> = emptyList(),
    val exitNode: Boolean = false
)

data class StrataClusterUi(
    val name: String,
    val ipv4: String = "",
    val connectorHostname: String = "",
    val connectors: Int = 0
)

data class DaemonStatusUi(
    val version: String = "",
    val enrolled: Boolean = false,
    val controlUrl: String = "",
    val tenantId: String = "",
    val networkId: String = "",
    val nodeId: String = "",
    val hostname: String = "",
    val ipv4: String = "",
    val domain: String = "fp.internal",
    val meshDnsIp: String = "100.120.0.53",
    val peers: Int = 0,
    val peerList: List<PeerUi> = emptyList(),
    val connected: Boolean = false,
    val revoked: Boolean = false,
    val keyRejected: Boolean = false,
    val cacheExpired: Boolean = false,
    val lastError: String = "",
    val reflexiveEndpoint: String = "",
    val natMapping: String = "",
    val dataPlaneActive: Boolean = false,
    val dataPlanePeers: Int = 0,
    val dataPlane: String = "",
    val dnsDomains: List<String> = emptyList(),
    val routes: List<String> = emptyList(),
    val activeCluster: String = "",
    val strataClusters: List<StrataClusterUi> = emptyList(),
    val exitNode: String = ""
)

data class TunnelConfigUi(
    val ipv4: String,
    val prefixLength: Int = 32,
    val mtu: Int = 1280,
    val dnsServer: String = "100.120.0.53",
    val searchDomains: List<String> = listOf("fp.internal", "strata.local", "strata.internal"),
    val routes: List<String> = listOf("100.120.0.0/13"),
    val exitNodeActive: Boolean = false
)

data class InvitePreview(
    val raw: String,
    val controlHost: String,
    val tenant: String
)

data class LogEntry(
    val timestamp: Long,
    val level: String,
    val message: String
)

data class VpnUiState(
    val status: DaemonStatusUi = DaemonStatusUi(),
    val tunnelRunning: Boolean = false,
    val busy: Boolean = false,
    val bannerMessage: String? = null,
    val bannerIsError: Boolean = false,
    val lastPingResult: String? = null,
    val logs: List<LogEntry> = emptyList()
)

object StatusParser {
    fun parseStatus(raw: String?): DaemonStatusUi {
        if (raw.isNullOrBlank()) return DaemonStatusUi()
        return runCatching {
            val o = JSONObject(raw)
            val peerList = mutableListOf<PeerUi>()
            val peersArr = o.optJSONArray("peerList")
            if (peersArr != null) {
                for (i in 0 until peersArr.length()) {
                    val p = peersArr.optJSONObject(i) ?: continue
                    peerList.add(
                        PeerUi(
                            id = p.optString("id"),
                            hostname = p.optString("hostname"),
                            ipv4 = p.optString("ipv4"),
                            ipv6 = p.optString("ipv6"),
                            os = p.optString("os"),
                            tags = p.optJSONArray("tags").toStringList(),
                            path = p.optString("path"),
                            pathEndpoint = p.optString("pathEndpoint"),
                            rttMs = p.optInt("rttMs", 0),
                            clusterName = p.optString("clusterName"),
                            advertiseRoutes = p.optJSONArray("advertiseRoutes").toStringList(),
                            exitNode = p.optBoolean("exitNode", false)
                        )
                    )
                }
            }
            val clusters = mutableListOf<StrataClusterUi>()
            val clusterArr = o.optJSONArray("strataClusters")
            if (clusterArr != null) {
                for (i in 0 until clusterArr.length()) {
                    val c = clusterArr.optJSONObject(i) ?: continue
                    clusters.add(
                        StrataClusterUi(
                            name = c.optString("name"),
                            ipv4 = c.optString("ipv4"),
                            connectorHostname = c.optString("connectorHostname"),
                            connectors = c.optInt("connectors", 0)
                        )
                    )
                }
            }
            DaemonStatusUi(
                version = o.optString("version"),
                enrolled = o.optBoolean("enrolled", false),
                controlUrl = o.optString("controlUrl"),
                tenantId = o.optString("tenantId"),
                networkId = o.optString("networkId"),
                nodeId = o.optString("nodeId"),
                hostname = o.optString("hostname"),
                ipv4 = o.optString("ipv4"),
                domain = o.optString("domain", "fp.internal").ifBlank { "fp.internal" },
                meshDnsIp = o.optString("meshDnsIp", "100.120.0.53")
                    .ifBlank { "100.120.0.53" },
                peers = o.optInt("peers", peerList.size),
                peerList = peerList,
                connected = o.optBoolean("connected", false),
                revoked = o.optBoolean("revoked", false),
                keyRejected = o.optBoolean("keyRejected", false),
                cacheExpired = o.optBoolean("cacheExpired", false),
                lastError = o.optString("lastError"),
                reflexiveEndpoint = o.optString("reflexiveEndpoint"),
                natMapping = o.optString("natMapping"),
                dataPlaneActive = o.optBoolean("dataPlaneActive", false),
                dataPlanePeers = o.optInt("dataPlanePeers", 0),
                dataPlane = o.optString("dataPlane"),
                dnsDomains = o.optJSONArray("dnsDomains").toStringList(),
                routes = o.optJSONArray("routes").toStringList(),
                activeCluster = o.optString("activeCluster"),
                strataClusters = clusters,
                exitNode = o.optString("exitNode")
            )
        }.getOrElse { DaemonStatusUi(lastError = it.message ?: "Failed to parse status") }
    }

    fun parseTunnelConfig(raw: String): TunnelConfigUi {
        val o = JSONObject(raw)
        return TunnelConfigUi(
            ipv4 = o.optString("ipv4"),
            prefixLength = o.optInt("prefixLength", 32),
            mtu = o.optInt("mtu", 1280),
            dnsServer = o.optString("dnsServer", "100.120.0.53").ifBlank { "100.120.0.53" },
            searchDomains = o.optJSONArray("searchDomains").toStringList()
                .ifEmpty { listOf("fp.internal", "strata.local", "strata.internal") },
            routes = o.optJSONArray("routes").toStringList()
                .ifEmpty { listOf("100.120.0.0/13") },
            exitNodeActive = o.optBoolean("exitNodeActive", false)
        )
    }

    fun parseInvitePreview(raw: String): InvitePreview {
        val trimmed = raw.trim()
        val parsed = runCatching {
            val uri = java.net.URI(trimmed)
            val params = (uri.rawQuery ?: "")
                .split('&')
                .mapNotNull { part ->
                    val idx = part.indexOf('=')
                    if (idx <= 0) null
                    else java.net.URLDecoder.decode(part.substring(0, idx), "UTF-8") to
                        java.net.URLDecoder.decode(part.substring(idx + 1), "UTF-8")
                }.toMap()
            val control = params["control"] ?: params["controlUrl"] ?: params["server"] ?: ""
            val controlHost = runCatching {
                val cu = java.net.URI(if (control.contains("://")) control else "https://$control")
                cu.host ?: control
            }.getOrDefault(control)
            val tenant = params["tenant"] ?: params["tenantId"] ?: "default"
            InvitePreview(
                raw = trimmed,
                controlHost = controlHost.ifBlank { uri.host ?: "(specified in invite)" },
                tenant = tenant.ifBlank { "default" }
            )
        }
        return parsed.getOrElse {
            // Fallback for Android Uri or bare token strings.
            val host = runCatching { Uri.parse(trimmed).getQueryParameter("control") }.getOrNull().orEmpty()
            InvitePreview(
                raw = trimmed,
                controlHost = host.ifBlank { "(specified in invite)" },
                tenant = "default"
            )
        }
    }

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        val out = ArrayList<String>(length())
        for (i in 0 until length()) {
            val s = optString(i)
            if (!s.isNullOrBlank()) out.add(s)
        }
        return out
    }
}
