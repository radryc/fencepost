package dev.strata.fencepost

import dev.strata.fencepost.model.StatusParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StatusParserTest {
    @Test
    fun parseStatusExtractsPeersAndClusters() {
        val raw = """
            {
              "version": "0.1.0-dev",
              "enrolled": true,
              "controlUrl": "https://vpn.example.com",
              "tenantId": "acme",
              "networkId": "default",
              "nodeId": "phone-1",
              "hostname": "pixel",
              "ipv4": "100.120.0.15",
              "domain": "fp.internal",
              "meshDnsIp": "100.120.0.53",
              "connected": true,
              "peers": 1,
              "dataPlaneActive": true,
              "activeCluster": "strata-dev",
              "peerList": [
                {
                  "id": "gw-1",
                  "hostname": "connector-strata-dev",
                  "ipv4": "100.120.0.1",
                  "path": "lan",
                  "rttMs": 2,
                  "exitNode": false,
                  "advertiseRoutes": ["10.20.0.0/16"]
                }
              ],
              "strataClusters": [
                {"name": "strata-dev", "ipv4": "100.120.0.1", "connectors": 1}
              ]
            }
        """.trimIndent()

        val st = StatusParser.parseStatus(raw)
        assertTrue(st.enrolled)
        assertTrue(st.connected)
        assertEquals("100.120.0.15", st.ipv4)
        assertEquals("100.120.0.53", st.meshDnsIp)
        assertEquals(1, st.peerList.size)
        assertEquals("lan", st.peerList[0].path)
        assertEquals(2, st.peerList[0].rttMs)
        assertEquals(listOf("10.20.0.0/16"), st.peerList[0].advertiseRoutes)
        assertEquals("strata-dev", st.strataClusters[0].name)
    }

    @Test
    fun parseTunnelConfigReadsRoutesAndExitFlag() {
        val raw = """
            {
              "ipv4": "100.120.0.42",
              "prefixLength": 32,
              "mtu": 1280,
              "dnsServer": "100.120.0.53",
              "searchDomains": ["fp.internal", "strata.local"],
              "routes": ["100.120.0.0/13", "0.0.0.0/0"],
              "exitNodeActive": true
            }
        """.trimIndent()

        val tc = StatusParser.parseTunnelConfig(raw)
        assertEquals("100.120.0.42", tc.ipv4)
        assertEquals(1280, tc.mtu)
        assertTrue(tc.exitNodeActive)
        assertEquals(2, tc.routes.size)
    }

    @Test
    fun parseInvitePreviewExtractsHostAndTenant() {
        val preview = StatusParser.parseInvitePreview(
            "fencepost://join?control=https%3A%2F%2Fvpn.example.com&tenant=acme&token=tok_123"
        )
        assertEquals("vpn.example.com", preview.controlHost)
        assertEquals("acme", preview.tenant)
    }
}
