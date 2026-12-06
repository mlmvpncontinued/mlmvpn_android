package com.mlmvpn.scanner.engines.veepn

import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager

/**
 * VeePN engine: fetches the region's HTTPS-CONNECT proxy servers, starts the local SOCKS5→CONNECT
 * relay ([VeePnTunnel]) on 10812, and bridges the VPN TUN onto it via Tun2SocksManager -- the same
 * pattern SlipNet/Zapret use. connectedNodeId = "veepn".
 */
object VeePnEngine {
    private const val TAG = "VeePnEngine"
    const val NODE_ID = "veepn"

    fun start(tunFd: ParcelFileDescriptor, region: String): Boolean {
        return try {
            val servers = VeePnApi.serverList(region)
            VeePnTunnel.servers = servers
            if (!VeePnTunnel.start(VeePnTunnel.DEFAULT_PORT)) {
                Log.e(TAG, "SOCKS relay failed to bind")
                return false
            }
            Log.i(TAG, "VeePN started (region=$region, ${servers.size} upstream servers)")
            Tun2SocksManager.start(tunFd, VeePnTunnel.DEFAULT_PORT)
        } catch (e: Exception) {
            Log.e(TAG, "start failed", e)
            stop()
            false
        }
    }

    fun stop() {
        runCatching { VeePnTunnel.stop() }
        runCatching { Tun2SocksManager.stop() }
    }
}
