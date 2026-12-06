package com.mlmvpn.scanner.engines.slipnet

import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager
import com.mlmvpn.scanner.importer.SlipNetDecryptor
import mobile.DnsttClient
import mobile.Mobile

/**
 * SlipNet DNS-tunnel engine.
 *
 * Decrypts a slipnet-enc:// config, starts the gomobile DNSTT core
 * (mobile.Mobile.newClient -> DnsttClient.start), and bridges its SOCKS5 port
 * into the VPN TUN via Tun2SocksManager (badvpn/lwIP).
 *
 * FIELD MAPPING (Pantegnos v20-v28 schema): version=0, tunnel type=1, name=2,
 * domain=3, resolvers=4, DNSTT public key=11, SOCKS5 server port=40.
 * Version 16 (an undocumented intermediate) may differ -- [Profile.isConnectable]
 * gates connect so an unknown version decrypts+displays but does not start.
 *
 * First draft: the gomobile method signatures beyond newClient/start/isRunning
 * are unverified (no javap available), so configuration setters are omitted.
 */
object SlipNetEngine {
    private const val TAG = "SlipNetEngine"
    private const val DEFAULT_SOCKS_PORT = 10808

    @Volatile private var client: DnsttClient? = null

    data class Profile(
        val version: String,
        val tunnelType: String,
        val name: String,
        val domain: String,
        val resolvers: String,
        val dnsttPubkey: String,
        val socks5Port: Int,
    ) {
        val isConnectable: Boolean get() = version in CONNECTABLE_VERSIONS
    }

    fun parse(config: String, password: String? = null): Profile {
        val parts = SlipNetDecryptor.rawFields(config, password)
        return Profile(
            version = parts.getOrElse(0) { "" },
            tunnelType = parts.getOrElse(1) { "" },
            name = parts.getOrElse(2) { "" },
            domain = parts.getOrElse(3) { "" },
            resolvers = parts.getOrElse(4) { "" },
            dnsttPubkey = parts.getOrElse(11) { "" },
            socks5Port = parts.getOrElse(40) { "" }.toIntOrNull() ?: DEFAULT_SOCKS_PORT,
        )
    }

    fun start(tunFd: ParcelFileDescriptor, profile: Profile): Boolean {
        if (!profile.isConnectable) {
            Log.w(TAG, "SlipNet profile version ${profile.version} not documented; refusing to start.")
            return false
        }
        if (client != null) { Log.w(TAG, "already running"); return true }
        // The gomobile DNSTT core opens its own UDP sockets to the resolvers and does not
        // protect() them, so they would re-enter the TUN and loop. Route the resolver
        // queries through a local protected forwarder (127.0.0.1 bypasses the TUN; the
        // forwarder protect()s its outbound socket to the real resolver). If the forwarder
        // binds, point the DNSTT client at it; if newClient then rejects the loopback form,
        // fall back to the original resolvers rather than fail to start.
        val forwarderAddr = SlipNetDnsForwarder.start(profile.resolvers)
        val resolverArg = forwarderAddr ?: profile.resolvers
        val c = try {
            Mobile.newClient(profile.domain, resolverArg, profile.dnsttPubkey, profile.tunnelType)
        } catch (e: Throwable) {
            Log.w(TAG, "newClient with forwarder resolver failed (${e.message}); falling back to original resolvers")
            Mobile.newClient(profile.domain, profile.resolvers, profile.dnsttPubkey, profile.tunnelType)
        }
        c.start()
        client = c
        Log.i(TAG, "SlipNet DnsttClient started (tunnel=${profile.tunnelType}, domain=${profile.domain}, socks=${profile.socks5Port}, resolver=${resolverArg})")
        return Tun2SocksManager.start(tunFd, profile.socks5Port)
    }

    fun stop() {
        client = null
        runCatching { SlipNetDnsForwarder.stop() }
        Tun2SocksManager.stop()
    }

    fun isRunning(): Boolean = client != null &&
        runCatching { client!!.isRunning() }.getOrDefault(false)

    private val CONNECTABLE_VERSIONS = setOf("1", "20", "21", "22", "23", "24", "25", "26", "27", "28")
}
