package com.mlmvpn.scanner.engines.cottendns

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager
import com.mlmvpn.scanner.engines.slipnet.SlipNetDnsForwarder
import java.io.File

/**
 * CottenDns DNS-tunnel engine (EXEC).
 *
 * Runs the shipped `libcottendns_client.so` — a PIE Go binary (Android release from
 * WhiteDNS/CottenDns) — via the system linker with a TOML config, and bridges its
 * SOCKS5 port (`LISTEN_PORT` in the config) into the VPN TUN via Tun2SocksManager.
 *
 * CottenDns's Android distribution is a native .so (not a gomobile AAR), so unlike
 * SlipNet (which calls gomobile Java classes), this is an EXEC engine like the app's
 * aether/tor/lyrebird: the binary runs as a process, exposes a local SOCKS5 proxy,
 * and Tun2SocksManager routes the VPN TUN through it.
 *
 * **DNS self-loop fix:** CottenDns runs as a separate child process — VpnService.protect()
 * cannot reach its sockets. Its DNS queries to the configured resolver enter the TUN,
 * bridge into CottenDns's own SOCKS port, and loop (the 5-10s/100KB symptom). The fix:
 * before launching the binary, rewrite the TOML's DNS resolver field to point at a local
 * SlipNetDnsForwarder (127.0.0.1:<port>, loopback bypasses the TUN). The forwarder
 * protect()s its outbound socket to the real resolver, so the queries leave by the
 * physical network. The TOML field for the resolver is matched across common names
 * (RESOLVER, UPSTREAM_DNS, DNS_SERVER, DNS_ADDR, UPSTREAM, SERVER_DNS); if none match,
 * the engine falls back to the original config (slow but functional).
 */
object CottenDnsEngine {
    private const val TAG = "CottenDnsEngine"
    private const val DEFAULT_SOCKS_PORT = 1080
    private const val LIB = "libcottendns_client.so"

    @Volatile private var process: Process? = null

    /** Write the TOML config, run the client via the linker, bridge SOCKS→TUN. */
    fun start(context: Context, configToml: String, tunFd: ParcelFileDescriptor): Boolean {
        if (process != null) { Log.w(TAG, "already running"); return true }

        // Parse LISTEN_PORT from the TOML (the client listens there as a SOCKS5 proxy).
        val socksPort = Regex("""LISTEN_PORT\s*=\s*(\d+)""").find(configToml)
            ?.groupValues?.get(1)?.toIntOrNull() ?: DEFAULT_SOCKS_PORT

        // Rewrite the DNS resolver in the TOML to a local forwarder so CottenDns's DNS
        // queries bypass the TUN instead of looping through its own SOCKS port.
        val effectiveToml = rewriteResolver(configToml)

        val configFile = File(context.filesDir, "cotten_config.toml")
        configFile.writeText(effectiveToml)

        // Run the PIE .so via the system linker — the only way Android allows exec'ing a
        // shipped binary on targetSdk >= 29 (W^X). nativeLibraryDir is where jniLibs land.
        val nativeDir = context.applicationInfo.nativeLibraryDir
        val linker = if (android.os.Process.is64Bit()) "/system/bin/linker64" else "/system/bin/linker"
        val pb = ProcessBuilder(linker, "$nativeDir/$LIB", "-config", configFile.absolutePath)
            .redirectErrorStream(true)
        process = pb.start()
        Log.i(TAG, "CottenDns client launched (socks=$socksPort, config=${configFile.absolutePath})")
        return Tun2SocksManager.start(tunFd, socksPort)
    }

    /**
     * Find the DNS resolver in the TOML and replace it with a local forwarder address.
     * Returns the original TOML unchanged if no resolver field is recognised.
     */
    private fun rewriteResolver(toml: String): String {
        // Common field names for the DNS resolver across DNS-tunnel client TOML configs.
        // The value is an IP address, optionally with :port (default 53).
        val resolverRe = Regex(
            """(?i)^\s*(RESOLVER|UPSTREAM_DNS|DNS_SERVER|DNS_ADDR|UPSTREAM|SERVER_DNS)\s*=\s*"((?:\d{1,3}\.){3}\d{1,3}(?::\d+)?)"\s*$""",
            RegexOption.MULTILINE
        )
        val match = resolverRe.find(toml) ?: run {
            Log.i(TAG, "no DNS resolver field found in TOML; using original config")
            return toml
        }
        val originalResolver = match.groupValues[2]
        // Start the forwarder with the original resolver as upstream.
        val forwarderAddr = SlipNetDnsForwarder.start(originalResolver) ?: run {
            Log.w(TAG, "DNS forwarder could not bind; using original resolver in config")
            return toml
        }
        val rewritten = toml.replaceRange(match.range, "${match.groupValues[1]} = \"$forwarderAddr\"")
        Log.i(TAG, "rewrote DNS resolver: $originalResolver -> $forwarderAddr")
        return rewritten
    }

    fun stop() {
        process?.destroyForcibly()
        process = null
        runCatching { SlipNetDnsForwarder.stop() }
        Tun2SocksManager.stop()
    }

    fun isRunning(): Boolean = process?.isAlive == true
}
