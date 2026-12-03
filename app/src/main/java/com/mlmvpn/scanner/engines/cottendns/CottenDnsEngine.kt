package com.mlmvpn.scanner.engines.cottendns

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager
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
 * First draft: no wait-for-SOCKS-up (Tun2SocksManager.start is called immediately
 * after launch; if the client's SOCKS port isn't up yet, the first packets retry).
 */
object CottenDnsEngine {
    private const val TAG = "CottenDnsEngine"
    private const val DEFAULT_SOCKS_PORT = 1080
    private const val LIB = "libcottendns_client.so"

    @Volatile private var process: Process? = null

    /** Write the TOML config, run the client via the linker, bridge SOCKS→TUN. */
    fun start(context: Context, configToml: String, tunFd: ParcelFileDescriptor): Boolean {
        if (process != null) { Log.w(TAG, "already running"); return true }
        val configFile = File(context.filesDir, "cotten_config.toml")
        configFile.writeText(configToml)
        // Parse LISTEN_PORT from the TOML (the client listens there as a SOCKS5 proxy).
        val socksPort = Regex("""LISTEN_PORT\s*=\s*(\d+)""").find(configToml)
            ?.groupValues?.get(1)?.toIntOrNull() ?: DEFAULT_SOCKS_PORT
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

    fun stop() {
        process?.destroyForcibly()
        process = null
        Tun2SocksManager.stop()
    }

    fun isRunning(): Boolean = process?.isAlive == true
}
