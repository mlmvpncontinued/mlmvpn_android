package com.mlmvpn.scanner.engines.cottendns

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager
import com.mlmvpn.scanner.engines.slipnet.SlipNetDnsForwarder
import java.io.File

/**
 * CottenDns engine accepting WhiteDNS exports:
 *  - client_config.toml  (used as-is; unknown keys are ignored by the client's TOML loader)
 *  - client_resolvers.txt (one IP/CIDR per line; passed via --resolvers)
 */
object CottenDnsEngine {
    private const val TAG = "CottenDnsEngine"
    private const val DEFAULT_SOCKS_PORT = 18000
    private const val LIB = "libcottendns_client.so"

    @Volatile private var process: Process? = null

    fun start(
        context: Context,
        configToml: String,
        tunFd: ParcelFileDescriptor,
        resolversText: String? = null,
    ): Boolean {
        if (process != null) { Log.w(TAG, "already running"); return true }

        val toml = normalize(configToml)

        // Required by the client; fail early with a clear message.
        if (!Regex("""(?m)^\s*DOMAINS\s*=\s*\[\s*".+?"""").containsMatchIn(toml)) {
            Log.e(TAG, "config missing DOMAINS"); return false
        }
        if (!Regex("""(?m)^\s*ENCRYPTION_KEY\s*=\s*"[^"]+"""").containsMatchIn(toml)) {
            Log.e(TAG, "config missing ENCRYPTION_KEY"); return false
        }

        val socksPort = Regex("""(?m)^\s*LISTEN_PORT\s*=\s*"?(\d+)"?""").find(toml)
            ?.groupValues?.get(1)?.toIntOrNull() ?: DEFAULT_SOCKS_PORT

        // Own working dir; all files the client needs sit side by side (as the project requires).
        val workDir = File(context.filesDir, "cottendns").apply { mkdirs() }
        val configFile = File(workDir, "client_config.toml").apply { writeText(toml) }
        val resolversFile = File(workDir, "client_resolvers.txt")

        if (resolversText != null) {
            resolversFile.writeText(applyForwarder(normalize(resolversText)))
        } else if (!resolversFile.exists()) {
            Log.w(TAG, "no resolvers supplied; client will use its own defaults/fail")
        }

        val nativeDir = context.applicationInfo.nativeLibraryDir
        val linker = if (android.os.Process.is64Bit()) "/system/bin/linker64" else "/system/bin/linker"
        val cmd = mutableListOf(linker, "$nativeDir/$LIB", "--config", configFile.absolutePath)
        if (resolversFile.exists()) { cmd += "--resolvers"; cmd += resolversFile.absolutePath }

        val p = ProcessBuilder(cmd).directory(workDir).redirectErrorStream(true).start()
        process = p

        Thread {
            runCatching { p.inputStream.bufferedReader().forEachLine { Log.d(TAG, it) } }
        }.apply { isDaemon = true }.start()

        Thread.sleep(500)
        if (!p.isAlive) {
            Log.e(TAG, "client exited immediately (code=${p.exitValue()}); check config")
            process = null
            return false
        }

        Log.i(TAG, "CottenDns launched (socks=$socksPort)")
        return Tun2SocksManager.start(tunFd, socksPort)
    }

    private fun normalize(s: String) =
        s.removePrefix("\uFEFF").replace("\r\n", "\n").replace('\r', '\n')

    /**
     * If the resolver list is exactly one plain IP[:port], route it through the local
     * protect()ed forwarder to avoid the TUN self-loop. Lists/CIDRs pass through unchanged.
     */
    private fun applyForwarder(resolvers: String): String {
        val entries = resolvers.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        val single = entries.singleOrNull()
        if (single == null || !Regex("""(\d{1,3}\.){3}\d{1,3}(:\d+)?""").matches(single)) return resolvers
        val fwd = SlipNetDnsForwarder.start(single) ?: return resolvers
        Log.i(TAG, "single resolver $single -> forwarder $fwd")
        return fwd + "\n"
    }

    fun stop() {
        process?.destroyForcibly()
        process = null
        runCatching { SlipNetDnsForwarder.stop() }
        Tun2SocksManager.stop()
    }

    fun isRunning(): Boolean = process?.isAlive == true
}
