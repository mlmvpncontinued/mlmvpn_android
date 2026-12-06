package com.mlmvpn.scanner.engines.cottendns

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager
import com.mlmvpn.scanner.engines.slipnet.SlipNetDnsForwarder
import java.io.File

/**
 * CottenDns engine (EXEC). Runs libcottendns_client.so via the system linker and bridges its
 * SOCKS5 port into the VPN TUN through Tun2SocksManager.
 *
 * Inputs accepted:
 *  - a whitedns:// / cottendns:// / stormdns:// / masterdns:// profile link  -> [startFromLink]
 *  - WhiteDNS-exported client_config.toml + client_resolvers.txt            -> [start]
 */
object CottenDnsEngine {
    private const val TAG = "CottenDnsEngine"
    private const val DEFAULT_SOCKS_PORT = 18000
    private const val LIB = "libcottendns_client.so"

    @Volatile private var process: Process? = null

    /**
     * Connect straight from a profile link.
     * @param fallbackResolvers used when the link carries no resolver list
     */
    fun startFromLink(
        context: Context,
        link: String,
        tunFd: ParcelFileDescriptor,
        fallbackResolvers: String? = null,
    ): Boolean {
        val parsed = WhiteDnsLink.parse(link) ?: run {
            Log.e(TAG, "unsupported or malformed profile link")
            return false
        }
        return start(context, parsed.configToml, tunFd, parsed.resolversText ?: fallbackResolvers)
    }

    /** Start from a WhiteDNS client_config.toml (+ optional client_resolvers.txt contents). */
    @Synchronized
    fun start(
        context: Context,
        configToml: String,
        tunFd: ParcelFileDescriptor,
        resolversText: String? = null,
    ): Boolean {
        if (process?.isAlive == true) { Log.w(TAG, "already running"); return true }
        process = null

        val toml = normalize(configToml)

        if (!Regex("""(?m)^\s*DOMAINS\s*=\s*\[\s*".+?"""").containsMatchIn(toml)) {
            Log.e(TAG, "config missing DOMAINS"); return false
        }
        if (!Regex("""(?m)^\s*ENCRYPTION_KEY\s*=\s*"[^"]+"""").containsMatchIn(toml)) {
            Log.e(TAG, "config missing ENCRYPTION_KEY"); return false
        }

        val socksPort = Regex("""(?m)^\s*LISTEN_PORT\s*=\s*"?(\d+)"?""").find(toml)
            ?.groupValues?.get(1)?.toIntOrNull() ?: DEFAULT_SOCKS_PORT

        // Own working dir; config and resolvers sit side by side, as the client expects.
        val workDir = File(context.filesDir, "cottendns").apply { mkdirs() }
        val configFile = File(workDir, "client_config.toml").apply { writeText(toml) }
        val resolversFile = File(workDir, "client_resolvers.txt")

        if (resolversText != null) {
            resolversFile.writeText(applyForwarder(normalize(resolversText)))
        } else {
            // Never reuse another profile's resolvers.
            resolversFile.delete()
            Log.w(TAG, "no resolvers supplied; client will use its own defaults")
        }

        val nativeDir = context.applicationInfo.nativeLibraryDir
        val linker = if (android.os.Process.is64Bit()) "/system/bin/linker64" else "/system/bin/linker"
        val cmd = mutableListOf(linker, "$nativeDir/$LIB", "--config", configFile.absolutePath)
        if (resolversFile.exists()) { cmd += "--resolvers"; cmd += resolversFile.absolutePath }

        val p = try {
            ProcessBuilder(cmd).directory(workDir).redirectErrorStream(true).start()
        } catch (e: Exception) {
            Log.e(TAG, "failed to launch client: ${e.message}")
            runCatching { SlipNetDnsForwarder.stop() }
            return false
        }
        process = p

        // Drain output so the pipe never blocks. Client logs never contain the config/key.
        Thread {
            runCatching { p.inputStream.bufferedReader().forEachLine { Log.d(TAG, it) } }
        }.apply { isDaemon = true }.start()

        // Fail fast on a bad config instead of starting tun2socks against a dead port.
        Thread.sleep(500)
        if (!p.isAlive) {
            Log.e(TAG, "client exited immediately (code=${p.exitValue()}); check config")
            process = null
            runCatching { SlipNetDnsForwarder.stop() }
            return false
        }

        Log.i(TAG, "CottenDns launched (socks=$socksPort)")
        val ok = Tun2SocksManager.start(tunFd, socksPort)
        if (!ok) stop()
        return ok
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

    @Synchronized
    fun stop() {
        process?.destroyForcibly()
        process = null
        runCatching { SlipNetDnsForwarder.stop() }
        Tun2SocksManager.stop()
    }

    fun isRunning(): Boolean = process?.isAlive == true
}
