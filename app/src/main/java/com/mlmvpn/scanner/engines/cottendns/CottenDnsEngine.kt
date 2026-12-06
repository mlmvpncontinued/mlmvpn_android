package com.mlmvpn.scanner.engines.cottendns

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Log
import com.mlmvpn.core.tunnel.Tun2SocksManager
import com.mlmvpn.scanner.engines.slipnet.SlipNetDnsForwarder
import java.io.File

object CottenDnsEngine {
    private const val TAG = "CottenDnsEngine"
    private const val DEFAULT_SOCKS_PORT = 1080
    private const val LIB = "libcottendns_client.so"
    private const val RESOLVERS_FILE = "client_resolvers.txt"

    @Volatile private var process: Process? = null

    /**
     * @param configToml    contents of WhiteDNS's client_config.toml (used as-is)
     * @param resolversText optional contents of the resolvers list that WhiteDNS exports
     *                      with it (one IP[:port] per line). Written next to the config.
     */
    fun start(
        context: Context,
        configToml: String,
        tunFd: ParcelFileDescriptor,
        resolversText: String? = null,
    ): Boolean {
        if (process != null) { Log.w(TAG, "already running"); return true }

        val toml = normalize(configToml)

        val socksPort = Regex("""(?im)^\s*LISTEN_PORT\s*=\s*"?(\d+)"?""").find(toml)
            ?.groupValues?.get(1)?.toIntOrNull() ?: DEFAULT_SOCKS_PORT

        // Dedicated working dir so relative paths in the config (resolvers file etc.) resolve.
        val workDir = File(context.filesDir, "cottendns").apply { mkdirs() }

        resolversText?.let { File(workDir, RESOLVERS_FILE).writeText(normalize(it)) }

        val effectiveToml = rewriteResolver(toml, workDir)
        val configFile = File(workDir, "client_config.toml")
        configFile.writeText(effectiveToml)

        val nativeDir = context.applicationInfo.nativeLibraryDir
        val linker = if (android.os.Process.is64Bit()) "/system/bin/linker64" else "/system/bin/linker"
        val p = ProcessBuilder(linker, "$nativeDir/$LIB", "-config", configFile.absolutePath)
            .directory(workDir)
            .redirectErrorStream(true)
            .start()
        process = p

        // Drain output so the pipe never blocks, and surface the client's logs.
        Thread {
            runCatching { p.inputStream.bufferedReader().forEachLine { Log.d(TAG, it) } }
        }.apply { isDaemon = true }.start()

        // Fail fast on a bad config instead of starting tun2socks against a dead port.
        Thread.sleep(500)
        if (!p.isAlive) {
            Log.e(TAG, "client exited immediately (code=${p.exitValue()}); bad config?")
            process = null
            return false
        }

        Log.i(TAG, "CottenDns client launched (socks=$socksPort)")
        return Tun2SocksManager.start(tunFd, socksPort)
    }

    /** Strip BOM, normalize line endings (Windows/exported files). */
    private fun normalize(s: String) = s.removePrefix("\uFEFF").replace("\r\n", "\n").replace('\r', '\n')

    /**
     * Single-resolver configs (string value) are redirected to the local forwarder to avoid the
     * TUN self-loop. Array / resolvers-file setups (WhiteDNS's usual form) are passed through
     * unchanged, since the forwarder handles only one upstream.
     */
    private fun rewriteResolver(toml: String, workDir: File): String {
        val keys = "RESOLVER|UPSTREAM_DNS|DNS_SERVER|DNS_ADDR|UPSTREAM|SERVER_DNS"
        val resolverRe = Regex(
            """(?im)^\s*($keys)\s*=\s*["']((?:\d{1,3}\.){3}\d{1,3}(?::\d+)?)["']\s*(?:#.*)?$"""
        )
        val match = resolverRe.find(toml)
        if (match == null) {
            val multi = File(workDir, RESOLVERS_FILE).exists() ||
                Regex("""(?im)^\s*(RESOLVERS?|$keys)\s*=\s*\[""").containsMatchIn(toml)
            Log.i(TAG, if (multi) "multi-resolver config; passing through unchanged (no loop protection)"
                       else "no resolver field found; using original config")
            return toml
        }
        val original = match.groupValues[2]
        val fwd = SlipNetDnsForwarder.start(original) ?: run {
            Log.w(TAG, "DNS forwarder could not bind; using original resolver")
            return toml
        }
        Log.i(TAG, "rewrote DNS resolver: $original -> $fwd")
        return toml.replaceRange(match.range, "${match.groupValues[1]} = \"$fwd\"")
    }

    fun stop() {
        process?.destroyForcibly()
        process = null
        runCatching { SlipNetDnsForwarder.stop() }
        Tun2SocksManager.stop()
    }

    fun isRunning(): Boolean = process?.isAlive == true
}
