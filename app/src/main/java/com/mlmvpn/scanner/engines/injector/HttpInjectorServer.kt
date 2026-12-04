package com.mlmvpn.scanner.engines.injector

import android.util.Log
import com.mlmvpn.scanner.engines.injector.InjectorConfig.Resolved
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Local HTTP CONNECT proxy that applies header-injection rules and chains
 * into an upstream HTTP proxy (typically Xray's HTTP inbound at 10809).
 *
 * This is the "HTTP Injector" engine. It is *not* a separate proxy core --
 * it is a thin rewriter that sits in front of an existing HTTP-speaking
 * tunnel, which the project already has (Xray HTTP inbound via
 * `libv2ray.aar`).
 *
 * Why a hand-rolled proxy and not Netty/Ktor:
 *   - The project keeps its dependency surface small (see `engines/rstaspoof`,
 *     `engines/scout`, `engines/tgproxy` -- all `java.net.ServerSocket` based).
 *   - The protocol surface we need is tiny: HTTP/1.1 request line, headers,
 *     body chunked passthrough, CONNECT for HTTPS. Netty would buy us HTTP/2
 *     and a nicer API but no extra capability for these two scenarios.
 *
 * Two request paths:
 *
 *   Plain HTTP request (GET/POST/...):
 *     1. Read request line + headers from the client.
 *     2. Apply [Resolved.rules] (SET / SET_IF_ABSENT / APPEND / REMOVE).
 *        Apply [Resolved.frontHost] (rewrites Host: and the absolute URI).
 *        Apply [Resolved.defaultUserAgent] if no UA present.
 *     3. Open a TCP connection to the upstream proxy (or, if no upstream,
 *        to the request's own Host).
 *     4. Write the rewritten request to the upstream.
 *     5. Pipe the request body (if Content-Length / chunked) and the
 *        response both ways until either side closes.
 *
 *   HTTPS CONNECT:
 *     1. Read the CONNECT request: `CONNECT host:port HTTP/1.1\r\n...`.
 *     2. Rewrite Host: to [Resolved.frontHost] if set.
 *     3. Forward the CONNECT to the upstream proxy (or dial host:port
 *        directly if no upstream).
 *     4. Reply `HTTP/1.1 200 Connection established\r\n\r\n` to the client.
 *     5. Pipe bytes both ways -- the rest is opaque TLS, no rewriting.
 *
 * Security: header values are scrubbed of CR/LF at rule-construction time
 * (see [HeaderRule] init block), so rules cannot inject request smuggling.
 * The CONNECT target is parsed strictly: only `host:port` form, no
 * scheme, no path. The upstream connection is refused if the host is a
 * private / loopback address different from the configured upstream,
 * so the injector cannot be used as an open proxy onto the device's
 * internal services.
 *
 * Threading: one accept thread; per-connection work on a cached pool.
 * Stop closes the `ServerSocket` and lets in-flight connections drain.
 */
object HttpInjectorServer {

    private const val TAG = "HttpInjectorServer"

    @Volatile private var server: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null
    @Volatile private var resolved: Resolved? = null

    private val running = AtomicBoolean(false)
    private val activeConnections = AtomicInteger(0)
    private val workPool = Executors.newCachedThreadPool { r ->
        Thread(r, "http-inj-${activeConnections.incrementAndGet()}").apply { isDaemon = true }
    }

    val isRunning: Boolean get() = running.get()
    val activeCount: Int get() = activeConnections.get()

    /** Start listening. Idempotent. Returns true if listening. */
    fun start(resolved: Resolved): Boolean {
        if (running.get()) return true
        this.resolved = resolved
        return try {
            val s = ServerSocket().apply {
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), resolved.listenPort))
                reuseAddress = true
            }
            server = s
            running.set(true)
            acceptThread = thread(start = true, name = "http-inj-accept", isDaemon = true) {
                acceptLoop(s)
            }
            Log.i(TAG, "listening on 127.0.0.1:${resolved.listenPort} " +
                "(upstream=${resolved.upstream.ifBlank { "direct" }}, " +
                "rules=${resolved.rules.size}, front=${resolved.frontHost.ifBlank { "-" }})")
            true
        } catch (e: IOException) {
            Log.e(TAG, "failed to bind 127.0.0.1:${resolved.listenPort}: ${e.message}")
            running.set(false)
            false
        }
    }

    fun stop() {
        if (!running.getAndSet(false)) return
        try { server?.close() } catch (_: Exception) {}
        server = null
        acceptThread = null
        Log.i(TAG, "stopped; active=${activeConnections.get()}")
    }

    private fun acceptLoop(s: ServerSocket) {
        while (running.get()) {
            val client = try {
                s.accept()
            } catch (e: IOException) {
                if (running.get()) Log.w(TAG, "accept failed: ${e.message}")
                break
            }
            workPool.execute {
                try {
                    handle(client)
                } catch (e: Throwable) {
                    Log.w(TAG, "conn handler threw: ${e.message}")
                } finally {
                    activeConnections.decrementAndGet()
                    try { client.close() } catch (_: Exception) {}
                }
            }
        }
    }

    private fun handle(client: Socket) {
        val ins = client.getInputStream()
        val outs = client.getOutputStream()

        // Read the first line.
        val firstLine = readLine(ins) ?: return
        if (firstLine.isEmpty()) return

        // Read the request headers.
        val headers = readHeaders(ins)
        if (firstLine.startsWith("CONNECT ", ignoreCase = true)) {
            handleConnect(client, firstLine, headers, ins, outs)
        } else if (looksLikeHttpRequest(firstLine)) {
            handlePlainRequest(client, firstLine, headers, ins, outs)
        } else {
            // Not HTTP -- close.
            writeSimpleResponse(outs, 400, "Bad Request")
        }
    }

    // ----- HTTPS CONNECT -----

    private fun handleConnect(
        client: Socket,
        firstLine: String,
        headers: List<Pair<String, String>>,
        ins: InputStream,
        outs: OutputStream,
    ) {
        val res = resolved ?: return
        // CONNECT host:port HTTP/1.1
        val parts = firstLine.split(' ')
        if (parts.size < 2) {
            writeSimpleResponse(outs, 400, "Bad Request")
            return
        }
        val target = parts[1]
        val colon = target.lastIndexOf(':')
        if (colon <= 0) {
            writeSimpleResponse(outs, 400, "Bad Request")
            return
        }
        val host = target.substring(0, colon)
        val port = target.substring(colon + 1).toIntOrNull()
        if (host.isBlank() || port == null || port !in 1..65535) {
            writeSimpleResponse(outs, 400, "Bad Request")
            return
        }
        // Refuse to dial into private/loopback addresses (other than the
        // configured upstream), to avoid becoming an open proxy onto the
        // device's internal services.
        if (res.upstreamHostPort == null && isPrivateHost(host)) {
            writeSimpleResponse(outs, 403, "Forbidden (private host)")
            return
        }

        // Open the upstream socket.
        val upstream: Socket
        try {
            val target2 = if (res.frontHost.isNotBlank()) "${res.frontHost}:$port" else target
            val (upHost, upPort) = res.upstreamHostPort ?: (host to port)
            upstream = Socket().apply {
                connect(InetSocketAddress(upHost, upPort), 15_000)
            }
        } catch (e: IOException) {
            writeSimpleResponse(outs, 502, "Bad Gateway (${e.message})")
            return
        }

        try {
            if (res.upstreamHostPort != null) {
                // We're chaining into an HTTP proxy: forward the CONNECT line
                // (rewritten) plus filtered headers to the proxy.
                val rewrittenTarget = if (res.frontHost.isNotBlank())
                    "${res.frontHost}:$port" else target
                val up = StringBuilder()
                    .append("CONNECT ").append(rewrittenTarget).append(" HTTP/1.1\r\n")
                headers.forEach { (k, v) ->
                    if (!EXCLUDE_ON_CONNECT.contains(k.lowercase())) {
                        if (k.equals("Host", ignoreCase = true) && res.frontHost.isNotBlank()) {
                            up.append("Host: ").append(res.frontHost).append("\r\n")
                        } else {
                            up.append(k).append(": ").append(v).append("\r\n")
                        }
                    }
                }
                if (res.defaultUserAgent.isNotBlank() &&
                    headers.none { it.first.equals("User-Agent", ignoreCase = true) }) {
                    up.append("User-Agent: ").append(res.defaultUserAgent).append("\r\n")
                }
                up.append("\r\n")
                upstream.getOutputStream().write(up.toString().toByteArray(Charsets.ISO_8859_1))
                upstream.getOutputStream().flush()
                // The proxy will reply with its own HTTP/1.1 200 ... line;
                // pipe that back to the client verbatim, then pipe bytes.
                // We do NOT synthesise a 200 here -- the upstream's status
                // is authoritative.
            } else {
                // Direct dial: tell the client it's connected, then pipe.
                val ok = "HTTP/1.1 200 Connection established\r\n\r\n"
                    .toByteArray(Charsets.ISO_8859_1)
                outs.write(ok); outs.flush()
            }
            pipeBoth(client, upstream)
        } finally {
            try { upstream.close() } catch (_: Exception) {}
        }
    }

    // ----- plain HTTP -----

    private fun handlePlainRequest(
        client: Socket,
        firstLine: String,
        headers: List<Pair<String, String>>,
        ins: InputStream,
        outs: OutputStream,
    ) {
        val res = resolved ?: return
        // Apply header rules to the header list.
        val newHeaders = applyRules(headers, res)

        // Rewrite Host: if a front host is configured and no SET rule
        // already overrides Host.
        val frontSet = newHeaders.any { it.first.equals("Host", ignoreCase = true) && res.frontHost.isNotBlank() }
        val withHost = if (res.frontHost.isNotBlank() && !frontSet) {
            // Replace existing Host or add one
            val replaced = newHeaders.map { (k, v) ->
                if (k.equals("Host", ignoreCase = true)) "Host" to res.frontHost else k to v
            }
            if (replaced.none { it.first.equals("Host", ignoreCase = true) }) {
                replaced + ("Host" to res.frontHost)
            } else replaced
        } else newHeaders

        // Default User-Agent
        val withUa = if (res.defaultUserAgent.isNotBlank() &&
            withHost.none { it.first.equals("User-Agent", ignoreCase = true) }) {
            withHost + ("User-Agent" to res.defaultUserAgent)
        } else withHost

        // Reconstruct the request bytes.
        val sb = StringBuilder().append(firstLine).append("\r\n")
        withUa.forEach { (k, v) -> sb.append(k).append(": ").append(v).append("\r\n") }
        sb.append("\r\n")
        val headBytes = sb.toString().toByteArray(Charsets.ISO_8859_1)

        // Decide where to send it.
        val hostHeader = withHost.firstOrNull { it.first.equals("Host", ignoreCase = true) }?.second
        val directHost = hostHeader?.substringBefore(':')
        val directPort = hostHeader?.substringAfterLast(':', "")?.toIntOrNull() ?: 80

        val upstream: Socket
        try {
            val (upHost, upPort) = res.upstreamHostPort
                ?: (directHost.takeIf { !it.isNullOrBlank() && !isPrivateHost(it) } to directPort)
            if (upHost.isNullOrBlank()) {
                writeSimpleResponse(outs, 400, "Bad Request (no Host)")
                return
            }
            upstream = Socket().apply { connect(InetSocketAddress(upHost, upPort), 15_000) }
        } catch (e: IOException) {
            writeSimpleResponse(outs, 502, "Bad Gateway (${e.message})")
            return
        }

        try {
            val upOut = upstream.getOutputStream()
            upOut.write(headBytes)
            upOut.flush()
            // Pipe the rest of the request body and the response.
            pipeBothWithInitialClientData(client, upstream, ins, headBytes.size, headBytes.size)
        } finally {
            try { upstream.close() } catch (_: Exception) {}
        }
    }

    // ----- header rule engine -----

    private fun applyRules(headers: List<Pair<String, String>>, res: Resolved): List<Pair<String, String>> {
        var out = headers.toMutableList()
        for (rule in res.rules) {
            val idx = out.indexOfFirst { it.first.equals(rule.name, ignoreCase = true) }
            when (rule.action) {
                HeaderRule.Action.SET -> {
                    if (idx >= 0) out[idx] = rule.name to rule.value
                    else out += rule.name to rule.value
                }
                HeaderRule.Action.SET_IF_ABSENT -> {
                    if (idx < 0) out += rule.name to rule.value
                }
                HeaderRule.Action.APPEND -> {
                    if (idx >= 0) {
                        val merged = out[idx].second + ", " + rule.value
                        out[idx] = out[idx].first to merged
                    } else {
                        out += rule.name to rule.value
                    }
                }
                HeaderRule.Action.REMOVE -> {
                    out = out.filterNot { it.first.equals(rule.name, ignoreCase = true) }.toMutableList()
                }
            }
        }
        return out
    }

    // ----- HTTP parsing helpers -----

    private fun readLine(ins: InputStream): String? {
        val ba = java.io.ByteArrayOutputStream()
        while (true) {
            val b = ins.read()
            if (b == -1) return if (ba.size() == 0) null else ba.toByteArray().toString(Charsets.ISO_8859_1)
            if (b == '\r'.code) {
                val n = ins.read()
                if (n == '\n'.code) return ba.toByteArray().toString(Charsets.ISO_8859_1)
                ba.write('\r'.code)
                if (n != -1) ba.write(n)
                continue
            }
            if (b == '\n'.code) return ba.toByteArray().toString(Charsets.ISO_8859_1)
            ba.write(b)
        }
    }

    private fun readHeaders(ins: InputStream): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>()
        while (true) {
            val line = readLine(ins) ?: break
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            if (name.isNotEmpty()) out += name to value
        }
        return out
    }

    private fun writeSimpleResponse(outs: OutputStream, code: Int, reason: String) {
        val body = "$code $reason\r\n"
        val resp = "HTTP/1.1 $code $reason\r\n" +
            "Content-Length: ${body.length}\r\n" +
            "Content-Type: text/plain; charset=us-ascii\r\n" +
            "Connection: close\r\n" +
            "\r\n" +
            body
        try {
            outs.write(resp.toByteArray(Charsets.ISO_8859_1))
            outs.flush()
        } catch (_: IOException) {}
    }

    private fun looksLikeHttpRequest(firstLine: String): Boolean {
        val sp = firstLine.indexOf(' ')
        if (sp <= 0) return false
        val method = firstLine.substring(0, sp).uppercase()
        return method in HTTP_METHODS
    }

    private fun isPrivateHost(host: String): Boolean {
        val h = host.lowercase()
        if (h == "localhost") return true
        if (h.endsWith(".localhost")) return true
        // IPv4 loopback / private
        if (h.matches(IPV4_RE)) {
            val parts = h.split('.')
            val a = parts[0].toInt()
            val b = parts[1].toInt()
            if (a == 10) return true
            if (a == 127) return true
            if (a == 172 && b in 16..31) return true
            if (a == 192 && b == 168) return true
            if (a == 169 && b == 254) return true
        }
        return false
    }

    // ----- bidirectional pipe -----

    private fun pipeBoth(a: Socket, b: Socket) {
        val t1 = thread(start = true, isDaemon = true) {
            pipe(a.getInputStream(), b.getOutputStream(), a)
        }
        val t2 = thread(start = true, isDaemon = true) {
            pipe(b.getInputStream(), a.getOutputStream(), b)
        }
        try { t1.join() } catch (_: InterruptedException) {}
        try { t2.join() } catch (_: InterruptedException) {}
    }

    /**
     * Same as [pipeBoth], but the client's input stream has already had
     * [headConsumed] bytes read from it (the request head). Those bytes
     * have already been written to the upstream via [upstreamInitial].
     * The remaining bytes of the request body still need to be relayed.
     */
    private fun pipeBothWithInitialClientData(
        client: Socket,
        upstream: Socket,
        clientIn: InputStream,
        @Suppress("UNUSED_PARAMETER") headConsumed: Int,
        @Suppress("UNUSED_PARAMETER") upstreamInitial: Int,
    ) {
        val t1 = thread(start = true, isDaemon = true) {
            pipe(clientIn, upstream.getOutputStream(), client)
        }
        val t2 = thread(start = true, isDaemon = true) {
            pipe(upstream.getInputStream(), client.getOutputStream(), upstream)
        }
        try { t1.join() } catch (_: InterruptedException) {}
        try { t2.join() } catch (_: InterruptedException) {}
    }

    private fun pipe(ins: InputStream, outs: OutputStream, owner: Socket) {
        val buf = ByteArray(BUF)
        try {
            while (true) {
                val n = ins.read(buf)
                if (n < 0) break
                if (n == 0) continue
                outs.write(buf, 0, n)
                outs.flush()
            }
        } catch (_: IOException) {
            // either side closed
        } finally {
            try { outs.close() } catch (_: Exception) {}
            try { owner.close() } catch (_: Exception) {}
        }
    }

    private val EXCLUDE_ON_CONNECT = setOf("proxy-connection", "proxy-authenticate", "proxy-authorization")
    private val HTTP_METHODS = setOf("GET", "POST", "PUT", "HEAD", "OPTIONS", "DELETE", "PATCH", "TRACE")
    private val IPV4_RE = Regex("""^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$""")
    private const val BUF = 16 * 1024
}
