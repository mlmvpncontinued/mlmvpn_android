package com.mlmvpn.scanner.engines.zapret

import android.util.Log
import com.mlmvpn.scanner.engines.zapret.ZapretConfig.Resolved
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * SOCKS5 interceptor that applies a [ZapretStrategy] to outgoing TCP.
 *
 * This is the user-space port of zapret2's `nfqws2`/`tpws` -- instead of
 * intercepting packets at NFQUEUE, we terminate the TCP stream at the
 * application (the SOCKS5 client, which is `Tun2SocksManager`), open the
 * outgoing socket ourselves, and emit the first application-data bytes
 * in whatever chunk pattern the strategy dictates. After the first wave
 * of writes, the rest of the stream is piped both ways byte-for-byte.
 *
 * Listening side: SOCKS5 (RFC 1928) -- only the no-authentication method,
 * CONNECT command, IPv4 / IPv6 / domain-name address types. UDP ASSOCIATE
 * is refused; zapret tricks don't apply to UDP and the app's UDP path
 * already goes through the engine selector's QUIC-refusal logic.
 *
 * Why SOCKS5 and not a transparent TUN redirect: the project already
 * uses `Tun2SocksManager` to bridge the VpnService TUN to a SOCKS5
 * upstream (see `engines/slipnet/SlipNetEngine`). Adding a SOCKS5 port
 * is the one-line integration: point `Tun2SocksManager` at
 * `127.0.0.1:<port>` and the engine is live.
 *
 * Threading: one accept thread; per-connection work runs on a cached
 * thread pool. Connections are independent; if one stalls it does not
 * stall the others. The accept loop exits when [stop] closes the
 * `ServerSocket` and the accept call throws.
 *
 * This is a long-lived singleton, started by `MyVpnService` when the
 * engine selector picks zapret mode, stopped on disconnect. It is safe
 * to call [start] again after [stop].
 */
object ZapretInterceptor {

    private const val TAG = "ZapretInterceptor"

    @Volatile private var server: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null
    @Volatile private var resolved: Resolved? = null

    private val running = AtomicBoolean(false)
    private val activeConnections = AtomicInteger(0)
    private val workPool = Executors.newCachedThreadPool { r ->
        Thread(r, "zapret-conn-${activeConnections.incrementAndGet()}").apply { isDaemon = true }
    }

    /** True iff the interceptor is accepting connections. */
    val isRunning: Boolean get() = running.get()

    /** Number of connections currently being relayed (for diagnostics). */
    val activeCount: Int get() = activeConnections.get()

    /**
     * Start listening on `127.0.0.1:<port>`. Idempotent: a second call
     * while running returns true without re-binding.
     *
     * @return true if listening, false if the port could not be bound.
     */
    fun start(port: Int, resolved: Resolved): Boolean {
        if (running.get()) return true
        this.resolved = resolved
        return try {
            val s = ServerSocket().apply {
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port))
                reuseAddress = true
            }
            server = s
            running.set(true)
            acceptThread = thread(start = true, name = "zapret-accept", isDaemon = true) {
                acceptLoop(s)
            }
            Log.i(TAG, "listening on 127.0.0.1:$port (preset=${resolved.presetId}, " +
                "strategy=${resolved.strategy.id}, hostlist.empty=${resolved.hostlist.isEmpty})")
            true
        } catch (e: IOException) {
            Log.e(TAG, "failed to bind 127.0.0.1:$port: ${e.message}")
            running.set(false)
            false
        }
    }

    /** Stop accepting and tear down all in-flight connections. */
    fun stop() {
        if (!running.getAndSet(false)) return
        try { server?.close() } catch (_: Exception) {}
        server = null
        acceptThread = null
        // Active connections clean themselves up when their sockets close;
        // we do not forcibly kill the pool so in-flight writes complete.
        Log.i(TAG, "stopped; active connections will drain: ${activeConnections.get()}")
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

    // ----- SOCKS5 -----

    private fun handle(client: Socket) {
        // Disable Nagle's algorithm on the SOCKS5 client socket (the tun2socks side).
        // Without this, every small write the relay sends to tun2socks is buffered by
        // the kernel for up to 40ms waiting for an ACK — for 100KB of 1.4KB TLS segments
        // that's ~2.8s of pure Nagle delay, which is the bulk of the "5-10s per 100KB"
        // symptom. tcpNoDelay = true sends each write as its own TCP segment immediately.
        // OpenVpnSplitRelay sets this same flag on its sockets; Zapret had missed it.
        try { client.tcpNoDelay = true } catch (_: Exception) {}
        val ins = client.getInputStream()
        val outs = client.getOutputStream()

        // 1. greeting: VER NMETHODS METHODS...
        val ver = ins.read()
        if (ver != 0x05) return
        val nMethods = ins.read()
        if (nMethods <= 0) return
        val methods = ByteArray(nMethods).also { readFully(ins, it) }
        if (0x00 !in methods) {
            // No acceptable methods -- we only do no-auth.
            outs.write(byteArrayOf(0x05, 0xFF.toByte()))
            outs.flush()
            return
        }
        outs.write(byteArrayOf(0x05, 0x00))
        outs.flush()

        // 2. request: VER CMD RSV ATYP ADDR... PORT...
        if (ins.read() != 0x05) return
        val cmd = ins.read()
        if (cmd != 0x01) { // only CONNECT
            socksReply(outs, 0x07) // command not supported
            return
        }
        ins.read() // reserved
        val atyp = ins.read()
        val host: String
        when (atyp) {
            0x01 -> { // IPv4
                val a = ByteArray(4).also { readFully(ins, it) }
                host = "${a[0].toInt() and 0xff}.${a[1].toInt() and 0xff}." +
                    "${a[2].toInt() and 0xff}.${a[3].toInt() and 0xff}"
            }
            0x03 -> { // domain name
                val len = ins.read()
                if (len <= 0) return
                val a = ByteArray(len).also { readFully(ins, it) }
                host = String(a, Charsets.US_ASCII)
            }
            0x04 -> { // IPv6
                val a = ByteArray(16).also { readFully(ins, it) }
                host = InetAddress.getByAddress(a).hostAddress ?: return
            }
            else -> {
                socksReply(outs, 0x08) // address type not supported
                return
            }
        }
        val portHi = ins.read()
        val portLo = ins.read()
        val port = ((portHi and 0xff) shl 8) or (portLo and 0xff)

        // 3. open the outgoing socket
        val remote = try {
            Socket().apply {
                // Protect this socket from the VpnService's TUN before connecting.
                // Without protect(), the connect() to the real destination is routed back
                // through the TUN -- which, when Zapret is the active engine, bridges into
                // THIS interceptor's SOCKS port, forming an infinite loop that stalls every
                // connection (the "5-10s per 100KB" symptom). MyVpnService.instance is the
                // live VpnService; protect(socket) excludes the fd from the VPN routing
                // exactly like every other engine's outgoing socket (NodesTab, GstFront,
                // SoftEtherProbe, OpenVpnSplitRelay all use this same call).
                //
                // protect(Socket) returns Boolean — true if the fd was excluded from the
                // VPN, false if it wasn't (e.g. Socket has no fd yet, or the VpnService
                // rejected it). The previous code wrapped the call in runCatching and
                // threw away the return value, so a silent protect() failure looked
                // identical to a success. We now log the result so the next round of
                // logcat can pin down the real cause if the engine is still slow.
                // Disable Nagle on the outgoing socket too — the relay writes small TLS
                // segments to this socket, and without tcpNoDelay the kernel delays each
                // write by up to 40ms. The ClientHello split (write[0..cut], flush,
                // write[cut..end], flush) is especially hurt by Nagle: the first tiny
                // write is held back instead of being sent as its own packet, which
                // defeats the DPI-bypass split (DPI sees one coalesced ClientHello, not
                // two fragments). With tcpNoDelay + flush(), each write is a separate
                // TCP packet — exactly what the split strategy needs.
                tcpNoDelay = true
                val svc = com.mlmvpn.scanner.MyVpnService.instance
                if (svc == null) {
                    Log.w(TAG, "protect: MyVpnService.instance is NULL — outgoing socket will re-enter TUN")
                } else {
                    val ok = runCatching { svc.protect(this) }.getOrDefault(false)
                    if (!ok) Log.w(TAG, "protect(socket) returned FALSE for $host:$port — fd will re-enter TUN")
                }
                connect(InetSocketAddress(host, port), 15_000)
            }
        } catch (e: IOException) {
            socksReply(outs, 0x05) // connection refused
            return
        }

        socksReply(outs, 0x00) // success
        outs.flush()

        // 4. apply the DPI strategy to the first outbound bytes
        val strat = resolved?.strategy ?: ZapretStrategy.PASSTHROUGH
        val matcher = resolved?.hostlist
        val applies = strat.isNoOp ||
            (matcher == null || matcher.isEmpty || matcher.matches(extractHost(host)))
        if (!applies) {
            pipeBoth(client, remote)
            return
        }
        applyStrategyAndPipe(client, remote, strat)
    }

    /**
     * Apply the strategy to the first application-data bytes the SOCKS5
     * client sends, then pipe the rest. The strategy reads at most
     * `FIRST_READ_BYTES` from the client before it commits to a write
     * pattern; after that the stream is plain relay.
     */
    private fun applyStrategyAndPipe(client: Socket, remote: Socket, strat: ZapretStrategy) {
        val clientIn = client.getInputStream()
        val remoteOut = remote.getOutputStream()

        // MSS clamp is documented in the strategy but not applied here:
        // java.net.Socket on Android does not expose TCP_MAXSEG (the
        // standard SocketOptions constants omit it, and Socket does not
        // implement java.nio.channels.NetworkChannel so setOption() is
        // unavailable too). zapret's nfqws2 sets MSS via iptables +
        // SYN/ACK rewriting, neither of which is possible from a
        // VpnService. The field stays on the strategy so a future JNI
        // helper (setsockopt on the SocketImpl's file descriptor) can
        // apply it without changing the data model.
        if (strat.mssClamp > 0) {
            Log.d(TAG, "MSS clamp ${strat.mssClamp} requested but unsupported on Android (no-op)")
        }

        val first = ByteArray(FIRST_READ_BYTES)
        val n = readUpTo(clientIn, first)
        if (n <= 0) {
            pipeBoth(client, remote)
            return
        }
        val buf = first.copyOf(n)

        val protocol = sniffProtocol(buf)
        val protocols = strat.protocols
        val protoOk = protocols.isEmpty() || protocol in protocols
        if (!protoOk) {
            // strategy doesn't apply to this protocol -- pass through
            remoteOut.write(buf)
            remoteOut.flush()
            pipeBoth(client, remote)
            return
        }

        when (protocol) {
            "http" -> writeHttpWithStrategy(remoteOut, buf, strat)
            "tls" -> writeTlsWithStrategy(clientIn, remoteOut, buf, strat)
            else -> {
                remoteOut.write(buf)
                remoteOut.flush()
            }
        }
        if (strat.oobByte != null) {
            try { remote.sendUrgentData(strat.oobByte and 0xff) } catch (_: Exception) {}
        }
        pipeBoth(client, remote)
    }

    /** Sniff the application protocol from the first byte. */
    private fun sniffProtocol(buf: ByteArray): String {
        if (buf.isEmpty()) return ""
        val b = buf[0].toInt() and 0xff
        if (b == 0x16) return "tls" // TLS handshake first byte (Handshake)
        // HTTP method tokens
        if (buf.size >= 3) {
            val s = String(buf, 0, minOf(4, buf.size), Charsets.US_ASCII)
            if (s.startsWith("GET ") || s.startsWith("POST") || s.startsWith("PUT ") ||
                s.startsWith("HEAD") || s.startsWith("OPTI") || s.startsWith("DELE") ||
                s.startsWith("CONN") || s.startsWith("PATC") || s.startsWith("TRAC")) return "http"
        }
        return ""
    }

    /**
     * HTTP: rewrite hostspell + method case, then split the write at
     * [ZapretStrategy.splitPositions]. Bytes are emitted in order unless
     * [ZapretStrategy.disorder] is set, in which case the second chunk is
     * flushed before the first (best-effort user-space approximation).
     */
    private fun writeHttpWithStrategy(out: java.io.OutputStream, buf: ByteArray, strat: ZapretStrategy) {
        var rewritten = buf
        if (strat.hostspell != null || strat.methodCase != null) {
            rewritten = rewriteHttpHeaders(buf, strat.hostspell, strat.methodCase)
        }
        if (strat.splitPositions.isEmpty()) {
            out.write(rewritten)
            out.flush()
            return
        }
        val positions = (strat.splitPositions + rewritten.size).distinct().sorted()
        val chunks = ArrayList<ByteArray>(positions.size)
        var prev = 0
        for (p in positions) {
            val end = minOf(p, rewritten.size)
            if (end > prev) chunks.add(rewritten.copyOfRange(prev, end))
            prev = end
        }
        if (strat.disorder && chunks.size >= 2) {
            // Write the second chunk first (best-effort disorder), then the first.
            out.write(chunks[1]); out.flush()
            try { Thread.sleep(2) } catch (_: InterruptedException) {}
            out.write(chunks[0]); out.flush()
            for (i in 2 until chunks.size) { out.write(chunks[i]); out.flush() }
        } else {
            for (c in chunks) { out.write(c); out.flush() }
        }
    }

    /**
     * TLS: optionally split the ClientHello at the SNI marker. If the
     * strategy does not request ClientHello splitting, or the record is
     * not a ClientHello with an SNI extension, the buffer is written whole.
     *
     * If [ZapretStrategy.splitClientHelloAtSni] is true and we successfully
     * find the SNI, we also drain any remaining ClientHello bytes from the
     * client (a single `read()` may not return the whole record), so the
     * split happens at the right offset.
     */
    private fun writeTlsWithStrategy(
        clientIn: java.io.InputStream,
        out: java.io.OutputStream,
        first: ByteArray,
        strat: ZapretStrategy,
    ) {
        if (!strat.splitClientHelloAtSni) {
            out.write(first); out.flush()
            return
        }
        // Need the full ClientHello to find SNI. Read up to the record's
        // declared length.
        val needed = clientHelloTotalLen(first)
        if (needed <= 0) {
            out.write(first); out.flush()
            return
        }
        val hello = readUpToRecord(clientIn, first, needed)
        val sniRange = findSniRange(hello)
        if (sniRange == null) {
            out.write(hello); out.flush()
            return
        }
        // Split at the start of the SNI server_name field.
        val cut = sniRange.first
        out.write(hello, 0, cut); out.flush()
        try { Thread.sleep(1) } catch (_: InterruptedException) {}
        out.write(hello, cut, hello.size - cut); out.flush()
    }

    /**
     * Naive HTTP header rewriter: lowercases or recases the `Host:` token
     * and optionally recases the request method. Does not re-parse the
     * full request -- it only operates on the first line and the first
     * `Host:` line. This is the same scope as zapret2's `--hostspell`.
     */
    private fun rewriteHttpHeaders(buf: ByteArray, hostspell: String?, methodCase: String?): ByteArray {
        val text = String(buf, Charsets.ISO_8859_1)
        val lines = text.split("\r\n", limit = 2)
        if (lines.isEmpty()) return buf
        val firstLine = lines[0]
        val rest = if (lines.size > 1) lines[1] else ""

        // Method case
        var newFirst = firstLine
        if (methodCase != null) {
            val sp = firstLine.indexOf(' ')
            if (sp > 0) {
                val method = firstLine.substring(0, sp)
                val recased = when (methodCase) {
                    "lower" -> method.lowercase()
                    "upper" -> method.uppercase()
                    else -> methodCase
                }
                newFirst = recased + firstLine.substring(sp)
            }
        }

        // Host spell
        var newRest = rest
        if (hostspell != null) {
            // find Host: at start of a line (case-insensitive)
            val hostIdx = rest.indexOf("Host:", ignoreCase = true)
            if (hostIdx == 0 || (hostIdx > 0 && rest[hostIdx - 1] == '\n')) {
                newRest = rest.substring(0, hostIdx) + hostspell + ":" + rest.substring(hostIdx + 5)
            }
        }
        val out = if (rest.isEmpty()) newFirst else "$newFirst\r\n$newRest"
        return out.toByteArray(Charsets.ISO_8859_1)
    }

    // ----- bidirectional pipe -----

    private fun pipeBoth(a: Socket, b: Socket) {
        val t1 = thread(start = true, isDaemon = true) { pipe(a.getInputStream(), b.getOutputStream(), a) }
        val t2 = thread(start = true, isDaemon = true) { pipe(b.getInputStream(), a.getOutputStream(), b) }
        try { t1.join() } catch (_: InterruptedException) {}
        try { t2.join() } catch (_: InterruptedException) {}
        try { a.close() } catch (_: Exception) {}
        try { b.close() } catch (_: Exception) {}
    }

    private fun pipe(ins: java.io.InputStream, outs: java.io.OutputStream, owner: Socket) {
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

    // ----- helpers -----

    private fun socksReply(outs: java.io.OutputStream, code: Int) {
        // VER REP RSV ATYP BND.ADDR(4) BND.PORT(2)
        outs.write(byteArrayOf(
            0x05, code.toByte(), 0x00, 0x01,
            0, 0, 0, 0, 0, 0,
        ))
        outs.flush()
    }

    private fun readFully(ins: java.io.InputStream, dst: ByteArray) {
        var off = 0
        while (off < dst.size) {
            val n = ins.read(dst, off, dst.size - off)
            if (n < 0) throw IOException("unexpected eof")
            off += n
        }
    }

    /** Read at most dst.size bytes; return how many were actually read (>=0). */
    private fun readUpTo(ins: java.io.InputStream, dst: ByteArray): Int {
        var total = 0
        val deadline = System.currentTimeMillis() + FIRST_READ_TIMEOUT_MS
        while (total < dst.size && System.currentTimeMillis() < deadline) {
            val n = ins.read(dst, total, dst.size - total)
            if (n < 0) break
            if (n == 0) {
                try { Thread.sleep(2) } catch (_: InterruptedException) { break }
                continue
            }
            total += n
            // As soon as we have at least one full TLS record header or HTTP
            // request line, we can stop reading and start writing.
            if (total >= 5 && (dst[0].toInt() and 0xff) == 0x16) {
                val declared = clientHelloTotalLen(dst.copyOf(total))
                if (declared in 1..total) break
            }
            if (total >= 4) {
                val s = String(dst, 0, 4, Charsets.US_ASCII)
                if (s.startsWith("GET ") || s.startsWith("POST") || s.startsWith("HEAD") ||
                    s.startsWith("PUT ") || s.startsWith("OPTI")) break
            }
        }
        return total
    }

    /** Read until we have [needed] bytes total (initial chunk + more). */
    private fun readUpToRecord(ins: java.io.InputStream, first: ByteArray, needed: Int): ByteArray {
        if (first.size >= needed) return first.copyOf(needed)
        val out = ByteArray(needed)
        System.arraycopy(first, 0, out, 0, first.size)
        var off = first.size
        val deadline = System.currentTimeMillis() + FIRST_READ_TIMEOUT_MS
        while (off < needed && System.currentTimeMillis() < deadline) {
            val n = ins.read(out, off, needed - off)
            if (n < 0) break
            off += n
        }
        return if (off == needed) out else out.copyOf(off)
    }

    /**
     * Given the first >=5 bytes of a TLS handshake record, return the
     * total number of bytes the ClientHello record occupies, or -1 if
     * we can't tell.
     *
     * Record: ContentType(1)=0x16 Version(2) Length(2) ... Handshake ...
     * Handshake: HandshakeType(1)=0x01 Length(3) ...
     */
    private fun clientHelloTotalLen(buf: ByteArray): Int {
        if (buf.size < 5) return -1
        if ((buf[0].toInt() and 0xff) != 0x16) return -1
        val recLen = ((buf[3].toInt() and 0xff) shl 8) or (buf[4].toInt() and 0xff)
        if (recLen <= 0 || recLen > 16384) return -1
        // verify it's a ClientHello
        if (buf.size < 6 || (buf[5].toInt() and 0xff) != 0x01) return -1
        return 5 + recLen
    }

    /**
     * Find the byte range of the SNI server_name field inside a ClientHello
     * record, or null if absent / unparseable. Returns the range covering
     * just the hostname bytes (the value the strategy splits at).
     */
    private fun findSniRange(hello: ByteArray): IntRange? {
        try {
            if (hello.size < 5 || (hello[0].toInt() and 0xff) != 0x16) return null
            // Record header (5) + Handshake header (4) + Version (2) + Random (32)
            // + SessionID length (1) + SessionID (?) + CipherSuites length (2) +
            // CipherSuites (?) + Compression length (1) + Compression (?) +
            // Extensions length (2) + Extensions ...
            var p = 5
            if (p + 4 > hello.size) return null
            if ((hello[p].toInt() and 0xff) != 0x01) return null // not ClientHello
            p += 4
            p += 2 // version
            p += 32 // random
            if (p + 1 > hello.size) return null
            val sidLen = hello[p].toInt() and 0xff; p += 1 + sidLen
            if (p + 2 > hello.size) return null
            val csLen = ((hello[p].toInt() and 0xff) shl 8) or (hello[p + 1].toInt() and 0xff); p += 2 + csLen
            if (p + 1 > hello.size) return null
            val compLen = hello[p].toInt() and 0xff; p += 1 + compLen
            if (p + 2 > hello.size) return null
            val extLen = ((hello[p].toInt() and 0xff) shl 8) or (hello[p + 1].toInt() and 0xff); p += 2
            val extEnd = p + extLen
            if (extEnd > hello.size) return null
            // iterate extensions
            while (p + 4 <= extEnd) {
                val type = ((hello[p].toInt() and 0xff) shl 8) or (hello[p + 1].toInt() and 0xff)
                val len = ((hello[p + 2].toInt() and 0xff) shl 8) or (hello[p + 3].toInt() and 0xff)
                p += 4
                if (p + len > extEnd) return null
                if (type == 0x0000) {
                    // SNI extension: ServerNameListLength(2) + nameType(1)=0 +
                    // ServerNameLength(2) + ServerName(...)
                    if (len < 5) return null
                    var q = p
                    val listLen = ((hello[q].toInt() and 0xff) shl 8) or (hello[q + 1].toInt() and 0xff); q += 2
                    if (listLen + 2 != len) return null
                    val nameType = hello[q].toInt() and 0xff; q += 1
                    if (nameType != 0x00) return null
                    val nameLen = ((hello[q].toInt() and 0xff) shl 8) or (hello[q + 1].toInt() and 0xff); q += 2
                    if (q + nameLen > p + len) return null
                    return q until (q + nameLen)
                }
                p += len
            }
            return null
        } catch (_: Exception) {
            return null
        }
    }

    private fun extractHost(s: String): String =
        s.substringBeforeLast(':').ifEmpty { s }

    private const val FIRST_READ_BYTES = 4096
    private const val FIRST_READ_TIMEOUT_MS = 800L
    private const val BUF = 16 * 1024
}
