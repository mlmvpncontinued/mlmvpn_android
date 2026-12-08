package com.mlmvpn.scanner.engines.veepn

import android.util.Log
import com.mlmvpn.scanner.MyVpnService
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocketFactory

/**
 * Local SOCKS5 server that forwards each connection through a VeePN HTTPS-CONNECT proxy.
 *
 * Apps -> TUN -> tun2socks -> THIS SOCKS5 (127.0.0.1:10812) -> for each connection: TLS to a
 * VeePN proxy server (the socket protect()ed so it leaves by the physical network), HTTP CONNECT
 * with Proxy-Authorization basic, then a plain byte relay. Mirrors VPeeN's vpeen/upstream.py.
 *
 * protect() is essential: without it the TLS socket to the VeePN proxy re-enters the TUN and
 * loops -- the same class of bug Zapret and SlipNet had.
 */
object VeePnTunnel {
    private const val TAG = "VeePnTunnel"
    const val DEFAULT_PORT = 10812

    @Volatile private var server: ServerSocket? = null
    private val running = AtomicBoolean(false)
    private val active = AtomicInteger(0)
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "veepn-conn-${active.incrementAndGet()}").apply { isDaemon = true }
    }

    /** The VeePN servers fetched for the chosen region; the relay picks one at random per connection. */
    @Volatile var servers: List<VeePnApi.Server> = emptyList()

    fun start(port: Int = DEFAULT_PORT): Boolean {
        if (running.get()) return true
        return try {
            val s = ServerSocket().apply {
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port))
                reuseAddress = true
            }
            server = s
            running.set(true)
            Thread({ acceptLoop(s) }, "veepn-accept").apply { isDaemon = true; start() }
            Log.i(TAG, "SOCKS5 listening on 127.0.0.1:$port (${servers.size} upstream servers)")
            true
        } catch (e: Exception) {
            Log.e(TAG, "bind failed: ${e.message}")
            false
        }
    }

    private fun acceptLoop(s: ServerSocket) {
        while (running.get()) {
            val client = try { s.accept() } catch (e: Exception) { if (running.get()) continue else break }
            pool.execute { handle(client) }
        }
    }

    private fun handle(client: Socket) {
        try {
            // Disable Nagle on the SOCKS5 client (tun2socks side). Without this, every
            // small relay write is buffered by the kernel for up to 40ms waiting for an
            // ACK — for 100KB of 1.4KB TLS segments that's ~2.8s of pure Nagle delay.
            // Same fix as ZapretInterceptor; OpenVpnSplitRelay already sets this.
            try { client.tcpNoDelay = true } catch (_: Exception) {}
            val ci = client.getInputStream(); val co = client.getOutputStream()
            // SOCKS5 greeting
            if (ci.read() != 0x05) { client.close(); return }
            val n = ci.read()
            readFully(ci, ByteArray(n))
            co.write(byteArrayOf(0x05, 0x00)); co.flush()
            // request
            if (ci.read() != 0x05) { client.close(); return }
            val cmd = ci.read(); ci.read() // reserved
            if (cmd != 0x01) { co.write(byteArrayOf(0x05, 0x07)); co.flush(); client.close(); return } // CONNECT only
            val atyp = ci.read()
            val host: String = when (atyp) {
                0x01 -> { val a = ByteArray(4); readFully(ci, a); a.joinToString(".") { (it.toInt() and 0xff).toString() } }
                0x03 -> { val len = ci.read(); val a = ByteArray(len); readFully(ci, a); String(a) }
                0x04 -> { val a = ByteArray(16); readFully(ci, a); "[" + a.joinToString(":") { "%02x".format(it) } + "]" }
                else -> { co.write(byteArrayOf(0x05, 0x08)); co.flush(); client.close(); return }
            }
            val port = ((ci.read() and 0xff) shl 8) or (ci.read() and 0xff)
            val srv = servers.randomOrNull()
            if (srv == null) { co.write(byteArrayOf(0x05, 0x05)); co.flush(); client.close(); return }
            val up = connectViaProxy(srv, host, port)
            if (up == null) { co.write(byteArrayOf(0x05, 0x05)); co.flush(); client.close(); return }
            // success reply: bound 0.0.0.0:0
            co.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); co.flush()
            val ui = up.getInputStream(); val uo = up.getOutputStream()
            val t1 = Thread({ pipe(ci, uo) }, "veepn-up").apply { isDaemon = true }
            val t2 = Thread({ pipe(ui, co) }, "veepn-down").apply { isDaemon = true }
            t1.start(); t2.start(); t1.join(); t2.join()
            up.close(); client.close()
        } catch (_: Exception) { runCatching { client.close() } }
    }

    private fun connectViaProxy(srv: VeePnApi.Server, host: String, port: Int): Socket? {
        val addr = srv.addresses.firstOrNull() ?: return null
        return try {
            val raw = Socket()
            // Disable Nagle on the upstream socket — the relay writes small TLS
            // segments to this socket, and without tcpNoDelay the kernel delays each
            // write by up to 40ms. This is the same fix as ZapretInterceptor.
            raw.tcpNoDelay = true
            // Exclude the upstream socket from the VPN TUN, or it loops back into tun2socks.
            // protect(Socket) returns Boolean — log it so a silent failure (instance null
            // or protect returned false) shows up in logcat instead of looking like success.
            val svc = MyVpnService.instance
            if (svc == null) {
                Log.w(TAG, "protect: MyVpnService.instance is NULL — upstream socket will re-enter TUN")
            } else {
                val ok = runCatching { svc.protect(raw) }.getOrDefault(false)
                if (!ok) Log.w(TAG, "protect(socket) returned FALSE for ${addr}:${srv.port} — fd will re-enter TUN")
            }
            raw.connect(InetSocketAddress(addr, srv.port), 10000)
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, srv.sni.ifBlank { addr }, srv.port, true) as Socket
            val auth = android.util.Base64.encodeToString("${srv.user}:${srv.pass}".toByteArray(), android.util.Base64.NO_WRAP)
            val req = "CONNECT $host:$port HTTP/1.1\r\nHost: $host:$port\r\n" +
                "Proxy-Authorization: Basic $auth\r\nProxy-Connection: Keep-Alive\r\n\r\n"
            ssl.getOutputStream().write(req.toByteArray())
            ssl.getOutputStream().flush()
            val status = readLine(ssl.getInputStream())
            if (!status.contains(" 200 ")) { ssl.close(); return null }
            while (true) { val l = readLine(ssl.getInputStream()); if (l.isEmpty()) break }
            ssl
        } catch (e: Exception) { Log.w(TAG, "connect-via-proxy failed (${addr}:${srv.port}): ${e.message}"); null }
    }

    private fun readLine(inp: InputStream): String {
        val sb = StringBuilder()
        while (true) {
            val c = inp.read()
            if (c == -1 || c == '\n'.code) break
            if (c != '\r'.code) sb.append(c.toChar())
        }
        return sb.toString()
    }

    private fun pipe(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(8192)
        try { while (true) { val n = inp.read(buf); if (n < 0) break; out.write(buf, 0, n); out.flush() } }
        catch (_: Exception) {}
        runCatching { inp.close() }; runCatching { out.close() }
    }

    private fun readFully(inp: InputStream, b: ByteArray) {
        var off = 0
        while (off < b.size) { val n = inp.read(b, off, b.size - off); if (n < 0) break; off += n }
    }

    fun stop() {
        running.set(false)
        server?.let { runCatching { it.close() } }
        server = null
    }
}
