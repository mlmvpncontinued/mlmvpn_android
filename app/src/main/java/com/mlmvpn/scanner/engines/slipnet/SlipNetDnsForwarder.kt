package com.mlmvpn.scanner.engines.slipnet

import android.util.Log
import com.mlmvpn.scanner.MyVpnService
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketAddress
import java.util.concurrent.Executors

/**
 * Local UDP DNS forwarder that protects its outbound socket from the VPN TUN.
 *
 * SlipNet's gomobile DNSTT core (`mobile.Mobile.newClient`) opens its own UDP sockets to
 * the configured DNS resolvers. Those sockets are NOT protect()ed by VpnService, so when
 * SlipNet is the active engine the resolver queries re-enter the TUN, bridge into SlipNet's
 * own SOCKS port, and loop -- the same self-loop Zapret had. Unlike Zapret the loop is inside
 * a native core with no protect hook, so the fix is a userspace forwarder: the DNSTT client
 * is pointed at 127.0.0.1:<port> (loopback never enters the TUN), and this forwarder relays
 * each query to the real upstream resolver over a socket that IS protect()ed, so it leaves
 * by the physical network as a DNS query should.
 *
 * Single-threaded accept loop with a cached pool of per-query forwarders; each query tries
 * the upstreams in order until one answers. Best-effort: if the forwarder cannot bind or no
 * upstream answers, the caller falls back to the original resolver string.
 */
object SlipNetDnsForwarder {
    private const val TAG = "SlipNetDns"
    private const val BUF = 4096

    @Volatile private var server: DatagramSocket? = null
    @Volatile private var boundPort: Int = 0
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "slipnet-dns-fw-${System.nanoTime()}").apply { isDaemon = true }
    }

    /** Start listening on an ephemeral port. Returns "127.0.0.1:<port>" to pass as the
     *  DNSTT resolver, or null if the forwarder could not bind. */
    @Synchronized
    fun start(upstreamResolvers: String): String? {
        stop()
        val upstreams = upstreamResolvers.split(',', ';', ' ', '\n')
            .mapNotNull { it.trim().takeIf { s -> s.isNotEmpty() } }
        if (upstreams.isEmpty()) return null
        return try {
            val s = DatagramSocket(0)
            s.reuseAddress = true
            server = s
            boundPort = s.localPort
            Thread({ acceptLoop(s, upstreams) }, "slipnet-dns-accept").apply { isDaemon = true }.start()
            Log.i(TAG, "DNS forwarder on 127.0.0.1:$boundPort -> ${upstreams.joinToString()}")
            "127.0.0.1:$boundPort"
        } catch (e: Exception) {
            Log.e(TAG, "forwarder bind failed: ${e.message}")
            server = null
            null
        }
    }

    private fun acceptLoop(s: DatagramSocket, upstreams: List<String>) {
        val buf = ByteArray(BUF)
        while (!s.isClosed) {
            try {
                val req = DatagramPacket(buf, buf.size)
                s.receive(req)
                val query = req.data.copyOfRange(0, req.length)
                val replyTo: SocketAddress = req.socketAddress
                pool.execute { forward(query, upstreams, replyTo, s) }
            } catch (e: Exception) {
                if (!s.isClosed) Log.w(TAG, "accept: ${e.message}")
            }
        }
    }

    private fun forward(query: ByteArray, upstreams: List<String>, replyTo: SocketAddress, server: DatagramSocket) {
        for (up in upstreams) {
            var out: DatagramSocket? = null
            try {
                val (host, port) = parseHostPort(up, 53)
                out = DatagramSocket()
                // Exclude this socket from the VPN TUN so the query reaches the physical
                // network. protect(DatagramSocket) returns Boolean — log it so a silent
                // failure (instance null or protect returned false) shows up in logcat
                // instead of looking like success (which would cause the DNS self-loop).
                val svc = MyVpnService.instance
                if (svc == null) {
                    Log.w(TAG, "protect: MyVpnService.instance is NULL — DNS query will re-enter TUN")
                } else {
                    val ok = runCatching { svc.protect(out) }.getOrDefault(false)
                    if (!ok) Log.w(TAG, "protect(datagramSocket) returned FALSE for $up — fd will re-enter TUN")
                }
                out.soTimeout = 4000
                out.send(DatagramPacket(query, query.size, InetAddress.getByName(host), port))
                val resp = ByteArray(BUF)
                val rp = DatagramPacket(resp, resp.size)
                out.receive(rp)
                val reply = rp.data.copyOfRange(0, rp.length)
                server.send(DatagramPacket(reply, reply.size, replyTo))
                return
            } catch (_: Exception) {
                // try the next upstream
            } finally {
                out?.close()
            }
        }
    }

    private fun parseHostPort(s: String, defaultPort: Int): Pair<String, Int> {
        val cleaned = s.removePrefix("udp://").removePrefix("tls://").trim()
        // host:port (IPv4) -- a colon after the first char and a numeric tail
        val colon = cleaned.lastIndexOf(':')
        if (colon in 1 until cleaned.length - 1) {
            val tail = cleaned.substring(colon + 1)
            val port = tail.toIntOrNull()
            if (port != null && port in 1..65535 && !cleaned.startsWith("[")) {
                return cleaned.substring(0, colon) to port
            }
        }
        return cleaned to defaultPort
    }

    fun stop() {
        server?.let { runCatching { it.close() } }
        server = null
        boundPort = 0
    }
}
