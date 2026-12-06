package com.mlmvpn.scanner.engines.mami

import android.content.Context
import android.util.Base64
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * The Mami catalog client, rewritten against the REAL protocol (jadx'd MamiApi + MamiEnvelope +
 * MamiDeadDrop). Replaces the tolerant-guess client.
 *
 * Flow: resolve the live host from the dead-drops (Google Doc + GitHub, NOT the dead
 * yamyamvpn.top) -> POST /api/v1/device/register {deviceId, client} -> Bearer token -> for each
 * payload version [8..3]: MamiEnvelope.newRequest -> POST /api/v1/catalog (Bearer, the signed
 * request body) -> MamiEnvelope.open (ECDSA verify + RSA-OAEP unwrap + AES-GCM decrypt) ->
 * parse the plaintext catalog into VLESS URIs the app connects through Xray.
 *
 * Whatever VLESS/VMess/Trojan/SS URIs come out are standard NODE_URI configs, same as every other
 * source. extractLinks/linkName are kept for the import sheet and RadikalScreen.
 */
object MamiCatalog {
    private val JSON = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(40, TimeUnit.SECONDS).build()
    private val PAYLOAD_VERSIONS = intArrayOf(8, 7, 6, 5, 4, 3)
    private const val PREFS = "mami_state"
    private const val KEY_DEVICE = "deviceId"
    private const val KEY_TOKEN = "accessToken"
    private const val KEY_HOST = "host"

    data class Result(val links: List<String>, val envelope: String, val decryptMode: String)

    suspend fun fetch(baseUrl: String, source: MamiConfig.Source): Result = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        val ctx = appContext ?: throw IllegalStateException("MamiCatalog: no app context")
        val host = (MamiDeadDrop.resolve() ?: prefs(ctx).getString(KEY_HOST, null) ?: baseUrl).trimEnd('/')
        prefs(ctx).edit().putString(KEY_HOST, host).apply()
        val trusted = source.signingKeys.associate { key ->
            key.id to run {
                // key.spki is already the decoded X.509 SubjectPublicKeyInfo bytes (MamiConfig
                // base64-decoded the JSON string at parse time), so use them directly.
                java.security.KeyFactory.getInstance("EC")
                    .generatePublic(java.security.spec.X509EncodedKeySpec(key.spki))
            }
        }
        val token = ensureToken(ctx, host)
        val recipient = MamiIdentity.freshRecipient(ctx)
        // endpoint is a full path like /api/v1/catalog -> host + endpoint
        val catUrl = host + (if (source.endpoint.startsWith("/")) source.endpoint else "/api/v1/" + source.endpoint)
        var lastErr: String? = null
        for (pv in PAYLOAD_VERSIONS) {
            val req = MamiEnvelope.newRequest(source.audience, 0L, pv, recipient, 0L)
            val resp = try {
                http(ctx, catUrl, "POST", req.body, token)
            } catch (e: Exception) { lastErr = "http: ${e.message}"; continue }
            if (resp.first == 401) {
                // token rejected -> re-register once
                prefs(ctx).edit().remove(KEY_TOKEN).apply()
                val tok2 = ensureToken(ctx, host)
                val resp2 = runCatching { http(ctx, catUrl, "POST", req.body, tok2) }.getOrNull()
                if (resp2 == null || resp2.first !in 200..299) { lastErr = "401 after refresh"; continue }
                val opened = openEnvelope(resp2.second, req.ctx, trusted)
                if (opened != null) return@withContext buildResult(opened, host, pv)
                continue
            }
            if (resp.first !in 200..299) { lastErr = "HTTP ${resp.first}"; continue }
            val opened = openEnvelope(resp.second, req.ctx, trusted)
            if (opened != null) return@withContext buildResult(opened, host, pv)
            lastErr = "envelope open failed"
        }
        throw IllegalStateException("Mami catalog fetch failed (${lastErr ?: "no version matched"})")
    }

    private fun openEnvelope(body: String, ctx: MamiEnvelope.RequestCtx, trusted: Map<String, java.security.PublicKey>): MamiEnvelope.Opened? =
        try { MamiEnvelope.open(body.toByteArray(Charsets.UTF_8), ctx, trusted, 0L) } catch (_: Exception) { null }

    private fun buildResult(opened: MamiEnvelope.Opened, host: String, pv: Int): Result {
        val links = extractVless(String(opened.plaintext, Charsets.UTF_8))
        return Result(links, "dead-drop:$host", "real-envelope/v$pv")
    }

    private fun ensureToken(ctx: Context, host: String): String {
        prefs(ctx).getString(KEY_TOKEN, null)?.let { return it }
        val deviceId = prefs(ctx).getString(KEY_DEVICE, null) ?: UUID.randomUUID().toString().also { prefs(ctx).edit().putString(KEY_DEVICE, it).apply() }
        val body = JSONObject()
            .put("deviceId", deviceId)
            .put("client", JSONObject().put("p", "android").put("v", "1.0.12").put("c", 56))
            .toString()
        val (code, resp) = http(ctx, "$host/api/v1/device/register", "POST", body, null)
        if (code !in 200..299) throw IllegalStateException("Mami register failed: HTTP $code")
        val access = JSONObject(resp).optString("accessToken").ifBlank { JSONObject(resp).optString("access") }
        if (access.isEmpty()) throw IllegalStateException("Mami register: no token in response")
        prefs(ctx).edit().putString(KEY_TOKEN, access).apply()
        return access
    }

    private fun http(ctx: Context, url: String, method: String, body: String?, bearer: String?): Pair<Int, String> {
        val rb = Request.Builder().url(url)
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-store")
            .header("User-Agent", "Dalvik/2.1.0 (Linux; U; Android 14; Android device Build/UP1A.231005.007")
            .header("X-YY-Client", "0fb27d68b9dfe7fcf111e3b05ab73a917d3a6f32eb050e27")
        if (bearer != null) rb.header("Authorization", "Bearer $bearer")
        if (body != null) rb.method(method, body.toRequestBody(JSON)) else rb.method(method, null)
        client.newCall(rb.build()).execute().use { res ->
            val text = res.body?.string() ?: ""
            return res.code to text
        }
    }

    /** Parse the decrypted catalog JSON into VLESS URIs. */
    fun extractVless(plaintext: String): List<String> {
        val out = mutableListOf<String>()
        try {
            val root = JSONObject(plaintext)
            val servers = root.optJSONArray("servers") ?: return emptyList()
            for (i in 0 until servers.length()) {
                val s = servers.optJSONObject(i) ?: continue
                val uri = serverToVless(s) ?: continue
                if (uri.isNotEmpty()) out.add(uri)
            }
        } catch (_: Exception) {}
        return out
    }

    private fun serverToVless(s: JSONObject): String? {
        val protocol = s.optString("protocol")
        if (protocol != "vless" && protocol != "vless-xhttp" && protocol != "vless-raw-reality" && protocol != "vless-grpc-reality" && protocol != "trojan") return null
        val host = s.optString("host").ifBlank { return null }
        val port = s.optInt("port").takeIf { it > 0 } ?: return null
        val vless = s.optJSONObject("vless") ?: return null
        val uuid = vless.optString("uuid").ifBlank { return null }
        val tlsName = s.optString("tlsServerName").ifBlank { host }
        val network = vless.optString("network", "raw")
        val security = vless.optString("security", "tls")
        val params = StringBuilder()
        fun p(k: String, v: String) { if (v.isNotBlank()) { if (params.isNotEmpty()) params.append("&"); params.append(k).append("=").append(java.net.URLEncoder.encode(v, "UTF-8")) } }
        p("security", security); p("sni", tlsName); p("type", network); p("fp", "chrome")
        when (security) {
            "reality" -> {
                val r = vless.optJSONObject("reality")
                if (r != null) { p("pbk", r.optString("publicKey")); p("sid", r.optString("shortId")); p("spx", r.optString("spiderX", "/")) }
            }
            "tls" -> {
                val t = vless.optJSONObject("tls")
                if (t != null) { p("alpn", t.optJSONArray("alpn")?.let { a -> (0 until a.length()).joinToString(",") { a.optString(it) } } ?: "") }
            }
        }
        when (network) {
            "ws" -> { val w = vless.optJSONObject("ws"); if (w != null) { p("host", w.optString("host")); p("path", w.optString("path", "/")) } }
            "grpc" -> { val g = vless.optJSONObject("grpc"); if (g != null) p("serviceName", g.optString("serviceName")) }
            "xhttp" -> { val x = vless.optJSONObject("xhttp"); if (x != null) { p("host", x.optString("host")); p("path", x.optString("path", "/")); p("mode", x.optString("mode", "auto")) } }
            "httpupgrade" -> { val h = vless.optJSONObject("httpupgrade"); if (h != null) { p("host", h.optString("host")); p("path", h.optString("path", "/")) } }
        }
        val flow = vless.optString("flow")
        if (flow.isNotEmpty()) p("flow", flow)
        val name = s.optString("country").ifBlank { s.optString("city").ifBlank { host } }
        return "vless://$uuid@$host:$port?${params}#${java.net.URLEncoder.encode(name, "UTF-8")}"
    }

    // -- kept for the import sheet + RadikalScreen --
    fun extractLinks(text: String): List<String> {
        val prefixes = listOf("vless://", "vmess://", "trojan://", "ss://")
        return text.lines().map { it.trim() }.filter { l -> prefixes.any { l.startsWith(it) } }
    }
    fun linkName(link: String): String {
        val frag = link.substringAfter('#', "")
        if (frag.isNotEmpty()) return java.net.URLDecoder.decode(frag, "UTF-8")
        return link.removePrefix("vless://").removePrefix("vmess://").removePrefix("trojan://").removePrefix("ss://").substringBefore('?').take(32)
    }

    @Volatile private var appContext: Context? = null
    fun init(context: Context) { appContext = context.applicationContext }
    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
