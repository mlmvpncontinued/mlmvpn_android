package com.mlmvpn.scanner.engines.veepn

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * VeePN free-tier API client (guest, no account). Ported from VPeeN (github.com/SirBNL/VPeeN,
 * vpeen/api.py): POST /v3/launch/ -> Bearer access token; GET /v3/location/extension/ -> free
 * locations (proxyType==0); POST /v3/server/list/ {protocol:"https", region, type:0} -> HTTPS
 * CONNECT-proxy servers with basic auth. The API base rotates across VeePN's front domains
 * (antpeak/hibchr/hisball/bitphox/freloop/tronlit/tronyza) with S3 + proigor reserve buckets,
 * so reachability inside Iran follows the same rotation the extension uses.
 */
object VeePnApi {
    private const val APP_VERSION = "5.0.2"
    private const val DEVICE_NAME = "Chrome 130"
    private val UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
    private val DEFAULT_DOMAINS = listOf(
        "https://antpeak.com", "https://hibchr.com", "https://hisball.com",
        "https://bitphox.com", "https://freloop.com", "https://tronlit.com", "https://tronyza.com",
    )
    private val RESERVE_BUCKETS = listOf(
        "https://s3-oregon-1.s3-us-west-2.amazonaws.com/api.json",
        "https://proigor.com/payload.json",
    )
    private val JSON = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS).build()
    private const val TOKEN_TTL_MS = 7L * 24 * 3600 * 1000

    @Volatile var udid: String? = null
    @Volatile private var token: String? = null
    @Volatile private var tokenAt = 0L
    @Volatile private var domainsCache: List<String>? = null

    data class Location(val id: String, val region: String, val country: String)
    data class Server(
        val host: String, val port: Int, val user: String, val pass: String,
        val addresses: List<String>, val sni: String,
    )

    private fun allDomains(): List<String> {
        domainsCache?.let { return it }
        val list = DEFAULT_DOMAINS.toMutableList()
        for (b in RESERVE_BUCKETS) {
            try {
                val body = httpText(b, "GET", null, null)
                val j = JSONObject(body)
                val free = (j.optJSONObject("domains") ?: j).optJSONArray("free") ?: continue
                for (i in 0 until free.length()) {
                    val u = free.optString(i).trim().removeSuffix("/")
                    if (u.startsWith("https://") && u.length > 12 && u !in list) list.add(u)
                }
            } catch (_: Exception) {}
        }
        domainsCache = list
        return list
    }

    private fun httpText(url: String, method: String, body: String?, bearer: String?): String {
        val rb = Request.Builder().url(url).header("User-Agent", UA)
        if (bearer != null) rb.header("Authorization", "Bearer $bearer")
        if (body != null) rb.method(method, body.toRequestBody(JSON)) else rb.method(method, null)
        client.newCall(rb.build()).execute().use { res ->
            if (!res.isSuccessful) throw IllegalStateException("HTTP ${res.code} for $url")
            return res.body?.string() ?: ""
        }
    }

    fun ensureToken(): String {
        val now = System.currentTimeMillis()
        if (token != null && now - tokenAt < TOKEN_TTL_MS) return token!!
        val udidVal = udid ?: UUID.randomUUID().toString().also { udid = it }
        val body = JSONObject()
            .put("udid", udidVal).put("appVersion", APP_VERSION).put("platform", "chrome")
            .put("platformVersion", UA).put("timeZone", TimeZone.getDefault().id)
            .put("deviceName", DEVICE_NAME).toString()
        for (d in allDomains()) {
            try {
                val access = JSONObject(httpText("${d.trimEnd('/')}/v3/launch/", "POST", body, null)).optString("access")
                if (access.isNotEmpty()) { token = access; tokenAt = now; return access }
            } catch (_: Exception) {}
        }
        error("VeePN: could not obtain access token")
    }

    fun locations(): List<Location> {
        val tok = ensureToken()
        for (d in allDomains()) {
            try {
                val arr = JSONObject(httpText("${d.trimEnd('/')}/v3/location/extension/", "GET", null, tok)).optJSONArray("locations") ?: return emptyList()
                val out = mutableListOf<Location>()
                for (i in 0 until arr.length()) {
                    val l = arr.optJSONObject(i) ?: continue
                    if (l.optInt("proxyType") == 0) out.add(
                        Location(l.optString("id"), l.optString("region"), l.optString("country").ifBlank { l.optString("name") })
                    )
                }
                return out
            } catch (_: Exception) {}
        }
        return emptyList()
    }

    fun serverList(region: String): List<Server> {
        val tok = ensureToken()
        val body = JSONObject().put("protocol", "https").put("region", region).put("type", 0).toString()
        for (d in allDomains()) {
            try {
                val arr = JSONArray(httpText("${d.trimEnd('/')}/v3/server/list/", "POST", body, tok))
                val out = mutableListOf<Server>()
                for (i in 0 until arr.length()) {
                    val s = arr.optJSONObject(i) ?: continue
                    val port = s.optInt("port")
                    val addr = s.optJSONArray("addresses") ?: continue
                    if (port == 0 || addr.length() == 0) continue
                    val addrs = (0 until addr.length()).mapNotNull { addr.optString(it).takeIf { it.isNotEmpty() } }
                    val sni = s.optString("sni").ifBlank { s.optString("host").ifBlank { addrs.firstOrNull() ?: "" } }
                    out.add(Server(addrs.firstOrNull() ?: sni, port, s.optString("username"), s.optString("password"), addrs, sni))
                }
                if (out.isNotEmpty()) return out
            } catch (_: Exception) {}
        }
        error("VeePN: no servers for region $region")
    }
}
