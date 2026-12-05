package com.mlmvpn.scanner.engines.mami

import android.content.Context
import androidx.preference.PreferenceManager
import org.json.JSONArray
import org.json.JSONObject

/**
 * The Mami (یام‌یام / YamYam) catalog source and its persisted state.
 *
 * A source descriptor is the JSON the Mami ecosystem hands out:
 *
 *   {
 *     "endpoint": "/api/v1/catalog",
 *     "storage": "<base64url 32 bytes>",
 *     "audience": "com.yamyam.vpn.catalog.v1",
 *     "trustedSigningKeys": [ { "id": "catalog-2026-01", "spki": "<base64 SPKI>" } ]
 *   }
 *
 * "endpoint" is relative, so the base URL is a separate setting (the service's own domain is
 * the default; it can be pointed at a mirror). Everything is stored in default shared
 * preferences, the same pattern ZapretConfig / InjectorConfig use.
 *
 * The catalog is cached after a successful fetch: the file's configs survive a dead network
 * and a dead source domain (the same "last good copy" rule ArgoVPN documents for itself).
 */
object MamiConfig {

    const val DEFAULT_BASE_URL = "https://yamyamvpn.top"

    /** The source descriptor that ships with the tile (the one the owner provided). */
    const val DEFAULT_SOURCE_JSON = """{
  "endpoint": "/api/v1/catalog",
  "storage": "DI1SjVQNqaW3_wBomRQYVJLCSgStd-6xV3bcFICAwzA",
  "audience": "com.yamyam.vpn.catalog.v1",
  "trustedSigningKeys": [
    {
      "id": "catalog-2026-01",
      "spki": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUaBnBN18BKGzGUsUxx43vv5LBe0EMygqZoRjjk5pnKJS8XOadnBahBkPWBVIBcP5DgbAN4ikZpE1Dp_tbXCf1A"
    }
  ]
}"""

    data class SigningKey(val id: String, val spki: ByteArray) {
        val kind: CatalogSignatures.Kind? get() = CatalogSignatures.classify(spki)
        override fun equals(other: Any?) = other is SigningKey && id == other.id && spki.contentEquals(other.spki)
        override fun hashCode() = id.hashCode() * 31 + spki.contentHashCode()
    }

    data class Source(
        val endpoint: String,
        val storageKey: ByteArray,
        val audience: String,
        val signingKeys: List<SigningKey>,
    )

    class SourceParseException(message: String) : Exception(message)

    /** Parse a source descriptor (tolerant: extra fields ignored, one key is enough). */
    fun parseSource(jsonText: String): Source {
        val j = try { JSONObject(jsonText.trim()) } catch (e: Exception) {
            throw SourceParseException("not valid JSON")
        }
        val endpoint = j.optString("endpoint", "").trim()
        if (endpoint.isEmpty()) throw SourceParseException("missing endpoint")
        val storageB64 = j.optString("storage", "").trim()
        val storageKey = Ed25519.b64UrlDecode(storageB64)
            ?: throw SourceParseException("storage key is not base64url")
        if (storageKey.size != 32) throw SourceParseException("storage key must be 32 bytes, is ${storageKey.size}")
        val audience = j.optString("audience", "").trim()
        val keys = mutableListOf<SigningKey>()
        val arr = j.optJSONArray("trustedSigningKeys") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val k = arr.optJSONObject(i) ?: continue
            // A full SPKI (Ed25519 RFC 8410, or EC P-256/384/521), or a raw 32-byte Ed25519 key.
            val spki = Ed25519.b64UrlDecode(k.optString("spki", ""))
                ?: runCatching { java.util.Base64.getDecoder().decode(k.optString("spki", "")) }.getOrNull()
            if (spki != null && CatalogSignatures.classify(spki) != null) {
                keys += SigningKey(k.optString("id", "key-$i"), spki)
            }
        }
        if (keys.isEmpty()) throw SourceParseException("no usable trustedSigningKeys entry")
        return Source(endpoint, storageKey, audience, keys)
    }

    // ── persisted state ─────────────────────────────────────────────────────────────

    private const val KEY_SOURCE = "mami_source_json"
    private const val KEY_BASE_URL = "mami_base_url"
    private const val KEY_CACHED_CATALOG = "mami_cached_catalog"
    private const val KEY_LAST_FETCH = "mami_last_fetch_ms"
    private const val KEY_LAST_ERROR = "mami_last_error"

    private fun prefs(context: Context) = PreferenceManager.getDefaultSharedPreferences(context)

    fun sourceJson(context: Context): String =
        prefs(context).getString(KEY_SOURCE, DEFAULT_SOURCE_JSON) ?: DEFAULT_SOURCE_JSON

    fun setSourceJson(context: Context, json: String) {
        parseSource(json) // throws before anything is stored if it does not parse
        prefs(context).edit().putString(KEY_SOURCE, json).apply()
    }

    fun baseUrl(context: Context): String =
        prefs(context).getString(KEY_BASE_URL, DEFAULT_BASE_URL)?.trim()?.trimEnd('/')
            ?: DEFAULT_BASE_URL

    fun setBaseUrl(context: Context, url: String) {
        prefs(context).edit().putString(KEY_BASE_URL, url.trim().trimEnd('/')).apply()
    }

    fun cachedCatalog(context: Context): String? =
        prefs(context).getString(KEY_CACHED_CATALOG, null)

    fun cacheCatalog(context: Context, links: List<String>) {
        prefs(context).edit()
            .putString(KEY_CACHED_CATALOG, JSONArray(links).toString())
            .putLong(KEY_LAST_FETCH, System.currentTimeMillis())
            .putString(KEY_LAST_ERROR, "")
            .apply()
    }

    fun cachedLinks(context: Context): List<String> {
        val raw = cachedCatalog(context) ?: return emptyList()
        return try {
            val a = JSONArray(raw)
            (0 until a.length()).map { a.getString(it) }
        } catch (_: Exception) { emptyList() }
    }

    fun lastFetchMs(context: Context): Long = prefs(context).getLong(KEY_LAST_FETCH, 0L)

    fun lastError(context: Context): String? =
        prefs(context).getString(KEY_LAST_ERROR, null)?.takeIf { it.isNotEmpty() }

    fun setLastError(context: Context, error: String?) {
        prefs(context).edit().putString(KEY_LAST_ERROR, error ?: "").apply()
    }
}
