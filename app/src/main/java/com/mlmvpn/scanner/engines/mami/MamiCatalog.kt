package com.mlmvpn.scanner.engines.mami

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * The Mami catalog client.
 *
 * The wire format of the real service is not public (the app that uses it is closed, and its
 * domain, yamyamvpn.top, currently does not even resolve), so this client is deliberately
 * TOLERANT: it recognises the envelope shapes a signed-plus-encrypted catalog plausibly takes
 * (a JSON body with a b64 payload + signature, a compact or general JWS, or a binary
 * nonce||ciphertext body with detached signature headers), verifies the Ed25519 signature
 * against the source's trustedSigningKeys, and then tries the authenticated decryption modes
 * a 32-byte "storage" key plausibly keys (plain, AES-256-GCM with 12-byte nonce prefix,
 * ChaCha20-Poly1305, each with and without the audience as AAD). Every step reports WHICH
 * shape worked or failed, so "did not match" is a diagnostic, not a dead end.
 *
 * Whatever links come out are standard VLESS/VMess/Trojan/SS URIs the app already connects
 * through its Xray core (NODE_URI), same as every other config source.
 */
object MamiCatalog {

    data class Result(
        val links: List<String>,
        /** Which envelope shape was recognised, for the screen's status line. */
        val envelope: String,
        /** Which decryption mode worked ("plain" when the payload was signed only). */
        val decryptMode: String,
    )

    class FetchException(message: String) : Exception(message)

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private val LINK_PREFIXES = listOf("vless://", "vmess://", "trojan://", "ss://")

    suspend fun fetch(
        baseUrl: String,
        source: MamiConfig.Source,
    ): Result = withContext(Dispatchers.IO) {
        val url = baseUrl.removeSuffix("/") + "/" + source.endpoint.removePrefix("/")
        val req = Request.Builder().url(url).get()
            .header("User-Agent", "MLMVPN")
            // "audience" binding, sent both ways a server might read it.
            .header("X-Audience", source.audience)
            .header("Accept", "application/json, application/octet-stream")
            .build()
        val body = client.newCall(req).execute().use { res ->
            if (!res.isSuccessful) throw FetchException("HTTP ${res.code}")
            val bytes = res.body?.bytes() ?: throw FetchException("empty body")
            val detachedSig = res.header("X-Signature")
            val detachedKid = res.header("X-Key-Id") ?: res.header("X-Kid")
            Triple(bytes, detachedSig, detachedKid)
        }

        val (payload, signature, keyId, envelope) = openEnvelope(body.first, body.second, body.third)
        verify(source, payload, signature, keyId)

        val (plain, mode) = decryptPayload(source, payload)
        val links = extractLinks(plain)
            ?: throw FetchException("signature OK ($envelope / $mode) but no vless:// link inside")
        Result(links, envelope, mode)
    }

    // ── envelope ───────────────────────────────────────────────────────────────────

    private data class Envelope(val payload: ByteArray, val signature: ByteArray?, val keyId: String?, val kind: String)

    /** Recognise the envelope and pull out (payload, signature, keyId). Signature may be null. */
    private fun openEnvelope(bytes: ByteArray, detachedSig: String?, detachedKid: String?): Envelope {
        val text = bytes.toString(Charsets.UTF_8)
        // JWS compact FIRST: base64url(header).base64url(payload).base64url(signature) is not
        // valid JSON, so the JSONObject attempt below would throw and skip this shape.
        if (text.trim().count { it == '.' } == 2) {
            val parts = text.trim().split('.')
            val header = runCatching {
                JSONObject(String(Ed25519.b64UrlDecode(parts[0]) ?: ByteArray(0), Charsets.UTF_8))
            }.getOrNull()
            val payload = Ed25519.b64UrlDecode(parts[1])
            val sig = Ed25519.b64UrlDecode(parts[2])
            if (payload != null && sig != null) {
                return Envelope(payload, sig, header?.optString("kid"), "jws-compact")
            }
        }
        val asJson = runCatching { JSONObject(text) }.getOrNull()
        if (asJson != null) {
            // {payload|data: b64, sig|signature: b64, kid|keyId: id}
            val payloadField = firstOf(asJson, "payload", "data", "body")
            val sigField = firstOf(asJson, "sig", "signature")
            if (payloadField != null) {
                val payload = Ed25519.b64UrlDecode(payloadField)
                    ?: runCatching { java.util.Base64.getDecoder().decode(payloadField) }.getOrNull()
                val sig = sigField?.let { b64Flexible(it) }
                if (payload != null) return Envelope(payload, sig, asJson.optStringOrNull("kid") ?: asJson.optStringOrNull("keyId"), "json-payload")
            }
            // JWS general: {payload: b64url, signatures: [{protected|header, signature}]}
            val sigs = asJson.optJSONArray("signatures")
            if (asJson.has("payload") && sigs != null && sigs.length() > 0) {
                val s0 = sigs.optJSONObject(0) ?: JSONObject()
                val sig = b64Flexible(s0.optString("signature"))
                val kid = runCatching {
                    val hdr = if (s0.has("protected"))
                        JSONObject(String(Ed25519.b64UrlDecode(s0.getString("protected")) ?: ByteArray(0), Charsets.UTF_8))
                    else s0.optJSONObject("header") ?: JSONObject()
                    hdr.optString("kid")
                }.getOrNull()
                val payload = Ed25519.b64UrlDecode(asJson.getString("payload"))
                if (payload != null && sig != null) return Envelope(payload, sig, kid, "jws-general")
            }
        }
        // Binary body with a detached signature in headers: [nonce][ciphertext+tag].
        if (detachedSig != null) {
            val sig = b64Flexible(detachedSig)
            if (sig != null) return Envelope(bytes, sig, detachedKid, "binary-detached")
        }
        // Unsigned JSON catalog: accepted only as a documented fallback so the tile is testable
        // against any mirror; the fetcher still records which envelope this was.
        if (asJson != null && (asJson.has("configs") || asJson.has("servers") || asJson.has("catalog"))) {
            return Envelope(bytes, null, null, "json-unsigned")
        }
        throw FetchException("unrecognised envelope (${bytes.size}B body)")
    }

    /** Verify, or throw a sentence that names the failure. */
    private fun verify(source: MamiConfig.Source, payload: ByteArray, signature: ByteArray?, keyId: String?) {
        if (signature == null) {
            throw FetchException("catalog is not signed -- rejected (trustedSigningKeys exist)")
        }
        val candidates = source.signingKeys.filter { keyId == null || it.id == keyId }
        if (candidates.isEmpty()) throw FetchException("no trusted key named '$keyId'")
        val matched = candidates.any { CatalogSignatures.verify(it.spki, payload, signature) }
        if (!matched) throw FetchException("signature did not verify against key '${candidates.first().id}' (${candidates.first().kind})")
    }

    // ── decryption ────────────────────────────────────────────────────────────────

    private fun decryptPayload(source: MamiConfig.Source, payload: ByteArray): Pair<String, String> {
        // 1. The payload may simply be the signed plaintext.
        val utf8 = payload.toString(Charsets.UTF_8)
        if (LINK_PREFIXES.any { utf8.contains(it) } || utf8.trimStart().startsWith("{") || utf8.trimStart().startsWith("[")) {
            return utf8 to "plain"
        }
        val key = source.storageKey
        val aad = source.audience.toByteArray(Charsets.UTF_8)
        // 2. AES-256-GCM, nonce = first 12 bytes.
        aesGcm(key, payload, null)?.let { return it to "aes-256-gcm" }
        aesGcm(key, payload, aad)?.let { return it to "aes-256-gcm+aad" }
        // 3. ChaCha20-Poly1305 (Conscrypt provides it on modern Androids), 12-byte nonce.
        chaCha20(key, payload, null)?.let { return it to "chacha20-poly1305" }
        chaCha20(key, payload, aad)?.let { return it to "chacha20-poly1305+aad" }
        throw FetchException("payload decrypt failed (tried plain / AES-GCM / ChaCha20-Poly1305)")
    }

    private fun aesGcm(key: ByteArray, payload: ByteArray, aad: ByteArray?): String? = runCatching {
        if (payload.size < 29) return null
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            javax.crypto.Cipher.DECRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, payload, 0, 12),
        )
        aad?.let { cipher.updateAAD(it) }
        String(cipher.doFinal(payload, 12, payload.size - 12), Charsets.UTF_8)
    }.getOrNull()

    private fun chaCha20(key: ByteArray, payload: ByteArray, aad: ByteArray?): String? = runCatching {
        if (payload.size < 29) return null
        val cipher = javax.crypto.Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            javax.crypto.Cipher.DECRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "ChaCha20"),
            javax.crypto.spec.IvParameterSpec(payload.copyOfRange(0, 12)),
        )
        aad?.let { cipher.updateAAD(it) }
        String(cipher.doFinal(payload, 12, payload.size - 12), Charsets.UTF_8)
    }.getOrNull()

    // ── link extraction ───────────────────────────────────────────────────────────

    /** vless:// etc. links from plaintext or from a whole-blob base64 subscription. */
    fun extractLinks(text: String): List<String> {
        val direct = scanLinks(text)
        if (direct.isNotEmpty()) return direct
        val decoded = runCatching {
            val cleaned = text.trim().replace("\n", "").replace("\r", "")
            String(java.util.Base64.getDecoder().decode(cleaned), Charsets.UTF_8)
        }.getOrNull() ?: return emptyList()
        return scanLinks(decoded)
    }

    private fun scanLinks(text: String): List<String> {
        return text.split("\n", "\r", " ", ",", ";", "\"", "'", "<", ">")
            .map { it.trim() }
            .filter { link -> LINK_PREFIXES.any { link.startsWith(it) } }
            .distinct()
    }

    // ── helpers ───────────────────────────────────────────────────────────────────

    private fun firstOf(j: JSONObject, vararg names: String): String? {
        for (n in names) { val v = j.optString(n, ""); if (v.isNotEmpty()) return v }
        return null
    }

    private fun JSONObject.optStringOrNull(key: String): String? {
        val v = optString(key, "")
        return v.ifEmpty { null }
    }

    private fun b64Flexible(s: String): ByteArray? {
        Ed25519.b64UrlDecode(s)?.let { return it }
        return runCatching { java.util.Base64.getDecoder().decode(s.trim()) }.getOrNull()
    }

    /** Stable display name for a link: the fragment, else host:port. */
    fun linkName(link: String): String {
        val fragment = link.substringAfterLast("#", "").let {
            if (it.isNotEmpty()) runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) else it
        }
        if (fragment.isNotEmpty()) return fragment.take(40)
        val body = link.substringAfter("://")
        val host = body.substringBefore('/').substringBefore('?')
        return host.ifEmpty { link.take(40) }
    }

    /** Persist the catalog as JSON the screen can rebuild from (used by MamiConfig.cacheCatalog). */
    fun toJson(links: List<String>): String = JSONArray(links).toString()
}
