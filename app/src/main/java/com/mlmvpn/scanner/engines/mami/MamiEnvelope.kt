package com.mlmvpn.scanner.engines.mami

import android.util.Base64
import org.json.JSONObject
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * The Mami catalog envelope, ported faithfully from the jadx'd MamiEnvelope.
 *
 * Suite: P256-SHA256 + RSA3072-OAEP256 + A256GCM.
 *  - newRequest: a PLAIN JSON body {version, payloadVersion, suite, audience, nonce,
 *    recipientPublicKey, recipientKeyHash, minimumRevision} -- the nonce is a fresh 32-byte b64url.
 *  - open: the response envelope {version, suite, keyId, audience, nonce, recipientKeyHash,
 *    issuedAt, expiresAt, revision, wrappedKey, iv, ciphertext, signature}. The server signs
 *    (header + wrappedKey + iv + ciphertext) with its EC P-256 key (trustedSigningKeys); the
 *    AES-256 key is RSA-3072-OAEP-SHA256-wrapped to the client's RSA public key; the plaintext is
 *    AES-256-GCM (128-bit tag, 12-byte iv, AAD = header bytes).
 *
 * header = join("\n", [YAMYAM-CATALOG-V1, version, suite, keyId, audience, nonce,
 *                      recipientKeyHash, issuedAt, expiresAt, revision]) + "\n"   (latin1)
 * signed = header + (wrappedKey + "\n" + iv + "\n" + ciphertext + "\n")            (latin1)
 */
object MamiEnvelope {
    const val SUITE = "P256-SHA256+RSA3072-OAEP256+A256GCM"
    const val HEADER_TAG = "YAMYAM-CATALOG-V1"
    const val MAX_PLAINTEXT = 262144
    private const val WINDOW_SEC = 21600L
    private const val ANSWER_WITHIN_NS = 120_000_000_000L
    private val random = SecureRandom()

    data class EnvelopeFields(
        val version: Long, val suite: String, val keyId: String, val audience: String,
        val nonce: String, val recipientKeyHash: String, val issuedAt: Long, val expiresAt: Long,
        val revision: Long, val wrappedKey: String, val iv: String, val ciphertext: String, val signature: String,
    )
    data class Opened(val plaintext: ByteArray, val keyId: String, val revision: Long, val issuedAt: Long, val expiresAt: Long)
    class EnvelopeException(code: String, msg: String?) : Exception("Mami/$code: ${msg ?: ""}")

    /** The request context carried alongside a request so the response can be opened (nonce echo,
     *  recipient check, replay/late guards). Marked used once a response is opened. */
    class RequestCtx(
        val nonce: String, val audience: String, val minimumRevision: Long,
        val requestedAt: Long, val monoNs: Long, val recipientKeyHash: String, val privateKey: PrivateKey,
    ) { @Volatile var used: Boolean = false }

    data class Request(val ctx: RequestCtx, val body: String)

    private fun latin1(s: String): ByteArray = s.toByteArray(Charsets.ISO_8859_1)

    fun headerBytes(e: EnvelopeFields): ByteArray = latin1(
        listOf(HEADER_TAG, e.version.toString(), e.suite, e.keyId, e.audience, e.nonce,
            e.recipientKeyHash, e.issuedAt.toString(), e.expiresAt.toString(), e.revision.toString()
        ).joinToString("\n") + "\n"
    )
    fun signedBytes(e: EnvelopeFields): ByteArray = headerBytes(e) + latin1("${e.wrappedKey}\n${e.iv}\n${e.ciphertext}\n")

    fun nowSec(clockOffsetSec: Long): Long = System.currentTimeMillis() / 1000 + clockOffsetSec

    fun newRequest(audience: String, minimumRevision: Long, payloadVersion: Int, recipient: MamiIdentity.Recipient,
                  clockOffsetSec: Long): Request {
        val nonce = b64u(ByteArray(32).also { random.nextBytes(it) })
        val ctx = RequestCtx(nonce, audience, minimumRevision, nowSec(clockOffsetSec), System.nanoTime(),
            recipient.recipientKeyHash, recipient.privateKey)
        val body = JSONObject()
            .put("version", 1).put("payloadVersion", payloadVersion)
            .put("suite", SUITE).put("audience", audience).put("nonce", nonce)
            .put("recipientPublicKey", recipient.recipientPublicKey)
            .put("recipientKeyHash", recipient.recipientKeyHash)
            .put("minimumRevision", minimumRevision).toString()
        return Request(ctx, body)
    }

    fun parseEnvelope(body: ByteArray): EnvelopeFields {
        val j = JSONObject(String(body, Charsets.UTF_8))
        fun s(k: String) = j.optString(k)
        fun n(k: String) = j.optLong(k)
        return EnvelopeFields(n("version"), s("suite"), s("keyId"), s("audience"), s("nonce"),
            s("recipientKeyHash"), n("issuedAt"), n("expiresAt"), n("revision"),
            s("wrappedKey"), s("iv"), s("ciphertext"), s("signature"))
    }

    private fun strictB64u(s: String?, maxLen: Int, code: String): ByteArray {
        if (s.isNullOrEmpty()) throw EnvelopeException(code, "empty")
        val b = b64uDecode(s) ?: throw EnvelopeException(code, "not b64url")
        if (b.size > maxLen || b64u(b) != s) throw EnvelopeException(code, "canonical")
        return b
    }

    fun open(body: ByteArray, ctx: RequestCtx, trusted: Map<String, PublicKey>, clockOffsetSec: Long): Opened {
        val e = parseEnvelope(body)
        val nowS = nowSec(clockOffsetSec)
        val mono = System.nanoTime()
        if (ctx.used) throw EnvelopeException("replay", null)
        ctx.used = true
        if (mono - ctx.monoNs !in 0..ANSWER_WITHIN_NS) throw EnvelopeException("late", null)
        if (e.version != 1L || e.suite != SUITE) throw EnvelopeException("suite", null)
        if (e.audience != ctx.audience || e.nonce != ctx.nonce) throw EnvelopeException("echo", null)
        if (e.recipientKeyHash != ctx.recipientKeyHash) throw EnvelopeException("recipient", null)
        if (e.revision < ctx.minimumRevision || e.revision <= 0) throw EnvelopeException("revision", null)
        if (e.issuedAt <= 0 || e.issuedAt > nowS + 60) throw EnvelopeException("issued-at", "future")
        if (e.issuedAt < ctx.requestedAt - 60) throw EnvelopeException("issued-at", "before request")
        if (e.expiresAt <= nowS || e.expiresAt <= e.issuedAt) throw EnvelopeException("expired", null)
        if (e.expiresAt - e.issuedAt > WINDOW_SEC) throw EnvelopeException("window", null)
        val wrappedKey = strictB64u(e.wrappedKey, 384, "wrapped-key")
        val iv = strictB64u(e.iv, 12, "iv")
        val ciphertext = strictB64u(e.ciphertext, 262160, "ciphertext")
        val signature = strictB64u(e.signature, 80, "signature")
        if (wrappedKey.size != 384 || iv.size != 12 || ciphertext.size < 17) throw EnvelopeException("lengths", null)
        val signKey = trusted[e.keyId] ?: throw EnvelopeException("unknown-key", e.keyId)
        val sigOk = try {
            val v = Signature.getInstance("SHA256withECDSA"); v.initVerify(signKey); v.update(signedBytes(e)); v.verify(signature)
        } catch (_: Exception) { false }
        if (!sigOk) throw EnvelopeException("signature", null)
        val aesKey = try {
            val c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
            c.init(Cipher.DECRYPT_MODE, ctx.privateKey,
                OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT))
            c.doFinal(wrappedKey)
        } catch (e2: Exception) { throw EnvelopeException("unwrap", e2.message) }
        try {
            if (aesKey.size != 32) throw EnvelopeException("unwrap", "key not 32 bytes")
            val c2 = Cipher.getInstance("AES/GCM/NoPadding")
            c2.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
            c2.updateAAD(headerBytes(e))
            val plain = c2.doFinal(ciphertext)
            if (plain.size > MAX_PLAINTEXT) throw EnvelopeException("size", "plaintext too large")
            return Opened(plain, e.keyId, e.revision, e.issuedAt, e.expiresAt)
        } finally { Arrays.fill(aesKey, 0) }
    }

    private fun b64u(b: ByteArray): String =
        Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    private fun b64uDecode(s: String): ByteArray? = try {
        Base64.decode(s, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    } catch (_: Exception) { null }
}
