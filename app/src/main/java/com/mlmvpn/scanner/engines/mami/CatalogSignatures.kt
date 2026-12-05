package com.mlmvpn.scanner.engines.mami

import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Verifies a catalog signature with whatever key a source's trustedSigningKeys carries.
 *
 * The descriptor the owner provided carries SPKI keys that decode to EC P-256
 * (id-ecPublicKey + prime256v1) -- so the primary path is plain JCA ECDSA, which exists on
 * every Android this app runs on. Ed25519 SPKI and raw 32-byte keys are also accepted
 * (through [Ed25519]) so a source that does use Ed25519 keeps working. Signatures are
 * accepted DER-encoded or as the raw r||s form (JOSE/JWS style).
 */
object CatalogSignatures {

    enum class Kind { EC_P256, EC_P384, EC_P521, ED25519 }

    /** Classify an SPKI blob; null when it is not a public key this can use. */
    fun classify(spki: ByteArray): Kind? {
        // Ed25519: the 12-byte RFC 8410 prefix, or a bare 32-byte raw key.
        Ed25519.rawFromSpki(spki)?.let { return Kind.ED25519 }
        if (spki.size == 32) return Kind.ED25519
        return try {
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
            // The curve's own field size, not a byte-scan of the DER: a naive scan for the
            // BIT STRING tag matches an arc inside the prime256v1 OID and reads nonsense.
            val bits = (key as java.security.interfaces.ECPublicKey).params.curve.field.fieldSize
            when (bits) {
                256 -> Kind.EC_P256
                384 -> Kind.EC_P384
                521 -> Kind.EC_P521
                else -> null
            }
        } catch (_: Exception) { null }
    }

    /**
     * Verify `signature` over `payload` with the SPDI `spki`. Signature may be DER-encoded
     * or raw r||s. Never throws; false means "not valid for this key".
     */
    fun verify(spki: ByteArray, payload: ByteArray, signature: ByteArray): Boolean {
        val kind = classify(spki) ?: return false
        return when (kind) {
            Kind.ED25519 -> {
                val raw = Ed25519.rawFromSpki(spki) ?: spki
                if (raw.size != 32 || signature.size != 64) return false
                Ed25519.verify(raw, payload, signature)
            }
            else -> {
                val algorithm = when (kind) {
                    Kind.EC_P256 -> "SHA256withECDSA"
                    Kind.EC_P384 -> "SHA384withECDSA"
                    else -> "SHA512withECDSA"
                }
                val der = toDer(signature) ?: return false
                try {
                    val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
                    val sig = Signature.getInstance(algorithm)
                    sig.initVerify(key)
                    sig.update(payload)
                    sig.verify(der)
                } catch (_: Exception) { false }
            }
        }
    }

    /** Raw r||s (JOSE form) -> DER SEQUENCE(INTEGER r, INTEGER s); DER already passes through. */
    private fun toDer(signature: ByteArray): ByteArray? {
        if (signature.size > 2 && signature[0] == 0x30.toByte()) return signature
        if (signature.size % 2 != 0 || signature.size < 16) return null
        val n = signature.size / 2
        val r = signature.copyOfRange(0, n)
        val s = signature.copyOfRange(n, 2 * n)
        fun int(bytes: ByteArray): ByteArray {
            val pad = if (bytes[0] < 0) byteArrayOf(0) else ByteArray(0)
            var start = 0
            while (start < bytes.size - 1 && bytes[start] == 0.toByte() && bytes[start + 1] >= 0) start++
            val trimmed = bytes.copyOfRange(start, bytes.size)
            return byteArrayOf(0x02, (pad.size + trimmed.size).toByte()) + pad + trimmed
        }
        val ri = int(r)
        val si = int(s)
        val body = ri + si
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}
