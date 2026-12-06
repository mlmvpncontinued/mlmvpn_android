package com.mlmvpn.scanner.engines.mami

import android.content.Context
import android.util.Base64
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAKeyGenParameterSpec

/**
 * The device's Mami identity: an RSA-3072 keypair generated once and persisted, the public half
 * sent in each catalog request as `recipientPublicKey` (b64url SPKI) so the server can RSA-OAEP-
 * wrap the AES key to it, with `recipientKeyHash` = SHA-256(SPKI) b64url. Ported from the jadx'd
 * MamiIdentity (RSA_BITS=3072, identity.json). The private key unwraps the response in MamiEnvelope.open.
 */
object MamiIdentity {
    private const val PREFS = "mami_identity"
    private const val KEY_SPKI = "rsa_spki_b64"
    private const val KEY_PK = "rsa_pk_b64"
    private val rng = SecureRandom()

    data class Recipient(val recipientPublicKey: String, val recipientKeyHash: String, val privateKey: PrivateKey)

    fun freshRecipient(context: Context): Recipient {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var spkiB64 = p.getString(KEY_SPKI, null)
        var pkB64 = p.getString(KEY_PK, null)
        if (spkiB64 == null || pkB64 == null) {
            val kpg = KeyPairGenerator.getInstance("RSA")
            kpg.initialize(RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4))
            val kp = kpg.generateKeyPair()
            spkiB64 = Base64.encodeToString(kp.public.encoded, Base64.NO_WRAP)
            pkB64 = Base64.encodeToString(kp.private.encoded, Base64.NO_WRAP)
            p.edit().putString(KEY_SPKI, spkiB64).putString(KEY_PK, pkB64).apply()
        }
        val spki = Base64.decode(spkiB64, Base64.DEFAULT)
        val priv = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(Base64.decode(pkB64, Base64.DEFAULT)))
        return Recipient(b64u(spki), b64u(MessageDigest.getInstance("SHA-256").digest(spki)), priv)
    }

    private fun b64u(b: ByteArray): String =
        Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
