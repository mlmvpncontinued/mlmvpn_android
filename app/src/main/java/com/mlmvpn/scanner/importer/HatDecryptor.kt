package com.mlmvpn.scanner.importer

import android.util.Base64
import org.json.JSONObject
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

// Port of Pantegnos hat.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// HA Tunnel Plus (.hat) configs are AES-128-ECB encrypted with a key derived from a published
// import key ("8515D40BD04D8C97") via SHA-1[:16]. The ciphertext is base64 (standard alphabet).
// After decryption the plaintext is PKCS7-padded JSON that we pretty-print for display and mine
// for V2Ray share links. No URI scheme is used — files are matched purely by the .hat extension.
object HatDecryptor : ConfigDecryptor {
    override val name = "HA Tunnel Plus (.hat)"
    override val extension = ".hat"
    override val schemes: List<String> = emptyList()

    private const val HatImportKey = "8515D40BD04D8C97"
    private const val AES_BLOCK_SIZE = 16

    override fun decrypt(req: ImportRequest): ImportResult {
        // No URI scheme for .hat; the base64 blob arrives in payload (or raw file bytes).
        val raw = req.payload.ifEmpty { String(req.data, Charsets.UTF_8) }
        val blob = raw.trim()
        if (blob.isEmpty()) throw DecryptException("HA Tunnel payload is empty")

        // 1. Base64-decode (standard alphabet).
        val ciphertext = b64(blob)

        // 2. Derive AES-128 key: SHA-1(HatImportKey)[:16].
        val derivedKey = sha1Prefix(HatImportKey, AES_BLOCK_SIZE)

        // 3. AES-ECB decrypt (NoPadding — we strip padding ourselves, mirroring the Go source).
        val plaintext = decryptAesEcb(ciphertext, derivedKey)

        // 4. PKCS7 unpad with soft-trim fallback (strip trailing bytes < 32 or space).
        val unpadded = pkcs7Unpad(plaintext, AES_BLOCK_SIZE)

        // Links are mined from the raw plaintext: org.json escapes "/" as "\/" when pretty-
        // printing, which would hide vmess:// / vless:// schemes from LinkExtractor.
        val rawText = String(unpadded, Charsets.UTF_8)
        val links = LinkExtractor.fromText(rawText)

        // 5. Best-effort pretty-print as JSON (4-space indent).
        val prettyText = prettyJson(rawText)

        // 6. Return result.
        return ImportResult(
            text = prettyText,
            fileName = req.fileName.substringBeforeLast('.') + "_hat.txt",
            links = links,
        )
    }

    /** Standard-alphabet base64 with a URL-safe fallback; tolerant of missing padding. */
    private fun b64(v: String): ByteArray {
        val c = v.trim().trimEnd('=')
        return try {
            Base64.decode(c, Base64.DEFAULT)
        } catch (_: IllegalArgumentException) {
            try {
                Base64.decode(c, Base64.URL_SAFE)
            } catch (e: IllegalArgumentException) {
                throw DecryptException("base64 decode failed", e)
            }
        }
    }

    /** SHA-1 digest of [secret], truncated to [len] bytes (the AES key). */
    private fun sha1Prefix(secret: String, len: Int): ByteArray =
        MessageDigest.getInstance("SHA-1")
            .digest(secret.toByteArray(Charsets.UTF_8))
            .copyOfRange(0, len)

    /** AES-ECB decryption with no padding; ciphertext length must be a multiple of the block size. */
    private fun decryptAesEcb(ciphertext: ByteArray, key: ByteArray): ByteArray {
        if (ciphertext.size % AES_BLOCK_SIZE != 0)
            throw DecryptException("ciphertext length (${ciphertext.size}) is not a multiple of block size ($AES_BLOCK_SIZE)")
        return try {
            Cipher.getInstance("AES/ECB/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
            }.doFinal(ciphertext)
        } catch (e: Exception) {
            throw DecryptException("AES-ECB decrypt failed: ${e.message}", e)
        }
    }

    /**
     * PKCS7 unpad. If the trailing bytes are not valid PKCS7 padding (e.g. an off-by-one layout),
     * fall back to a soft trim that strips trailing control/whitespace bytes (< 32 or space),
     * matching the Go source's tolerant fallback.
     */
    private fun pkcs7Unpad(data: ByteArray, blockSize: Int): ByteArray {
        if (data.isEmpty()) throw DecryptException("empty padding data")
        if (data.size % blockSize != 0)
            throw DecryptException("data length (${data.size}) is not a multiple of block size ($blockSize)")

        val paddingLen = data[data.size - 1].toInt() and 0xFF
        if (paddingLen in 1..blockSize) {
            var valid = true
            for (i in data.size - paddingLen until data.size) {
                if ((data[i].toInt() and 0xFF) != paddingLen) {
                    valid = false
                    break
                }
            }
            if (valid) return data.copyOfRange(0, data.size - paddingLen)
        }

        // Soft-trim fallback: strip trailing bytes < 32 or space.
        var end = data.size
        while (end > 0) {
            val lastByte = data[end - 1].toInt() and 0xFF
            if (lastByte < 32 || lastByte == ' '.code) end-- else break
        }
        return data.copyOfRange(0, end)
    }

    /** Pretty-print as a JSON object with a 4-space indent; fall back to the raw text on failure. */
    private fun prettyJson(text: String): String = try {
        JSONObject(text).toString(4)
    } catch (_: Exception) {
        text
    }
}
