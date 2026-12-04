package com.mlmvpn.scanner.importer

import android.util.Base64
import org.json.JSONObject
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

// Port of Pantegnos netmod.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// NetMod VPN Client exports `.nm` blobs: base64(AES-128-ECB(json)) using one of a small
// set of hard-coded keys. The blob may arrive either as a file or as a `nm-<scheme>://`
// URI; in the latter case `req.proto` carries the `nm-<scheme>` prefix and is re-attached
// to the decrypted text so downstream consumers see the original link shape.
object NetModDecryptor : ConfigDecryptor {
    override val name = "NetMod VPN Client (.nm)"
    override val extension = ".nm"
    override val schemes = listOf("nm-*") // matches nm-vless, nm-vmess, nm-trojan, ...

    private const val BLOCK_SIZE = 16

    // Candidate AES-128 keys (each 16 bytes ASCII), mirrors Pantegnos NetModKeys.
    // Skipped at construction time if the UTF-8 byte length is not 16 (matches the
    // `len(key) != aes.BlockSize` guard in initNetModCiphers).
    private val keySpecs: List<SecretKeySpec> = listOf(
        "<n3t5yn4^n3tm0d>",
        "_netsyna_netmod_",
        "nicetrybuddygoon",
    ).filter { it.toByteArray(Charsets.UTF_8).size == BLOCK_SIZE }
        .map { SecretKeySpec(it.toByteArray(Charsets.UTF_8), "AES") }

    override fun decrypt(req: ImportRequest): ImportResult {
        // 1. Strip all whitespace (newlines, CR, spaces, tabs) — mirrors strings.Map filter.
        val payload = req.payload.filter { c ->
            c != '\n' && c != '\r' && c != ' ' && c != '\t'
        }

        // 2. base64-decode using the standard alphabet (android.util.Base64 — no java.util.Base64 on minSdk 24).
        val ciphertext = try {
            Base64.decode(payload, Base64.DEFAULT)
        } catch (e: IllegalArgumentException) {
            throw DecryptException("base64 decode: ${e.message ?: "invalid input"}", e)
        }

        // 3-5. Try each AES-128-ECB key; first one whose PKCS7 unpad succeeds wins.
        // ECB is block-independent, so NoPadding-mode doFinal on the whole buffer is
        // equivalent to the Go loop that calls block.Decrypt per 16-byte slice.
        var lastErr: Throwable? = null
        var plainBytes: ByteArray? = null
        for (spec in keySpecs) {
            try {
                val decrypted = aesEcbDecrypt(spec, ciphertext)
                plainBytes = strictPKCS7Unpad(decrypted)
                break
            } catch (e: Exception) {
                lastErr = e
            }
        }
        val plain = plainBytes ?: throw DecryptException("no NetMod key matched", lastErr)

        // 6. Pretty-print as JSON with a 4-space indent when the plaintext is a JSON document
        //    (Go: json.Indent(&buf, plaintext, "", "    "); best-effort, falls back silently).
        var text = String(plain, Charsets.UTF_8)
        runCatching { JSONObject(text).toString(4) }
            .getOrNull()?.let { text = it }

        // Extract links BEFORE re-attaching the proto prefix: LinkExtractor walks the JSON
        // tree, and a leading "proto://" would make JSONTokener bail and skip the walk.
        // (Also avoids org.json's "\/" escaping in the re-serialised form.)
        val links = LinkExtractor.fromText(text)

        // 7. If the original URI scheme was non-empty (e.g. `nm-vless`), prepend `proto://`.
        if (req.proto.isNotEmpty()) {
            text = req.proto + "://" + text
        }

        // 8. Output filename: rename to `.txt` — matches the V2Box/ZedSecure port convention
        //    (Pantegnos modules.OutputName replaces the input extension; Kotlin ports emit text).
        val outName = req.fileName.removeSuffix(".txt").substringBeforeLast('.') + ".txt"
        return ImportResult(text = text, fileName = outName, links = links)
    }

    /** AES-128-ECB decrypt with NoPadding; the caller is responsible for PKCS7 unpadding. */
    private fun aesEcbDecrypt(key: SecretKeySpec, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key)
        return cipher.doFinal(ciphertext)
    }

    /**
     * Strict PKCS7 unpad, byte-for-byte equivalent to Pantegnos strictPKCS7Unpad:
     *  - data length must be a positive multiple of [BLOCK_SIZE]
     *  - trailing byte (read as unsigned) gives paddingLen, which must be in 1..BLOCK_SIZE
     *  - every one of the last `paddingLen` bytes must equal `paddingLen`
     * Bytes are masked with `and 0xFF` because Kotlin's Byte is signed (-128..127) while
     * Go's byte is uint8 (0..255); without the mask a high-bit padding byte would compare wrong.
     */
    private fun strictPKCS7Unpad(data: ByteArray): ByteArray {
        if (data.isEmpty() || data.size % BLOCK_SIZE != 0) {
            throw IllegalStateException("data length is not a multiple of block size")
        }
        val paddingLen = data[data.size - 1].toInt() and 0xFF
        if (paddingLen < 1 || paddingLen > BLOCK_SIZE) {
            throw IllegalStateException("invalid padding length $paddingLen")
        }
        for (i in data.size - paddingLen until data.size) {
            if ((data[i].toInt() and 0xFF) != paddingLen) {
                throw IllegalStateException("invalid padding bytes")
            }
        }
        return data.copyOfRange(0, data.size - paddingLen)
    }
}
