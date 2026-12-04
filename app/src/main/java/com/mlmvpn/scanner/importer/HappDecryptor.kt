package com.mlmvpn.scanner.importer

import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher

// Port of Pantegnos happ.go (AGPL-3.0). See NOTICE-Pantegnos.md.
// crypt5 variant is deferred — it needs the crypt5-keys.json asset bundle.
//
// Happ (.happ, "happ://crypt[1-5]/") configs are RSA-encrypted JSON. Each crypt variant
// ships its own PKCS1 private key baked into the APK; the URI declares which variant was
// used to encrypt (`happ://crypt2/<base64>`). Decryption is RSA/PKCS1v15 block-by-block
// (the ciphertext is one or more modulus-sized blocks of URL-safe base64). The declared
// version's key is tried first; on a padding error we fall back to the other three keys
// — exactly mirroring `keysToTry` in happ.go. crypt5 uses a separate JSON key bundle and
// is not implemented in this port.
object HappDecryptor : ConfigDecryptor {
    override val name = "Happ - Proxy Utility (.happ)"
    override val extension = ".happ"
    override val schemes = listOf("happ")
    override fun needsPassword(proto: String, payload: String): Boolean = false

    // ---- Embedded PKCS1 RSA private keys (base64, standard alphabet) ----
    // happ://crypt/   — RSA-1024, block size 128 bytes
    private const val KEY_CRYPT =
        "MIICXwIBAAKBgQCxsS7PUq1biQlVD92rf6eXKr9oG1/SrYx3qWahZP+Jq35m4Wb/Z+mB6eBWrPzJ/zZpZLWLQorcvOKt+sLaCHyH1HLNkti4jlaEQX6x97XgBm8GK08+lLLWquFDhWRNxsrfzJyNdpVopzBRmCJKTc8ObYyPbrv9T35a8Kd5WqjnUwIDAQABAoGBAJoqe85skPPF5U7jwRM2YhUJhZ+xgGWtJR3834pPslWjcLuZ/F7DrRiF7ZnF5FztDCxMsCXuycPSLWl9EulQS5mrL/fnwpK2jVE8O1Em9RsBOOrWwzuZnAuooRIb/8zC0fvH2oGkk60zSKycMe69uvYUDjhvULX2Spjmf9CS9/HhAkEA3I797En/DrpAZz6NM4GqZ1mkH0kEX/kAHLP1lBgYL1kVK455EG/ecJkMJmtK7A+fWw0N0IcxrpYAbbOAo19vjwJBAM4+0MAZ8TIZUk6Rs2gYUo04A6mYUy5MWtRa9pyFIgD71oHDR+1jrnPLqQyCj0tfbZBc1iVgsisJBpocC8sKaf0CQQDRNd3Mxb/nY2p1xJLBmaxezlvsxSEePB4MG/PFXzmJqBF5uHJD0imIWtR4mOt/ka4R+wbwl1zcAzMy28MYtQ0nAkEAuUILWML0uL+uAw01TeerH1aVU52T+h5z6BPdOTMNHD0arWywCzhi13i03JvaAyYw0F/Tq7dz0txEpeFTZopwMQJBANnHbzB87/xTjDQA4/L8sSU8m0vM1nRWmJIaAC94pcM+KDGLnbBhWrvZGy8Zg8vQwNvdvCLvylk0jVTTFqW3ibM="
    // happ://crypt2/  — RSA-4096, block size 512 bytes
    private const val KEY_CRYPT2 =
        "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"
    // happ://crypt3/  — RSA-4096, block size 512 bytes
    private const val KEY_CRYPT3 =
        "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"
    // happ://crypt4/  — RSA-4096, block size 512 bytes
    private const val KEY_CRYPT4 =
        "MIIJKQIBAAKCAgEA3UZ0M3L4K+WjM3vkbQnzozHg/cRbEXvQ6i4A8RVN4OM3rK9kU01FdjyoIgywve8OEKsFnVwERZAQZ1Trv60BhmaM76QQEE+EUlIOL9EpwKWGtTL5lYC1sT9XJMNP3/CI0gP5wwQI88cY/xedpOEBW72EmOOShHUm/b/3m+HPmqwc4ugKj5zWV5SyiT829aFA5DxSjmIIFBAms7DafmSqLFTYIQL5cShDY2u+/sqyAw9yZIOoqW2TFIgIHhLPWek/ocDU7zyOrlu1E0SmcQQbLFqHq02fsnH6IcqTv3N5Adb/CkZDDQ6HvQVBmqbKZKf7ZdXkqsc/Zw27xhG7OfXCtUmWsiL7zA+KoTd3avyOh93Q9ju4UQsHthL3Gs4vECYOCS9dsXXSHEY/1ngU/hjOWFF8QEE/rYV6nA4PTyUvo5RsctSQL/9DJX7XNh3zngvif8LsCN2MPvx6X+zLouBXzgBkQ9DFfZAGLWf9TR7KVjZC/3NsuUCDoAOcpmN8pENBbeB0puiKMMWSvll36+2MYR1Xs0MgT8Y9TwhE2+TnnTJOhzmHi/BxiUlY/w2E0s4ax9GHAmX0wyF4zeV7kDkcvHuEdc0d7vDmdw0oqCqWj0Xwq86HfORu6tm1A8uRATjb4SzjTKclKuoElVAVa5Jooh/uZMozC65SmDw+N5p6Su8CAwEAAQKCAgBLlgyNoqFZxWjZZmHiSXr7bUdxCEkfkM8Nn8dcky12O8fB6mv39LZcrF22u+UIDIgec31Igq1G4e5ojd62LDAQLCnKlp2SJMeLo1ILTYTYtPJuJUqSolPuhzeKbFl1ouHp88e2sUMpmwJT6UpFj0L6hqOr4lkjfC1kktXPXvSe3lpDvIYXBrlFU5slPP3WLE5RaLW+w4gE6nt9+FS6xkJHQHhP1odE+z8B0EV/HdhvKTCnWz4bGj4azlkPhNdl3EKLS6axTlti/hq9yT6d7owlu4sKnkqGF18deei8hoJ4eWvHo7a12BfQHuKJJJ6Qgb1jzQv+tm9XEZ7qCxaMtwHabrjnIDM57xvJAO4fKX5L3/hN+Zx8q4dFsHhOOnJ1As18YChkYJXF9zcUGEztoiDBUQJAIrMJHWFJOtxj78fP18LYOjbhUL1H3IdKLLr1duX9aGM9lAgJV66l/rWlyePh+pBMriTbOAnXEsQFVvjzzzyBZznBZYCJow/KmZO3WciFbSETqq3FqoE3HwvxsjlaC4gpHWqa40lGtjFvPnIHS6MbH7LwVcAldDrjuqNJMd5lWhPAnYVj7JYER230X2HQ3BBrrAZ7Zae1lrJfdQs0zjYiyHdOAmTEtWnkuSadknecHrL4RYoZtdTriZT42N+tcbJAb5GLr3FOVwV6IhEEWQKCAQEA/AZ7xHIZmI6KcWWoYQVP2Ibmjv+DZYGAtyoYd+hnV9KiGAddJWknbZycCZU4qyG63+wEEFEoPJ3KfEqUwGHVK5jaexLP/BbgR9nwt3UF1IhDs3D8UrS79YFihuvcz+hlGDsrcTj8DZkoVAsMom0I4lsTNqauH+o0I6UYLrRswcIlbKG6yJN1B08Nbz88l8qCLLhRMXJ2yxfSch20T28UggS2bZnpEws5DY5I1C6irGRIyaLNVEi076Dp9OZ8RCnXn7KfXnZntl0AvQVUaOvTt2fh9X4Qnk5XADfUoZ2it1HIinNQOLpnhoNa2/cpGoG3tPnXaY8NNC3dt/dyCahTJQKCAQEA4MPSOuD98dv3V3GY/ODyDphzQOHxp+dHiDcY1TjLcJs3XVuPgMSL0GGBrhn5yiKKjir2mNdsdDtS2qwZVp2fZI2oUunMMZ2tila+Wa+AMUZyvUP6OFRs/qu24mVsNizV5Ad7/d/mEmfoMnRQk0Eg0dx1GNelhcdd0GvyaKAu1/uvKt97BaKLHhfC41keO1GNGXeASSSfIa5jlXQngVSPzh5C+rhtgv+z9KkyGHXUxiflisQlgKmDAXBSwNZxoVUYxqCFRX9RNQkQmokws+z3k02w/gF+L1bkw1UFsBfcsU1eWfi0q2h/B6CLjspsWIpppEK13DWs+oD3qx+67LwTgwKCAQEAxrEF2rZp35BhLU2MFhFuBbM1Cf//w4L5y23wpHghIWf6Sx9jHB9u6kfR7OwsJR8OiYM1IPga1M9B2AOkipeWzCxR8z29o20VnRABa2FjG0/isBGfnETI+qDq4JwLFg6NxTDA6x6V+NKKrNeZOmTj4DEVULzQAnFOcduy2P99zrQVdTN8Yq1+UijM2qvsRW9ueXtG58jqRuudCkLI6OcWL/svJ/Fzg4QRktJeMIojze2yROWJI62+mD0wtdcQmVyzlj/ozTxkP63K6zrMdXuXCr1ns3eT+nqgtJdPl6sDoatkg2KuGEs9WxssAsc1LKSgBJoEbkBNlJmkd2kqCtsd0QKCAQA8mc+m/F67xTkNJJ3BIM1izgvVJJZJVPxeZ6yUYLnJZLAqxbMNXvDrgD68uFg2/dUpu7+9OegN9qjCOMCkL9939xG5OTxK7F6L/BNajw0bPAlXqmpeobS5fYbTx9DDUpdg4fu2WZXoxIdAg0fuTBMTQkN4LTx9s2FB/rjfKME4jq2N+69pt4eW14U+Uxrpl3VZtnSqQ+t7408KTsUQA8K6KkKY4vzz4wmcH7pYCf0SaFNldLk/1XRzANvvDmKYwx7o/wKv2EIG8Ki/Ydn1ySB/YOUltzVUgjMvz063SdfBHkEgNQRRat1FKy41k7JetQMCvNHXy8kVyYv9YZK+nX8NAoIBAQCT1QG6UYZFHbdXuxmyDxVAprLPn1SpEy1NBlJLOWjjvUHFENnnUq8zbqPcPFDpXo04UQ8S31+lPXw3cZUpI4oFdrIM1h+cPKz7dV4tpZvb3nWqsTqLhtM2KzM+E3ZDjlHgyq/Sw+HLeLHobyI7OlbEnU/vubwQv2xpTvwumflqF9ANkDG3Pm7cYQC7k7jlpLQy5XRuclb9zhPzje0+Ytf7TntijWyMYnMwh4TbOOhjnL8iLs1D5GeSy2RV30uNR6D9XbSE/MsVqb71C2mvRhePuZRLk64Lx4+d28LcIk3akHMl9HeBPIvEsn94aC2K+oxaCl2Dv/tAsj62kypSh1/t"

    // (version, base64-PKCS1, modulus-size-in-bytes). The block size is the RSA modulus
    // length in bytes: RSA-1024 -> 128, RSA-4096 -> 512. Hardcoded because the keys are
    // fixed and this avoids pulling in java.security.interfaces.RSAPrivateKey/BigInteger.
    private data class RsaKey(val version: String, val b64: String, val blockSize: Int)

    private val keySpecs: List<RsaKey> = listOf(
        RsaKey("crypt",  KEY_CRYPT,  128),
        RsaKey("crypt2", KEY_CRYPT2, 512),
        RsaKey("crypt3", KEY_CRYPT3, 512),
        RsaKey("crypt4", KEY_CRYPT4, 512),
    )

    private val knownVersions: Set<String> = keySpecs.map { it.version }.toSet()

    // PKCS1 -> PrivateKey is done lazily so object init stays cheap; the 4 RSA-4096 keys
    // are not cheap to parse. Each key is parsed once and cached for the life of the app.
    private val parsedKeys: Map<String, PrivateKey> by lazy {
        keySpecs.associate { it.version to parsePrivateKey(it.b64) }
    }
    private val blockSizes: Map<String, Int> = keySpecs.associate { it.version to it.blockSize }

    override fun decrypt(req: ImportRequest): ImportResult {
        // The registry hands us proto="happ", payload="crypt<N>/<base64>" (the part after
        // "://"). If the payload is empty (e.g. a raw .happ file that wasn't pre-split),
        // fall back to the raw file bytes. Mirror the Go strings.TrimSpace(req.Payload).
        val raw = req.payload.ifEmpty { String(req.data, Charsets.UTF_8) }.trim()
        if (raw.isEmpty()) throw DecryptException("cannot decrypt an empty Happ link")

        // 1. Parse happ://crypt<N>/<base64>  (the happ:// prefix is optional).
        val (version, encryptedB64) = parseLink(raw)
            ?: throw DecryptException(
                "invalid Happ link format: expected happ://crypt<N>/<base64>")

        // 2. Dispatch on the declared crypt version.
        if (version == "crypt5") {
            throw DecryptException(
                "happ://crypt5/ not supported in this port: needs the crypt5-keys.json asset bundle")
        }
        if (version !in knownVersions) {
            throw DecryptException("unrecognized Happ crypt version: $version")
        }

        // 3. Base64-decode the ciphertext once (URL-safe tolerant, key-independent).
        //    Mirrors Go's b64DecodeUrlSafe: strip whitespace, map -/_ -> +//, re-pad.
        val ciphertext = b64DecodeUrlSafe(encryptedB64)
        if (ciphertext.isEmpty()) throw DecryptException("encrypted Happ payload is empty")

        // 4. Try the declared version's key first, then fall back to crypt/crypt2/crypt3/
        //    crypt4 — exactly happ.go's `keysToTry` slice. The first key whose PKCS1v15
        //    decrypt succeeds (no padding error) is the right one for this config.
        val tryOrder = LinkedHashSet<String>().apply {
            add(version)
            addAll(listOf("crypt", "crypt2", "crypt3", "crypt4"))
        }

        var lastErr: Throwable? = null
        for (keyVersion in tryOrder) {
            val key = parsedKeys[keyVersion] ?: continue
            val blockSize = blockSizes[keyVersion] ?: continue
            try {
                val plain = rsaDecryptBlocks(ciphertext, key, blockSize)
                val text = String(plain, Charsets.UTF_8)

                // 5. Pretty-print the decrypted JSON (Happ configs are JSON). Falls back to
                //    the raw plaintext if org.json can't parse it.
                val pretty = prettyJson(text)

                // 6. Mine the (re-serialised) JSON for V2Ray share links. LinkExtractor
                //    re-parses the pretty JSON, so org.json's "\/" escaping is undone and
                //    vmess:// / vless:// schemes are recovered from string values.
                val links = LinkExtractor.fromText(pretty)

                return ImportResult(
                    text = pretty,
                    fileName = req.fileName.substringBeforeLast('.') + "_happ.txt",
                    links = links,
                )
            } catch (e: Exception) {
                // Bad padding / misalignment -> wrong key, try the next one.
                lastErr = e
            }
        }

        throw DecryptException(
            "failed to decrypt Happ data with any available key fallback", lastErr)
    }

    // ---- URI parsing ----

    /**
     * Mirrors the Go regex `^(?:happ://)?([^/]+)/(.+)$`: optionally strip the `happ://`
     * scheme, then split on the first `/` into (version, data). Returns null when the
     * link does not contain a non-empty version and data part.
     */
    private fun parseLink(link: String): Pair<String, String>? {
        var s = link.trim()
        if (s.startsWith("happ://", ignoreCase = true)) {
            s = s.substring("happ://".length)
        }
        val slash = s.indexOf('/')
        if (slash <= 0 || slash >= s.length - 1) return null
        val version = s.substring(0, slash)
        val data = s.substring(slash + 1)
        if (version.isEmpty() || data.isEmpty()) return null
        return version to data
    }

    // ---- base64 ----

    /**
     * URL-safe-tolerant base64 decode, byte-for-byte equivalent to Go's b64DecodeUrlSafe:
     * strip all whitespace, remap `-`/`_` to `+`/`/`, drop and re-add `=` padding so the
     * standard alphabet decoder accepts the result. android.util.Base64 is used because
     * java.util.Base64 is only available from API 26 (we target minSdk 24).
     */
    private fun b64DecodeUrlSafe(s: String): ByteArray {
        val sb = StringBuilder(s.length)
        for (c in s) when (c) {
            ' ', '\t', '\n', '\r' -> { /* drop whitespace */ }
            '-' -> sb.append('+')
            '_' -> sb.append('/')
            else -> sb.append(c)
        }
        while (sb.isNotEmpty() && sb.last() == '=') sb.setLength(sb.length - 1)
        val pad = sb.length % 4
        if (pad != 0) repeat(4 - pad) { sb.append('=') }

        return try {
            Base64.decode(sb.toString(), Base64.DEFAULT)
        } catch (e: IllegalArgumentException) {
            throw DecryptException("base64 decode failed: ${e.message ?: "invalid input"}", e)
        }
    }

    // ---- RSA ----

    /**
     * Decrypt one or more modulus-sized RSA/PKCS1v15 blocks. The ciphertext length must be
     * a multiple of [blockSize] (happ.go's alignment guard); otherwise the wrong key was
     * selected and the caller falls back to the next one. Each block is decrypted with its
     * own `doFinal` call — RSA/ECB does not chain blocks, mirroring the Go per-block loop.
     */
    private fun rsaDecryptBlocks(ciphertext: ByteArray, key: PrivateKey, blockSize: Int): ByteArray {
        if (ciphertext.size % blockSize != 0) {
            throw IllegalStateException(
                "cipher text data boundaries are not aligned to block size $blockSize")
        }
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.DECRYPT_MODE, key)
        val out = ByteArrayOutputStream()
        var i = 0
        while (i < ciphertext.size) {
            val chunk = ciphertext.copyOfRange(i, i + blockSize)
            val dec = cipher.doFinal(chunk)   // throws javax.crypto.BadPaddingException on wrong key
            out.write(dec)
            i += blockSize
        }
        return out.toByteArray()
    }

    /**
     * Parse a base64-encoded PKCS1 RSA private key into a [PrivateKey]. Java's
     * [PKCS8EncodedKeySpec] expects PKCS8 (the newer PrivateKeyInfo envelope), not the
     * legacy PKCS1 RSAPrivateKey DER that Go's `x509.ParsePKCS1PrivateKey` consumes. We
     * synthesise the PKCS8 wrapper at runtime — a fixed `rsaEncryption` AlgorithmIdentifier
     * wrapped around the PKCS1 bytes as an OCTET STRING — so no Bouncy Castle is needed.
     *
     * The wrapper layout is:
     *   SEQUENCE {
     *     INTEGER 0,
     *     SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL },
     *     OCTET STRING <pkcs1 bytes>
     *   }
     */
    private fun parsePrivateKey(b64Pkcs1: String): PrivateKey {
        val pkcs1 = try {
            Base64.decode(b64Pkcs1, Base64.DEFAULT)
        } catch (e: IllegalArgumentException) {
            throw DecryptException("Happ key base64 decode failed: ${e.message ?: "invalid input"}", e)
        }
        val pkcs8 = pkcs1ToPkcs8(pkcs1)
        val spec = PKCS8EncodedKeySpec(pkcs8)
        return try {
            KeyFactory.getInstance("RSA").generatePrivate(spec)
        } catch (e: Exception) {
            throw DecryptException("failed to parse Happ RSA private key: ${e.message}", e)
        }
    }

    /** Build the PKCS8 PrivateKeyInfo envelope around raw PKCS1 RSAPrivateKey bytes. */
    private fun pkcs1ToPkcs8(pkcs1: ByteArray): ByteArray {
        // rsaEncryption AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
        val algId = byteArrayOf(
            0x30, 0x0d,
            0x06, 0x09, 0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(),
            0x0d, 0x01, 0x01, 0x01,
            0x05, 0x00,
        )
        val version = byteArrayOf(0x02, 0x01, 0x00)         // INTEGER 0
        val octetHeader = derLen(0x04, pkcs1.size)          // OCTET STRING <len>
        val innerLen = version.size + algId.size + octetHeader.size + pkcs1.size
        val outerHeader = derLen(0x30, innerLen)             // SEQUENCE <len>

        val out = ByteArrayOutputStream()
        out.write(outerHeader)
        out.write(version)
        out.write(algId)
        out.write(octetHeader)
        out.write(pkcs1)
        return out.toByteArray()
    }

    /**
     * DER tag+length encoding. Short form (<0x80) is one length byte; the RSA-1024 and
     * RSA-4096 PKCS1 blobs are >255 bytes so they take the two-byte long form (`0x82`).
     * Supports up to 4-byte lengths for safety though we never need it here.
     */
    private fun derLen(tag: Int, len: Int): ByteArray = when {
        len < 0x80 ->
            byteArrayOf(tag.toByte(), len.toByte())
        len < 0x10000 ->
            byteArrayOf(tag.toByte(), 0x82.toByte(), (len shr 8).toByte(), (len and 0xff).toByte())
        len < 0x1000000 ->
            byteArrayOf(tag.toByte(), 0x83.toByte(),
                (len shr 16).toByte(), (len shr 8 and 0xff).toByte(), (len and 0xff).toByte())
        else ->
            byteArrayOf(tag.toByte(), 0x84.toByte(),
                (len shr 24).toByte(), (len shr 16 and 0xff).toByte(),
                (len shr 8 and 0xff).toByte(), (len and 0xff).toByte())
    }

    // ---- JSON pretty-print ----

    /** Pretty-print as JSON with a 2-space indent; fall back to the raw text on failure. */
    private fun prettyJson(text: String): String = try {
        JSONObject(text).toString(2)
    } catch (_: Throwable) {
        text
    }
}
