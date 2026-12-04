package com.mlmvpn.scanner.importer

import android.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Port of Pantegnos tls.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// TLS Tunnel (.tls) files are colon-separated profile dumps wrapped in a
// reversed-base64 + AES-256-GCM envelope with a non-standard 36-byte nonce.
// The envelope is keyed by one of five candidate AES-256 keys derived from
// Unicode literals (Cyrillic, Arabic, Vietnamese, Chinese, Latin-1) whose
// rune sequence is reversed before UTF-8 encoding. The first key that
// authenticates the GCM tag is the one the file was sealed with.
//
// The plaintext is a colon-separated field list (30 documented fields).
// Tags 506 and 507 use the documented field labels; other tags render as
// "Field N: value". Text-kind fields are base64-raw-decoded; bool-kind
// renders as TRUE/FALSE; the port field is an index into a 4-entry table.
object TlsTunnelDecryptor : ConfigDecryptor {
    override val name = "TLS Tunnel (.tls)"
    override val extension = ".tls"
    override val schemes: List<String> = emptyList()

    // -- Envelope constants (mirror tls.go) --
    private const val BLOB_PREFIX = 12
    private const val IV_SIZE = 36
    private const val IV_PART = IV_SIZE / 2          // 18
    private const val BLOB_SUFFIX = 84
    private const val BLOB_OVERHEAD = BLOB_PREFIX + IV_SIZE + BLOB_SUFFIX   // 132
    private const val GCM_TAG_SIZE = 16
    private const val MIN_CIPHER = 2 * GCM_TAG_SIZE  // 32
    private const val MIN_BLOB = BLOB_OVERHEAD + MIN_CIPHER   // 164

    private const val TAG_V4 = 506
    private const val TAG_V5 = 507

    private const val B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    // The five candidate key literals. Each is a Unicode string whose rune
    // sequence must be REVERSED, then UTF-8-encoded, to yield the AES-256 key.
    // All runes are BMP (< 0x10000), so Kotlin's Char-level reversal is correct.
    // Source: tls.go tlsConfigKeyLiterals.
    private val KEY_LITERALS = listOf(
        "0Vtx%\u0431\u043d\u043ea\u06363nh\u01b0nV5\u1ea1\u03c4\u03b7\u03c23",
        "%\u0431\u043d\u043ea\u063623nh\u01b0ng5\u1ea1\u03c4\u03b7\u03c2\u4f1a#",
        "4%\u0431\u043d\u043ea\u063623nh\u01b0ng5B\u1ea1F\u4f1a#",
        "\u00cbG(FG2e3df|@4%a\u063623\\5FB\u1ea1nHsF#",
        "VxF\u00b03DgKa$\u00a8%\u00b7\u00b0s$5!\u00b2\u00b9\u00ach00k",
    )
    private val KEYS: List<ByteArray> = KEY_LITERALS.map { lit ->
        lit.toList().reversed().joinToString("").toByteArray(Charsets.UTF_8)
    }

    // -- Field table (mirror tls.go tlsConfigFields, 30 entries) --
    private enum class Kind { RAW, TEXT, BOOL, PORT }
    private data class Spec(val name: String, val label: String, val kind: Kind)
    private val FIELDS = listOf(
        Spec("tag",            "Config tag",               Kind.RAW),
        Spec("server",         "Server index",             Kind.RAW),
        Spec("port",           "Port",                     Kind.PORT),
        Spec("sshServer",      "Private Server",           Kind.BOOL),
        Spec("sshUser",        "SSH user",                 Kind.TEXT),
        Spec("sshPassword",    "SSH password",             Kind.TEXT),
        Spec("sshHost",        "SSH host",                 Kind.TEXT),
        Spec("portSpec",       "Port text",                Kind.TEXT),
        Spec("customPort",     "Custom port",              Kind.TEXT),
        Spec("sshPort",        "SSH port",                 Kind.TEXT),
        Spec("reserved10",     "Field 10",                 Kind.RAW),
        Spec("usePayload",     "Use Payload",              Kind.BOOL),
        Spec("payload",        "Payload",                  Kind.TEXT),
        Spec("useSni",         "Use SNI Host",             Kind.BOOL),
        Spec("sniHost",        "SNI Host",                 Kind.TEXT),
        Spec("usePayloadAt",   "Use Payload after TLS",    Kind.BOOL),
        Spec("payloadAt",      "Payload after TLS",        Kind.TEXT),
        Spec("useProxy",       "Use Proxy",                Kind.BOOL),
        Spec("proxyHost",      "Proxy Host",               Kind.TEXT),
        Spec("proxyPort",      "Proxy Port",               Kind.TEXT),
        Spec("ipv6",           "IPv6",                     Kind.BOOL),
        Spec("tcpFastOpen",    "TCP Fast Open",            Kind.BOOL),
        Spec("tlsChannelOff",  "Obfuscated TLSCH",         Kind.BOOL),
        Spec("tcpProto",       "TCP Method",               Kind.BOOL),
        Spec("reserved24",     "Field 24",                 Kind.RAW),
        Spec("blockMethod",    "Block Method",             Kind.BOOL),
        Spec("blockTorrent",   "Block Torrent",            Kind.BOOL),
        Spec("message",        "Message",                  Kind.TEXT),
        Spec("blockRootDevice","Block Root and DevMode",   Kind.BOOL),
    )
    private val PORT_SELECTIONS = listOf("AUTO", "T 80", "T 443", "CUSTOM")
    private const val LABEL_WIDTH = 30

    override fun decrypt(req: ImportRequest): ImportResult {
        val raw = if (req.data.isNotEmpty()) req.data else req.payload.toByteArray(Charsets.ISO_8859_1)
        val (plaintext, keyIndex) = decryptEnvelope(raw)
            ?: throw DecryptException("no TLS Tunnel key authenticated this config")
        val text = formatProfile(plaintext, keyIndex)
        val outName = req.fileName.substringBeforeLast('.') + "_tls.txt"
        // TLS Tunnel configs do not carry vmess:// / vless:// / trojan:// / ss:// links.
        return ImportResult(text = text, fileName = outName, links = emptyList())
    }

    // -- envelope --

    private fun decryptEnvelope(raw: ByteArray): Pair<ByteArray, Int>? {
        val blob = decodePayload(raw) ?: return null
        if (blob.size < MIN_BLOB) throw DecryptException(
            "payload too short: ${blob.size} bytes, want at least $MIN_BLOB")

        val half = (blob.size - BLOB_OVERHEAD) / 2

        // IV (36 bytes) = concat(reverse(blob[half+12 : half+30]),
        //                         reverse(blob[len-102 : len-84]))
        //   first part  = blob[half+tlsBlobPrefix : half+tlsBlobPrefix+tlsIVPart]  -- 18 bytes
        //   second part = blob[len-102 : len-84]                                    -- 18 bytes
        val iv = ByteArray(IV_SIZE)
        copyReversed(blob, half + BLOB_PREFIX, IV_PART, iv, 0)
        copyReversed(blob, blob.size - 102, (blob.size - 84) - (blob.size - 102), iv, IV_PART)

        // Ciphertext = concat(reverse(blob[12 : 12+half]),
        //                     reverse(blob[half+30 : len-102]))
        //   first part  = blob[tlsBlobPrefix : half+tlsBlobPrefix]                  -- half bytes
        //   second part = blob[half+tlsIVPart+tlsBlobPrefix : len-102]              -- (len-132-half) bytes
        val secondLen = (blob.size - 102) - (half + IV_PART + BLOB_PREFIX)
        val ciphertext = ByteArray(half + secondLen)
        var off = 0
        off += copyReversed(blob, BLOB_PREFIX, half, ciphertext, off)
        copyReversed(blob, half + IV_PART + BLOB_PREFIX, secondLen, ciphertext, off)

        for ((index, key) in KEYS.withIndex()) {
            val plain = tryAesGcm(key, iv, ciphertext) ?: continue
            return plain to index
        }
        return null
    }

    /**
     * Decode the outer envelope: reverse the raw bytes, keep only base64
     * alphabet characters, base64-raw-decode (no padding).
     */
    private fun decodePayload(raw: ByteArray): ByteArray? {
        // Presence table for O(1) lookup over the 256 possible byte values.
        val present = BooleanArray(256)
        for (i in 0 until B64_ALPHABET.length) present[B64_ALPHABET[i].code] = true

        // Walk the raw bytes in reverse, keep only base64-alphabet bytes.
        val filtered = java.io.ByteArrayOutputStream()
        for (i in raw.indices.reversed()) {
            val b = raw[i].toInt() and 0xff
            if (present[b]) filtered.write(b)
        }
        if (filtered.size() == 0) return null

        // RawStdEncoding = standard alphabet, no padding. android.util.Base64
        // expects padding; add it back.
        var s = String(filtered.toByteArray(), Charsets.US_ASCII)
        val pad = (4 - s.length % 4) % 4
        if (pad > 0) s = s + "=".repeat(pad)
        return try {
            Base64.decode(s, Base64.DEFAULT)
        } catch (_: IllegalArgumentException) {
            try { Base64.decode(s, Base64.URL_SAFE) } catch (_: IllegalArgumentException) { null }
        }
    }

    /** Copy [len] bytes from [src] starting at [srcOff], reversed, into [dst] at [dstOff]. Returns [len]. */
    private fun copyReversed(src: ByteArray, srcOff: Int, len: Int, dst: ByteArray, dstOff: Int): Int {
        for (i in 0 until len) {
            dst[dstOff + i] = src[srcOff + len - 1 - i]
        }
        return len
    }

    private fun tryAesGcm(key: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray? = try {
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_SIZE * 8, iv))
            doFinal(ciphertext)
        }
    } catch (_: Exception) {
        null
    }

    // -- profile formatting --

    private fun formatProfile(plaintext: ByteArray, keyIndex: Int): String {
        // Strip BOM and trailing NULs.
        var text = String(plaintext, Charsets.UTF_8)
        if (text.startsWith("\ufeff")) text = text.substring(1)
        text = text.trimEnd('\u0000')

        val fields = text.split(":")
        if (fields.size < FIELDS.size) {
            throw DecryptException("expected at least ${FIELDS.size} fields, got ${fields.size}")
        }

        val tag = fields[0].trim().toIntOrNull() ?: -1
        val documented = tag == TAG_V4 || tag == TAG_V5

        val sb = StringBuilder()
        sb.append("\n[+] TLS Tunnel profile (tag $tag, key #${keyIndex + 1} of ${KEY_LITERALS.size})\n")
        if (documented) {
            sb.append("Connection | ").append(connectionMode(fields)).append('\n')
        }
        sb.append(String.format("%-${LABEL_WIDTH}s | %s\n", "FIELD", "VALUE"))
        sb.append("-".repeat(LABEL_WIDTH + 3 + 40)).append('\n')

        for (i in 0 until FIELDS.size) {
            val spec = FIELDS[i]
            val stored = fields[i]
            val (label, value) = if (documented) {
                if (spec.name == "sshServer") continue  // already shown in Connection line
                spec.label to renderValue(spec, stored)
            } else {
                "Field $i" to stored.trim()
            }
            if (value.isEmpty() || value == "FALSE") continue
            sb.append(String.format("%-${LABEL_WIDTH}s | %s\n", label, indentMultiline(value)))
        }
        return sb.toString()
    }

    private fun connectionMode(fields: List<String>): String {
        val sshServerFieldIdx = FIELDS.indexOfFirst { it.name == "sshServer" }
        if (sshServerFieldIdx < 0 || sshServerFieldIdx >= fields.size) return "Official servers"
        val v = fields[sshServerFieldIdx].trim()
        return if (v.equals("true", ignoreCase = true)) "Private Server (SSH)" else "Official servers"
    }

    private fun renderValue(spec: Spec, stored: String): String {
        val decoded = if (spec.kind == Kind.TEXT) decodeTextField(stored.trim()) else stored.trim()
        return when (spec.kind) {
            Kind.BOOL -> when {
                decoded.equals("true", ignoreCase = true) -> "TRUE"
                decoded.equals("false", ignoreCase = true) -> "FALSE"
                else -> decoded
            }
            Kind.PORT -> {
                val idx = decoded.toIntOrNull() ?: return decoded
                if (idx in PORT_SELECTIONS.indices) "$decoded (${PORT_SELECTIONS[idx]})" else decoded
            }
            else -> decoded
        }
    }

    private fun decodeTextField(stored: String): String {
        if (stored.isEmpty()) return stored
        // RawStdEncoding = no padding; add padding back for android.util.Base64.
        var s = stored
        val pad = (4 - s.length % 4) % 4
        if (pad > 0) s = s + "=".repeat(pad)
        return try {
            String(Base64.decode(s, Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: Exception) {
            stored
        }
    }

    private fun indentMultiline(value: String): String {
        val lines = value.split("\n")
        val indent = " ".repeat(LABEL_WIDTH + 3)
        return lines.withIndex().joinToString("\n") { (i, l) ->
            if (i == 0) l else indent + l.trim()
        }
    }
}
