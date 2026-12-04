package com.mlmvpn.scanner.importer

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// Port of Pantegnos dark.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// DarkTunnel (.dark) exports are nested encrypted blobs:
//   1. Outer: base64(json) with an "encryptedLockedConfig" field that's itself a base64 string.
//   2. AES-256-CFB decrypt that field (fixed KEY_256 + IV) -> a MessagePack map.
//   3. If the map carries an "EncryptedLockedConfig" byte array, AES-192-CFB decrypt it
//      (fixed KEY_192 + same IV) -> MessagePack value; then walk that value with
//      cleanEncrypted to decrypt any "Encrypted*" key whose value is a non-empty byte array.
//   4. Splice the decrypted map back under "encryptedLockedConfig" in the outer JSON,
//      normalize (drop Password fields, render byte arrays as strings or int lists), and
//      pretty-print as 4-space-indented JSON.
//
// Kotlin stdlib has no MessagePack support, so a minimal hand-rolled decoder covers exactly
// the format dark.go's msgpack.Unmarshal produces (nil/bool/int/str/bin/map/array families,
// no extension types). org.json.JSONTokener is deliberately avoided (not in the allowed
// import set) — JSON scalars from byte-array fields are parsed with JSONObject/JSONArray
// constructors plus a tiny number/bool/null fallback.
object DarkTunnelDecryptor : ConfigDecryptor {
    override val name = "DarkTunnel - SSH DNSTT V2Ray (.dark)"
    override val extension = ".dark"
    override val schemes = listOf("darktunnel")

    // Fixed crypto material, mirrors Pantegnos DTConstants.
    // KEY_256 (32 bytes, AES-256), KEY_192 (24 bytes, AES-192), IV (16 bytes from hex).
    // The leading '$' is escaped (\$) so Kotlin doesn't treat it as a string template.
    private val KEY_256: ByteArray = "\$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd".toByteArray(Charsets.UTF_8)
    private val KEY_192: ByteArray = "F)J@NcRfUjXn2r4u7x!A%D*G".toByteArray(Charsets.UTF_8)
    private val IV: ByteArray = hexDecode("232e39185523184a5723586242200e05")

    override fun decrypt(req: ImportRequest): ImportResult {
        val raw = req.payload.ifEmpty { String(req.data, Charsets.UTF_8) }
        val blob = raw.trim()
        if (blob.isEmpty()) throw DecryptException("DarkTunnel payload is empty")

        // 1. base64-decode the outer envelope (URL-safe tolerant: - -> +, _ -> /, pad to %4).
        val outerBytes = b64(blob)

        // 2. Parse the outer JSON object.
        val outerMap = try {
            jsonToMap(JSONObject(String(outerBytes, Charsets.UTF_8)))
        } catch (e: Throwable) {
            throw DecryptException("outer JSON parse failed: ${e.message}", e)
        }

        // 3. Pull encryptedLockedConfig (a base64 string) and decode it.
        val encLockedStr = outerMap["encryptedLockedConfig"] as? String
            ?: throw DecryptException("missing or invalid encryptedLockedConfig key")
        val encryptedLockedConfig = b64(encLockedStr)

        // 4. AES-256-CFB decrypt -> MessagePack map.
        val decryptedOuter = aesCFBDecrypt(encryptedLockedConfig, KEY_256, IV)
        val decoded = try {
            MsgpackDecoder(decryptedOuter).decode()
        } catch (e: Exception) {
            throw DecryptException("outer msgpack decode failed: ${e.message}", e)
        }
        @Suppress("UNCHECKED_CAST")
        val unpackedOuter = decoded as? MutableMap<String, Any?>
            ?: throw DecryptException("outer msgpack payload is not a map")

        // 5. If the map carries EncryptedLockedConfig (a byte array), AES-192-CFB decrypt it,
        //    msgpack-decode the result, then cleanEncrypted walks the value and decrypts any
        //    nested "Encrypted*" key whose value is a byte array. Matches dark.go's inner
        //    branch (each step silently skipped on error, mirroring `if err == nil` guards).
        val innerEnc = unpackedOuter["EncryptedLockedConfig"]
        if (innerEnc is ByteArray) {
            val decryptedInner = try { aesCFBDecrypt(innerEnc, KEY_192, IV) } catch (_: Exception) { null }
            if (decryptedInner != null) {
                val unpackedInner = try { MsgpackDecoder(decryptedInner).decode() } catch (_: Exception) { null }
                if (unpackedInner != null) {
                    unpackedOuter["EncryptedLockedConfig"] = cleanEncrypted(unpackedInner, KEY_192, IV)
                }
            }
        }

        // 6. Splice the decrypted map back under encryptedLockedConfig.
        outerMap["encryptedLockedConfig"] = unpackedOuter

        // 7. Normalize the whole tree for JSON output and pretty-print (4-space indent).
        val normalized = normalizeForJSON(outerMap)
        @Suppress("UNCHECKED_CAST")
        val asMap = normalized as? Map<String, Any?>
            ?: throw DecryptException("normalized output is not a JSON object")
        val jsonOut = try {
            mapToJson(asMap).toString(4)
        } catch (e: Throwable) {
            throw DecryptException("JSON serialization failed: ${e.message}", e)
        }

        // 8. Mine share links. LinkExtractor re-parses the JSON tree, so org.json's
        //    "\/" escaping (if any) is undone during the walk and vmess:// / vless://
        //    schemes are detected correctly from the unescaped string values.
        val links = LinkExtractor.fromText(jsonOut)

        return ImportResult(
            text = jsonOut,
            fileName = req.fileName.substringBeforeLast('.') + "_dark.txt",
            links = links,
        )
    }

    // -- crypto helpers --

    /** AES-CFB decryption (128-bit feedback, matching Go's cipher.NewCFBDecrypter). NoPadding. */
    private fun aesCFBDecrypt(data: ByteArray, key: ByteArray, iv: ByteArray): ByteArray {
        return try {
            Cipher.getInstance("AES/CFB/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            }.doFinal(data)
        } catch (e: Exception) {
            throw DecryptException("AES-CFB decrypt failed: ${e.message}", e)
        }
    }

    /**
     * base64-decode with URL-safe tolerance: map - -> +, _ -> /, pad to a multiple of 4.
     * Mirrors Pantegnos base64DecodeSafe. Whitespace is stripped first so pasted blobs
     * with embedded newlines decode cleanly.
     */
    private fun b64(data: String): ByteArray {
        var clean = data.filter { it != ' ' && it != '\n' && it != '\r' && it != '\t' }
            .replace("-", "+")
            .replace("_", "/")
        val pad = clean.length % 4
        if (pad != 0) clean += "=".repeat(4 - pad)
        return try {
            Base64.decode(clean, Base64.DEFAULT)
        } catch (e: IllegalArgumentException) {
            throw DecryptException("base64 decode failed: ${e.message ?: "invalid input"}", e)
        }
    }

    /** Hex string -> ByteArray (upper/lower case tolerant). */
    private fun hexDecode(s: String): ByteArray {
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            out[i] = ((hexNibble(s[i * 2]) shl 4) or hexNibble(s[i * 2 + 1])).toByte()
        }
        return out
    }

    private fun hexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> throw IllegalArgumentException("invalid hex digit '$c'")
    }

    // -- recursive walkers --

    /**
     * Walk a msgpack-decoded value and decrypt every key starting with "Encrypted" whose
     * value is a non-empty ByteArray, replacing it with the raw decrypted bytes. Mirrors
     * Pantegnos cleanEncrypted. The byte-array -> string/int[] rendering happens later in
     * normalizeForJSON; this pass only performs the decryption substitution.
     */
    private fun cleanEncrypted(value: Any?, key: ByteArray, iv: ByteArray): Any? = when (value) {
        is Map<*, *> -> {
            val cleaned = LinkedHashMap<String, Any?>()
            for ((k, v) in value) {
                val keyStr = k?.toString() ?: continue
                if (keyStr.startsWith("Encrypted") && v is ByteArray && v.isNotEmpty()) {
                    val dec = try { aesCFBDecrypt(v, key, iv) } catch (_: Exception) { null }
                    if (dec != null) {
                        cleaned[keyStr] = dec
                        continue
                    }
                }
                cleaned[keyStr] = cleanEncrypted(v, key, iv)
            }
            cleaned
        }
        is List<*> -> value.map { cleanEncrypted(it, key, iv) }
        else -> value
    }

    /**
     * Recursively normalize a msgpack/JSON value tree for JSON serialization:
     *  - Map: drop "Password" keys, recurse values.
     *  - ByteArray: if valid printable UTF-8, try to JSON-parse (object/array/scalar);
     *    if it parses, recurse the parsed value; otherwise keep the string. If not
     *    printable, emit as a List<Int> of unsigned byte values (mirrors Go's []int).
     *  - String: if it looks like JSON (starts with '{' or '['), try to parse and
     *    recurse; otherwise keep as-is.
     *  - List: recurse each element.
     *  - Other (Int, Long, Boolean, Double, null): pass through unchanged.
     */
    private fun normalizeForJSON(value: Any?): Any? = when (value) {
        null -> null
        is Map<*, *> -> {
            val cleaned = LinkedHashMap<String, Any?>()
            for ((k, v) in value) {
                val keyStr = k?.toString() ?: continue
                if (keyStr == "Password") continue
                cleaned[keyStr] = normalizeForJSON(v)
            }
            cleaned
        }
        is ByteArray -> {
            val s = decodePrintableUtf8(value)
            if (s != null) {
                val parsed = tryParseJson(s)
                if (parsed != null) normalizeForJSON(parsed) else s
            } else {
                value.map { it.toInt() and 0xFF }
            }
        }
        is String -> {
            if (looksLikeJson(value)) {
                val parsed = tryParseJson(value)
                if (parsed != null) normalizeForJSON(parsed) else value
            } else {
                value
            }
        }
        is List<*> -> value.map { normalizeForJSON(it) }
        else -> value
    }

    /**
     * Strictly decode bytes as UTF-8 and verify every char is printable (no control chars
     * except \t \n \r, no DEL, no C1 controls 0x80-0x9F, no U+FFFD replacement char).
     * Returns the decoded string, or null if the bytes aren't valid printable UTF-8.
     *
     * Kotlin stdlib's String(bytes, UTF_8) silently substitutes U+FFFD for malformed bytes,
     * so we round-trip (decode -> re-encode -> compare) to detect any substitution. This
     * keeps the check pure-Kotlin (no java.nio.charset.CharsetDecoder import needed).
     */
    private fun decodePrintableUtf8(bytes: ByteArray): String? {
        val s = String(bytes, Charsets.UTF_8)
        if (!s.toByteArray(Charsets.UTF_8).contentEquals(bytes)) return null
        for (c in s) {
            val code = c.code
            if (code < 0x20 && code != 0x09 && code != 0x0A && code != 0x0D) return null
            if (code == 0x7F) return null
            if (code == 0xFFFD) return null
            if (code in 0x80..0x9F) return null
        }
        return s
    }

    /** Heuristic: does the string look like a JSON object or array? */
    private fun looksLikeJson(s: String): Boolean {
        val t = s.trim()
        if (t.isEmpty()) return false
        val c = t[0]
        return c == '{' || c == '['
    }

    /**
     * Best-effort JSON parse of a string. Handles objects, arrays, and bare scalars
     * (numbers, true, false, null). Returns null if the string isn't valid JSON.
     * JSONTokener is deliberately avoided (not in the allowed import set); JSONObject and
     * JSONArray constructors cover the object/array cases, and scalars are handled inline.
     */
    private fun tryParseJson(s: String): Any? {
        val t = s.trim()
        if (t.isEmpty()) return null
        return when (t[0]) {
            '{' -> try { jsonToMap(JSONObject(t)) } catch (_: Throwable) { null }
            '[' -> try { jsonToList(JSONArray(t)) } catch (_: Throwable) { null }
            't' -> if (t == "true") true else null
            'f' -> if (t == "false") false else null
            'n' -> if (t == "null") null else null
            in '0'..'9', '-' -> tryParseNumber(t)
            else -> null
        }
    }

    private fun tryParseNumber(t: String): Any? = try {
        if (t.contains('.') || t.contains('e', ignoreCase = true)) t.toDouble() else t.toLong()
    } catch (_: Throwable) { null }

    // -- org.json <-> Kotlin tree adapters --

    private fun jsonToMap(jo: JSONObject): MutableMap<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        val keys = jo.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            map[k] = jsonToAny(jo.opt(k))
        }
        return map
    }

    private fun jsonToList(ja: JSONArray): List<Any?> {
        val list = ArrayList<Any?>(ja.length())
        for (i in 0 until ja.length()) list.add(jsonToAny(ja.opt(i)))
        return list
    }

    private fun jsonToAny(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> jsonToMap(v)
        is JSONArray -> jsonToList(v)
        else -> v
    }

    private fun mapToJson(map: Map<*, *>): JSONObject {
        val jo = JSONObject()
        for ((k, v) in map) jo.put(k?.toString() ?: "", anyToJson(v))
        return jo
    }

    private fun listToJson(list: List<*>): JSONArray {
        val ja = JSONArray()
        for (v in list) ja.put(anyToJson(v))
        return ja
    }

    private fun anyToJson(v: Any?): Any = when (v) {
        null -> JSONObject.NULL
        is Map<*, *> -> mapToJson(v)
        is List<*> -> listToJson(v)
        else -> v
    }

    // -- MessagePack decoder (minimal: covers exactly what dark.go's msgpack produces) --

    private class MsgpackDecoder(private val bytes: ByteArray) {
        private var pos = 0

        /** Entry point: decode one top-level msgpack value. */
        fun decode(): Any? = readValue()

        /** Recursively decode one value at the current cursor. */
        private fun readValue(): Any? {
            val b = readU8()
            return when {
                b == 0xC0 -> null                          // nil
                b == 0xC2 -> false                         // false
                b == 0xC3 -> true                          // true
                b <= 0x7F -> b                             // positive fixint (0x00-0x7f)
                b >= 0xE0 -> b - 256                       // negative fixint (0xe0-0xff -> -32..-1)
                b in 0x80..0x8F -> readMap(b and 0x0F)               // fixmap
                b in 0x90..0x9F -> readArray(b and 0x0F)             // fixarray
                b in 0xA0..0xBF -> readString(b and 0x1F)            // fixstr
                b == 0xC4 -> readBin(readU8())                      // bin8
                b == 0xC5 -> readBin(readU16())                     // bin16
                b == 0xC6 -> readBin(readU32().toInt())             // bin32
                b == 0xCC -> readU8()                               // uint8
                b == 0xCD -> readU16()                              // uint16
                b == 0xCE -> readU32()                              // uint32 -> Long
                b == 0xCF -> readU64()                              // uint64
                b == 0xD0 -> readI8()                               // int8
                b == 0xD1 -> readI16()                              // int16
                b == 0xD2 -> readI32()                              // int32
                b == 0xD3 -> readI64()                              // int64
                b == 0xD9 -> readString(readU8())                   // str8
                b == 0xDA -> readString(readU16())                  // str16
                b == 0xDB -> readString(readU32().toInt())          // str32
                b == 0xDC -> readArray(readU16())                   // array16
                b == 0xDD -> readArray(readU32().toInt())           // array32
                b == 0xDE -> readMap(readU16())                     // map16
                b == 0xDF -> readMap(readU32().toInt())             // map32
                else -> throw DecryptException(
                    "msgpack: unsupported type tag 0x${hex2(b)} at offset ${pos - 1}")
            }
        }

        private fun readMap(count: Int): MutableMap<String, Any?> {
            val map = LinkedHashMap<String, Any?>(if (count > 0) count else 1)
            for (i in 0 until count) {
                val key = readValue() ?: throw DecryptException("msgpack: null map key at index $i")
                map[key.toString()] = readValue()
            }
            return map
        }

        private fun readArray(count: Int): List<Any?> {
            val list = ArrayList<Any?>(if (count > 0) count else 1)
            for (i in 0 until count) list.add(readValue())
            return list
        }

        private fun readString(len: Int): String = String(take(len), Charsets.UTF_8)
        private fun readBin(len: Int): ByteArray = take(len)

        private fun readU8(): Int = take(1)[0].toInt() and 0xFF
        private fun readU16(): Int {
            val b = take(2)
            return ((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)
        }
        private fun readU32(): Long {
            val b = take(4)
            return ((b[0].toLong() and 0xFF) shl 24) or
                   ((b[1].toLong() and 0xFF) shl 16) or
                   ((b[2].toLong() and 0xFF) shl 8) or
                   (b[3].toLong() and 0xFF)
        }
        private fun readU64(): Long {
            val b = take(8)
            var v = 0L
            for (i in 0 until 8) v = v or ((b[i].toLong() and 0xFF) shl (8 * (7 - i)))
            return v
        }
        private fun readI8(): Int = take(1)[0].toInt()
        private fun readI16(): Int {
            val b = take(2)
            return (b[0].toInt() shl 8) or (b[1].toInt() and 0xFF)
        }
        private fun readI32(): Int {
            val b = take(4)
            return (b[0].toInt() shl 24) or
                   ((b[1].toInt() and 0xFF) shl 16) or
                   ((b[2].toInt() and 0xFF) shl 8) or
                   (b[3].toInt() and 0xFF)
        }
        private fun readI64(): Long {
            val b = take(8)
            var v = 0L
            for (i in 0 until 8) v = v or ((b[i].toLong() and 0xFF) shl (8 * (7 - i)))
            return v
        }

        private fun take(n: Int): ByteArray {
            if (n < 0 || n > bytes.size - pos) {
                throw DecryptException(
                    "msgpack: truncated at offset $pos (need $n bytes, have ${bytes.size - pos})")
            }
            val out = bytes.copyOfRange(pos, pos + n)
            pos += n
            return out
        }
    }

    private fun hex2(n: Int): String {
        val s = (n and 0xFF).toString(16)
        return if (s.length < 2) "0$s" else s
    }
}
