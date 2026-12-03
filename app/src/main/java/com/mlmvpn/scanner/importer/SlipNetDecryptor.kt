package com.mlmvpn.scanner.importer

import android.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

// Kotlin port of Pantegnos' SlipNet decryptor (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// Three URI forms:
//  * slipnet-enc://      — fixed-key AES-256-GCM (no password). data[0]=version, data[1:13]=nonce,
//                          data[13:]=ciphertext+tag.
//  * slipnet://          — plain base64 of the pipe-delimited profile (no encryption).
//  * slipnet-bundle-enc:// — PBKDF2-HMAC-SHA256 (600000 iters) key from a user password,
//                          version(1)+salt(16)+iv(12)+ciphertext+tag.
//
// The decrypted text is a pipe-delimited profile whose first field is the version. Field labels
// follow Pantegnos' SCHEMAS; versions not in that map (e.g. 16) fall back to "(field N)".
object SlipNetDecryptor : ConfigDecryptor {
    override val name = "SlipNet"
    override val extension = ".slip"
    override val schemes = listOf("slipnet-enc", "slipnet", "slipnet-bundle-enc")

    // Fixed AES-256 key published in Pantegnos internal/modules/impl/slipnet.go (KEY_HEX).
    private val FIXED_KEY = hexToBytes("214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3")
    private const val FORMAT_VERSION: Byte = 0x01
    private const val SALT_LENGTH = 16
    private const val IV_LENGTH = 12
    private const val PBKDF2_ITERATIONS = 600000
    private const val KEY_SIZE = 32

    override fun needsPassword(proto: String, payload: String) = proto == "slipnet-bundle-enc"

    override fun decrypt(req: ImportRequest): ImportResult {
        val outName = req.fileName.substringBeforeLast('.') + "_slip.txt"
        return when (req.proto) {
            "slipnet" -> {
                val text = String(b64(req.payload.trim()), Charsets.UTF_8)
                ImportResult(text = parseProfile(text), fileName = outName)
            }
            "slipnet-bundle-enc" -> {
                val pw = req.password?.takeIf { it.isNotEmpty() }
                    ?: throw DecryptException("This SlipNet bundle is password-protected")
                val text = decryptBundle(req.payload.trim(), pw)
                ImportResult(text = parseProfile(text), fileName = outName, blockedReason = lockReason(text))
            }
            else -> {
                // slipnet-enc:// — fixed-key AES-256-GCM.
                val text = decryptBlob(req.payload.trim())
                ImportResult(text = parseProfile(text), fileName = outName, blockedReason = lockReason(text))
            }
        }
    }

    /**
     * Decrypt a slipnet(-enc|-bundle-enc):// config and return the raw pipe-delimited fields
     * (no [parseProfile] formatting), so an engine can read structured values.
     */
    fun rawFields(config: String, password: String? = null): List<String> {
        val (proto, payload) = DecryptorRegistry.splitContent(config)
        val raw = when (proto) {
            "slipnet" -> String(b64(payload.trim()), Charsets.UTF_8)
            "slipnet-bundle-enc" -> decryptBundle(payload.trim(), password ?: throw DecryptException("password required"))
            else -> decryptBlob(payload.trim()) // slipnet-enc
        }
        return raw.trimEnd('|').split('|')
    }

    /** slipnet-enc: data[0]=version, data[1:13]=nonce, data[13:]=ciphertext+tag. Fixed key. */
    private fun decryptBlob(blob: String): String {
        val data = b64(blob)
        if (data.size < 13) throw DecryptException("slipnet blob too short")
        val plain = aesGcmDecrypt(FIXED_KEY, data.copyOfRange(1, 13), data.copyOfRange(13, data.size))
        return String(plain, Charsets.UTF_8)
    }

    /** slipnet-bundle-enc: version(1)+salt(16)+iv(12)+ciphertext+tag, PBKDF2 key from password. */
    private fun decryptBundle(blob: String, password: String): String {
        val data = b64(blob)
        val minLen = 1 + SALT_LENGTH + IV_LENGTH + 16
        if (data.size < minLen) throw DecryptException("slipnet bundle too short")
        if (data[0] != FORMAT_VERSION)
            throw DecryptException("unsupported slipnet bundle version: 0x%02x".format(data[0]))
        val salt = data.copyOfRange(1, 1 + SALT_LENGTH)
        val iv = data.copyOfRange(1 + SALT_LENGTH, 1 + SALT_LENGTH + IV_LENGTH)
        val ct = data.copyOfRange(1 + SALT_LENGTH + IV_LENGTH, data.size)
        val key = pbkdf2(password, salt)
        val plain = aesGcmDecrypt(key, iv, ct)
        return String(plain, Charsets.UTF_8)
    }

    private fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, ctAndTag: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(ctAndTag) // ct + 16-byte tag together, matching Go's aesgcm.Open
    }

    private fun pbkdf2(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_SIZE * 8)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    /**
     * Pipe-delimited profile -> labeled text, mirroring Pantegnos parseProfile.
     * The first field is the version; labels come from [SCHEMAS] when known.
     */
    private fun parseProfile(text: String): String {
        val parts = text.trimEnd('|').split('|')
        if (parts.isEmpty() || parts[0].isEmpty()) return "[!] Empty decrypted text"
        val ver = parts[0]
        val schema = SCHEMAS[ver]
        val sb = StringBuilder()
        sb.append("\n[+] SlipNet profile version: ").append(ver).append("  (").append(parts.size).append(" fields)\n")
        sb.append(String.format("%-32s | %s%n%s%n", "FIELD", "VALUE", "-".repeat(80)))
        for (i in parts.indices) {
            val label = schema?.let { if (i < it.size) it[i] else null } ?: "(field $i)"
            val v = parts[i]
            sb.append(String.format("%-32s | %s%n", label, if (v.isEmpty()) "(empty)" else v))
        }
        return sb.toString()
    }

    /** "Is Locked"=1 or an "Expiration Date" in the past -> blocked. Best-effort on the raw text. */
    private fun lockReason(rawText: String): String? {
        val parts = rawText.trimEnd('|').split('|')
        val schema = SCHEMAS[parts.getOrNull(0) ?: ""] ?: return null
        val lockIdx = schema.indexOf("Is Locked")
        val expIdx = schema.indexOf("Expiration Date")
        if (lockIdx >= 0 && lockIdx < parts.size && parts[lockIdx] == "1") {
            val exp = if (expIdx in parts.indices) parts[expIdx].toLongOrNull() else null
            val nowSec = System.currentTimeMillis() / 1000
            if (exp != null && exp > 0 && nowSec > exp)
                return "This SlipNet config has expired."
            return "This SlipNet config is locked by its creator."
        }
        return null
    }

    private fun b64(s: String): ByteArray = try {
        Base64.decode(s, Base64.DEFAULT)
    } catch (e: IllegalArgumentException) {
        try { Base64.decode(s, Base64.URL_SAFE) }
        catch (e2: IllegalArgumentException) { throw DecryptException("base64 decode failed", e2) }
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    // A subset of Pantegnos' SCHEMAS for field labels. Unknown versions (e.g. 16, which the
    // sample uses) fall back to "(field N)" — the values are still decrypted correctly.
    private val SCHEMAS: Map<String, List<String>> = mapOf(
        "1" to listOf("Version", "Tunnel Type/Mode", "Name", "Domain", "Resolvers", "AuthMode",
            "KeepAlive", "CC", "Port", "Host", "GSO"),
        "28" to listOf("Version", "Tunnel Type/Mode", "Name", "Domain", "Resolvers", "AuthMode",
            "KeepAlive", "CC", "Port", "Host", "GSO", "DNSTT Public Key", "SOCKS Username",
            "SOCKS Password", "SSH Enabled", "SSH Username", "SSH Password", "SSH Port",
            "Forward DNS thru SSH", "SSH Host", "Use Server DNS", "DoH URL", "DNS Transport",
            "SSH Auth Type", "SSH Private Key (B64)", "SSH Key Passphrase (B64)",
            "Tor Bridge Lines (B64)", "DNSTT Authoritative", "Naive Port", "Naive Username",
            "Naive Password (B64)", "Is Locked", "Lock Password Hash", "Expiration Date",
            "Allow Sharing", "Bound Device ID", "Resolvers Hidden", "Hidden Resolvers",
            "NoizDNS Stealth", "DNS Payload Size", "SOCKS5 Server Port", "VayDNS DNSTT Compat",
            "VayDNS Record Type", "VayDNS Max Qname Len", "VayDNS RPS", "VayDNS Idle Timeout",
            "VayDNS Keepalive", "VayDNS UDP Timeout", "VayDNS Max Num Labels", "VayDNS Client Id Size",
            "SSH TLS Enabled", "SSH TLS SNI", "SSH HTTP Proxy Host", "SSH HTTP Proxy Port",
            "SSH HTTP Proxy Custom Host", "SSH WS Enabled", "SSH WS Path", "SSH WS Use TLS",
            "SSH WS Custom Host", "SSH Payload (B64)", "Resolver Mode", "RR Spread Count",
            "VLESS UUID", "VLESS Security", "VLESS Transport", "VLESS WS Path", "CDN IP", "CDN Port",
            "SNI Fragment Enabled", "SNI Fragment Strategy", "SNI Fragment Delay MS",
            "Legacy SNI (Empty)", "CH Padding Enabled", "WS Header Obfuscation", "WS Padding Enabled",
            "SNI Spoof TTL", "Fake Decoy Host", "TCP Max Seg", "VLESS SNI"),
    )
}
