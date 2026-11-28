package com.mlmvpn.scanner.importer

import android.util.Base64
import org.json.JSONObject

// Port of the zedsecure:// link reader from Pantegnos zsx.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// Only the shared-profile LINK is handled: `zedsecure://<base64url JSON>` is plain encoding, no
// encryption, and its member entries are ordinary share links the app already imports.
// Binary .zsx vault files are NOT handled here: they are raw bytes, and AddNodeScreen reads files
// as text, so they would arrive corrupted. Password-protected vaults would also need Argon2id.
object ZedSecureDecryptor : ConfigDecryptor {
    override val name = "ZedSecure shared profile (zedsecure://)"
    override val extension = ".zsx"
    override val schemes = listOf("zedsecure")

    private const val SCHEME = "zedsecure://"

    override fun decrypt(req: ImportRequest): ImportResult {
        val text = if (req.proto.equals("zedsecure", true)) SCHEME + req.payload
        else String(req.data, Charsets.UTF_8)
        val trimmed = text.trim()
        if (!trimmed.startsWith(SCHEME, ignoreCase = true))
            throw DecryptException("ZedSecure vault files (.zsx) are not supported yet; paste the zedsecure:// link instead")

        val body = trimmed.substring(SCHEME.length).substringBefore('#').trim()
        val json = try {
            String(b64UrlSafe(body), Charsets.UTF_8)
        } catch (e: IllegalArgumentException) {
            throw DecryptException("This ZedSecure link is not valid base64", e)
        }
        runCatching { JSONObject(json) }.getOrNull()
            ?: throw DecryptException("This ZedSecure link does not contain a profile")

        return ImportResult(
            text = json,
            fileName = req.fileName.substringBeforeLast('.') + ".txt",
            links = LinkExtractor.fromText(json),
        )
    }

    /** Padded or not, URL-safe or standard, whitespace ignored. */
    private fun b64UrlSafe(raw: String): ByteArray {
        val s = raw.filterNot { it.isWhitespace() }.replace('-', '+').replace('_', '/').trimEnd('=')
        val padded = s + "=".repeat((4 - s.length % 4) % 4)
        return Base64.decode(padded, Base64.DEFAULT)
    }
}
