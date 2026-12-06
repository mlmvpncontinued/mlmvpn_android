package com.mlmvpn.scanner.engines.cottendns

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

object WhiteDnsLink {
    class Parsed(val configToml: String, val resolversText: String?)

    private val SCHEMES = listOf("whitedns://", "cottendns://", "stormdns://", "masterdns://")

    fun parse(link: String): Parsed? {
        val raw = link.trim()
        val scheme = SCHEMES.firstOrNull { raw.startsWith(it, ignoreCase = true) } ?: return null
        val blob = raw.substring(scheme.length).substringBefore('#').substringBefore('?').trim()

        val text = decode(blob) ?: return null
        val legacyByScheme = scheme.startsWith("stormdns") || scheme.startsWith("masterdns")

        val map: Map<String, Any> = if (text.trimStart().startsWith("{")) {
            val o = runCatching { JSONObject(text) }.getOrNull() ?: return null
            o.keys().asSequence().associate { it.uppercase() to o.get(it) }
        } else {
            // Blob is already a TOML config: use it, only ensure the session-ID mode.
            return Parsed(ensureSessionMode(text, legacyByScheme), null)
        }

        fun pick(vararg names: String): Any? = names.firstNotNullOfOrNull { map[it] }

        val domains = when (val d = pick("DOMAINS", "DOMAIN")) {
            is JSONArray -> (0 until d.length()).map { d.getString(it) }
            is String -> d.split(',')
            else -> emptyList()
        }.map { it.trim() }.filter { it.isNotEmpty() }
        val key = pick("ENCRYPTION_KEY", "KEY", "ENCRYPTIONKEY")?.toString() ?: return null
        if (domains.isEmpty()) return null

        val serverType = pick("SERVER_TYPE", "SERVERTYPE")?.toString()?.lowercase()
        val legacy = when (serverType) {
            "stormdns", "masterdns", "storm", "master" -> true
            "cottendns", "cotten" -> false
            else -> legacyByScheme
        }

        val sb = StringBuilder()
        sb.appendLine("DOMAINS = [${domains.joinToString(", ") { q(it) }}]")
        sb.appendLine("ENCRYPTION_KEY = ${q(key)}")
        pick("DATA_ENCRYPTION_METHOD", "METHOD", "ENCRYPTION_METHOD")?.toString()?.toIntOrNull()
            ?.let { sb.appendLine("DATA_ENCRYPTION_METHOD = $it") }
        sb.appendLine("PROTOCOL_TYPE = \"SOCKS5\"")
        sb.appendLine("LISTEN_IP = \"127.0.0.1\"")
        sb.appendLine("LISTEN_PORT = ${pick("LISTEN_PORT", "PORT")?.toString()?.toIntOrNull() ?: 18000}")
        sb.appendLine("LEGACY_SESSION_ID = $legacy")
        // Legacy servers only understand UDP/TXT; native servers can fall back to TCP/53.
        sb.appendLine("RESOLVER_TRANSPORT = ${q(if (legacy) "udp" else "auto")}")

        // Pass through any other TOML-style keys present in the blob (engine ignores unknown ones).
        val handled = setOf("DOMAINS", "DOMAIN", "ENCRYPTION_KEY", "KEY", "ENCRYPTIONKEY", "SERVER_TYPE",
            "SERVERTYPE", "DATA_ENCRYPTION_METHOD", "METHOD", "ENCRYPTION_METHOD", "LISTEN_PORT", "PORT",
            "RESOLVERS", "RESOLVER_LIST", "LEGACY_SESSION_ID", "RESOLVER_TRANSPORT", "LISTEN_IP", "PROTOCOL_TYPE")
        for ((k, v) in map) {
            if (k in handled || !Regex("[A-Z0-9_]+").matches(k)) continue
            when (v) {
                is String -> sb.appendLine("$k = ${q(v)}")
                is Number, is Boolean -> sb.appendLine("$k = $v")
            }
        }

        val resolvers = when (val r = pick("RESOLVERS", "RESOLVER_LIST")) {
            is JSONArray -> (0 until r.length()).joinToString("\n") { r.getString(it) }
            is String -> r.replace(',', '\n')
            else -> null
        }
        return Parsed(sb.toString(), resolvers)
    }

    private fun decode(blob: String): String? = runCatching {
        // Accept standard and URL-safe base64, with or without padding.
        val b = blob.replace('-', '+').replace('_', '/').let { it + "=".repeat((4 - it.length % 4) % 4) }
        String(Base64.decode(b, Base64.DEFAULT), Charsets.UTF_8).removePrefix("\uFEFF")
    }.getOrNull()

    private fun ensureSessionMode(toml: String, legacy: Boolean): String =
        if (Regex("(?m)^\\s*LEGACY_SESSION_ID\\s*=").containsMatchIn(toml)) toml
        else "$toml\nLEGACY_SESSION_ID = $legacy\n"

    private fun q(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
}
