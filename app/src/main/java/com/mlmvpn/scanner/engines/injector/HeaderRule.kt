package com.mlmvpn.scanner.engines.injector

import org.json.JSONArray
import org.json.JSONObject

/**
 * One HTTP header manipulation rule.
 *
 * This is the unit the HTTP Injector applies to every request that passes
 * through it. The four [Action] values cover the operations HTTP Injector
 * (the app) exposes:
 *
 *  - [Action.SET]        -- replace the header if it exists, else add it.
 *  - [Action.SET_IF_ABSENT] -- add only if the header is not already present.
 *  - [Action.APPEND]     -- append a value, preserving existing values.
 *  - [Action.REMOVE]     -- delete every occurrence of the header.
 *
 * Header name comparison is case-insensitive (RFC 7230 §3.2). When
 * serialising into the request, the original casing the user typed is
 * preserved; only matching is case-folded.
 */
data class HeaderRule(
    val action: Action,
    val name: String,
    val value: String = "",
) {

    enum class Action {
        SET, SET_IF_ABSENT, APPEND, REMOVE;

        companion object {
            fun parse(s: String): Action = when (s.lowercase()) {
                "set" -> SET
                "set-if-absent", "set_if_absent" -> SET_IF_ABSENT
                "append" -> APPEND
                "remove" -> REMOVE
                else -> SET
            }
        }
    }

    init {
        require(name.isNotBlank()) { "header name cannot be blank" }
        // Basic sanity: must be a token per RFC 7230 §3.2.6
        require(name.matches(TOKEN_RE)) { "invalid header name: $name" }
        // No CRLF in value -- would let the user inject request smuggling.
        require(!value.contains('\r') && !value.contains('\n')) {
            "header value cannot contain CR or LF (would allow request smuggling)"
        }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("action", action.name.lowercase())
        put("name", name)
        put("value", value)
    }

    companion object {
        private val TOKEN_RE = Regex("""^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$""")

        fun fromJson(o: JSONObject): HeaderRule = HeaderRule(
            action = Action.parse(o.optString("action", "set")),
            name = o.optString("name", ""),
            value = o.optString("value", ""),
        )

        fun listToJson(rules: List<HeaderRule>): JSONArray {
            val a = JSONArray()
            rules.forEach { a.put(it.toJson()) }
            return a
        }

        fun listFromJson(a: JSONArray): List<HeaderRule> {
            val out = ArrayList<HeaderRule>(a.length())
            for (i in 0 until a.length()) {
                val o = a.optJSONObject(i) ?: continue
                try { out += fromJson(o) } catch (_: Exception) {}
            }
            return out
        }

        /**
         * Parse a tiny text DSL the user can type in the settings screen
         * instead of editing JSON. One rule per line, in either form:
         *
         *   Host: example.com              -> SET Host = example.com
         *   set Host: example.com          -> SET Host = example.com
         *   append X-Online-Host: foo      -> APPEND ...
         *   set-if-absent User-Agent: bar  -> SET_IF_ABSENT ...
         *   remove Referer                 -> REMOVE Referer
         *
         * The `Host: value` shorthand (no leading action) is the form HTTP
         * Injector (the app) uses in its "Request Header" field, so we
         * accept it as the default.
         */
        fun parseDsl(text: String): List<HeaderRule> {
            val out = ArrayList<HeaderRule>()
            text.lineSequence().forEach { raw ->
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#")) return@forEach
                val tokens = line.split(Regex("\\s+"), limit = 2)
                val first = tokens[0]
                val knownAction = first.lowercase() in
                    setOf("set", "set-if-absent", "set_if_absent", "append", "remove")
                val action = if (knownAction) Action.parse(first) else Action.SET
                val rest = if (knownAction) tokens.getOrNull(1) ?: "" else line
                if (action == Action.REMOVE) {
                    val name = rest.trim()
                    if (name.matches(TOKEN_RE)) {
                        runCatching { out += HeaderRule(action, name) }
                    }
                    return@forEach
                }
                val colon = rest.indexOf(':')
                if (colon <= 0) return@forEach
                val name = rest.substring(0, colon).trim()
                val value = rest.substring(colon + 1).trim()
                runCatching { out += HeaderRule(action, name, value) }
            }
            return out
        }
    }
}
