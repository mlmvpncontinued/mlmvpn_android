package com.mlmvpn.scanner.engines.injector

import android.content.Context
import androidx.preference.PreferenceManager
import org.json.JSONArray
import org.json.JSONObject

/**
 * User-facing config for the HTTP Injector engine.
 *
 * Persisted via `PreferenceManager`, same pattern as
 * `engines/zapret/ZapretConfig` and `engines/rstaspoof/SniEch`.
 *
 * The injector is a local HTTP CONNECT proxy that:
 *   1. Accepts HTTP requests and HTTPS CONNECTs from the system / app.
 *   2. Applies the user's [HeaderRule]s (set/append/remove Host,
 *      X-Online-Host, X-Forward-Host, User-Agent, custom lines).
 *   3. Forwards to an upstream HTTP proxy -- typically Xray's HTTP inbound
 *      at `127.0.0.1:10809` -- which handles the actual tunneling.
 *
 * This is the "HTTP Injector" pattern: a header-rewriting local proxy that
 * chains into a real tunnel. It works for two scenarios:
 *   - Zero-rating / captive-portal bypass (set Host to a carrier-zero-rated
 *     domain, Xray egresses to the real destination).
 *   - HTTP-aware DPI evasion (custom request line + split headers).
 */
object InjectorConfig {

    private const val KEY_ENABLED = "http_injector_enabled"
    private const val KEY_LISTEN_PORT = "http_injector_listen_port"
    private const val KEY_UPSTREAM = "http_injector_upstream"
    private const val KEY_RULES_JSON = "http_injector_rules_json"
    private const val KEY_FRONT_HOST = "http_injector_front_host"
    private const val KEY_DEFAULT_UA = "http_injector_default_ua"

    /** Default listen port for the local HTTP proxy. */
    const val DEFAULT_PORT = 10811

    /** Default upstream -- Xray's HTTP inbound, which the app already runs. */
    const val DEFAULT_UPSTREAM = "http://127.0.0.1:10809"

    fun enabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, on: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, on).apply()
    }

    fun listenPort(context: Context): Int =
        prefs(context).getInt(KEY_LISTEN_PORT, DEFAULT_PORT)

    fun setListenPort(context: Context, port: Int) {
        require(port in 1024..65535) { "Port out of range: $port" }
        prefs(context).edit().putInt(KEY_LISTEN_PORT, port).apply()
    }

    /**
     * Upstream HTTP proxy URL, e.g. `http://127.0.0.1:10809`. Empty string
     * means "no upstream" -- the injector dials the destination directly.
     * That is rarely what the user wants (the whole point of the injector
     * is to chain into a tunnel), but it is supported for completeness.
     */
    fun upstream(context: Context): String =
        prefs(context).getString(KEY_UPSTREAM, DEFAULT_UPSTREAM) ?: DEFAULT_UPSTREAM

    fun setUpstream(context: Context, url: String) {
        prefs(context).edit().putString(KEY_UPSTREAM, url).apply()
    }

    /**
     * The header rules, in application order. Stored as a JSON array so
     * the user can also edit them as JSON if they prefer; the settings
     * screen offers the DSL form via [HeaderRule.parseDsl].
     */
    fun rules(context: Context): List<HeaderRule> {
        val raw = prefs(context).getString(KEY_RULES_JSON, null) ?: return emptyList()
        return try {
            HeaderRule.listFromJson(JSONArray(raw))
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun setRules(context: Context, rules: List<HeaderRule>) {
        prefs(context).edit()
            .putString(KEY_RULES_JSON, HeaderRule.listToJson(rules).toString())
            .apply()
    }

    /**
     * Convenience: parse the DSL form and persist. Returns the parsed
     * rules so the settings screen can show validation warnings.
     */
    fun setRulesFromDsl(context: Context, text: String): List<HeaderRule> {
        val rules = HeaderRule.parseDsl(text)
        setRules(context, rules)
        return rules
    }

    /**
     * If non-blank, the injector rewrites the `Host` header and the
     * CONNECT target to this value before forwarding. This is the
     * "Request Host" / "Front Host" field HTTP Injector (the app) exposes.
     * The actual destination is recovered from the upstream Xray's
     * routing/X-Forward-Host, or simply trusted to the Xray config.
     */
    fun frontHost(context: Context): String =
        prefs(context).getString(KEY_FRONT_HOST, "") ?: ""

    fun setFrontHost(context: Context, host: String) {
        prefs(context).edit().putString(KEY_FRONT_HOST, host).apply()
    }

    /**
     * Default User-Agent to set if the request has none and no rule
     * already sets one. Blank = leave the request's UA as-is.
     */
    fun defaultUserAgent(context: Context): String =
        prefs(context).getString(KEY_DEFAULT_UA, "") ?: ""

    fun setDefaultUserAgent(context: Context, ua: String) {
        prefs(context).edit().putString(KEY_DEFAULT_UA, ua).apply()
    }

    /**
     * Resolve everything [HttpInjectorServer.start] needs in one call.
     */
    fun resolve(context: Context): Resolved = Resolved(
        enabled = enabled(context),
        listenPort = listenPort(context),
        upstream = upstream(context),
        rules = rules(context),
        frontHost = frontHost(context),
        defaultUserAgent = defaultUserAgent(context),
    )

    /** Resolved config handed to [HttpInjectorServer.start]. */
    data class Resolved(
        val enabled: Boolean,
        val listenPort: Int,
        val upstream: String,
        val rules: List<HeaderRule>,
        val frontHost: String,
        val defaultUserAgent: String,
    ) {
        /** Parsed upstream host + port, or null if upstream is empty/invalid. */
        val upstreamHostPort: Pair<String, Int>?
            get() {
                val u = upstream.trim()
                if (u.isEmpty()) return null
                val noScheme = u.removePrefix("http://").removePrefix("https://")
                val host = noScheme.substringBeforeLast(':')
                val port = noScheme.substringAfterLast(':', "").toIntOrNull() ?: return null
                if (host.isBlank()) return null
                return host to port
            }
    }

    private fun prefs(context: Context) =
        PreferenceManager.getDefaultSharedPreferences(context)
}
