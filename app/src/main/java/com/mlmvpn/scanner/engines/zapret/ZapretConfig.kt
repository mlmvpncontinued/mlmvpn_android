package com.mlmvpn.scanner.engines.zapret

import android.content.Context
import androidx.preference.PreferenceManager

/**
 * User-facing config for the zapret DPI engine.
 *
 * Persisted via `PreferenceManager` exactly like `engines/rstaspoof/SniEch`:
 * one key per field, written exactly twice (app start + when the user
 * toggles the switch). Held in this object so callers cannot forget to
 * pass it; the same pattern `XrayJsonGenerator.tlsUnfilter` uses.
 *
 * The config is intentionally minimal in this first slice: a preset id,
 * a custom hostlist (used only when preset id == "custom"), a listen port
 * for the SOCKS5 interceptor, and an enabled flag. The strategy itself
 * is derived from the preset by [StrategyPresets.byId].
 */
object ZapretConfig {
    private const val KEY_ENABLED = "zapret_enabled"
    private const val KEY_PRESET = "zapret_preset"
    private const val KEY_CUSTOM_HOSTLIST = "zapret_custom_hostlist"
    private const val KEY_LISTEN_PORT = "zapret_listen_port"

    /** Default SOCKS5 listen port for the interceptor. */
    const val DEFAULT_PORT = 10810

    /** Default preset id. */
    const val DEFAULT_PRESET = "passthrough"

    fun enabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, on: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, on).apply()
    }

    /** Preset id from [StrategyPresets.ids], or "custom". */
    fun presetId(context: Context): String =
        prefs(context).getString(KEY_PRESET, DEFAULT_PRESET) ?: DEFAULT_PRESET

    fun setPresetId(context: Context, id: String) {
        require(id == "custom" || StrategyPresets.byId(id) != null) {
            "Unknown preset id: $id"
        }
        prefs(context).edit().putString(KEY_PRESET, id).apply()
    }

    /**
     * The custom hostlist body (plain text, zapret syntax). Used only when
     * [presetId] == "custom". Empty by default.
     */
    fun customHostlist(context: Context): String =
        prefs(context).getString(KEY_CUSTOM_HOSTLIST, "") ?: ""

    fun setCustomHostlist(context: Context, text: String) {
        prefs(context).edit().putString(KEY_CUSTOM_HOSTLIST, text).apply()
    }

    fun listenPort(context: Context): Int =
        prefs(context).getInt(KEY_LISTEN_PORT, DEFAULT_PORT)

    fun setListenPort(context: Context, port: Int) {
        require(port in 1024..65535) { "Port out of range: $port" }
        prefs(context).edit().putInt(KEY_LISTEN_PORT, port).apply()
    }

    /**
     * Resolve the active strategy + hostlist from the persisted config.
     * For the `custom` preset, the strategy is [ZapretStrategy.PASSTHROUGH]
     * and the hostlist is whatever the user typed -- so the interceptor
     * applies no stream mutation, but only the hostlist-gated direct
     * connection. (A custom *strategy* editor is a follow-up; this slice
     * only lets the user carry over an existing zapret hostlist.)
     */
    fun resolve(context: Context): Resolved {
        val pid = presetId(context)
        return when (pid) {
            "custom" -> {
                val parsed = HostlistMatcher.parse(customHostlist(context))
                Resolved(
                    strategy = ZapretStrategy.PASSTHROUGH,
                    hostlist = parsed.matcher,
                    hostlistWarnings = parsed.warnings,
                    presetId = pid,
                )
            }
            else -> {
                val preset = StrategyPresets.byId(pid) ?: StrategyPresets.byId(DEFAULT_PRESET)!!
                Resolved(
                    strategy = preset.strategy,
                    hostlist = preset.hostlist,
                    hostlistWarnings = emptyList(),
                    presetId = preset.id,
                )
            }
        }
    }

    /** Resolved config handed to [ZapretInterceptor.start]. */
    data class Resolved(
        val strategy: ZapretStrategy,
        val hostlist: HostlistMatcher,
        val hostlistWarnings: List<String>,
        val presetId: String,
    )

    private fun prefs(context: Context) =
        PreferenceManager.getDefaultSharedPreferences(context)
}
