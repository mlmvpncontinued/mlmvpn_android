package com.mlmvpn.scanner.engines.zapret

/**
 * Named DPI-evasion presets, ported from zapret2's
 * `install_binpkg`/`create_ipset` defaults and the community-maintained
 * strategy tables for the sites that are most commonly DPI-blocked.
 *
 * Each preset is a triple of:
 *   - [ZapretStrategy] : how to mutate the stream
 *   - [HostlistMatcher]: which destinations to apply it to
 *   - description      : what the user is picking
 *
 * These are best-effort ports of zapret2's defaults. zapret2 itself
 * stresses that the right strategy depends on the user's specific DPI --
 * `blockcheck` iterates from low to high invasiveness and picks the first
 * that works. We expose `auto` for that, but real auto-discovery is a
 * follow-up (it requires a probe loop and is not part of this branch).
 */
object StrategyPresets {

    data class Preset(
        val id: String,
        val label: String,
        val description: String,
        val strategy: ZapretStrategy,
        val hostlist: HostlistMatcher,
    )

    /**
     * All built-in presets, in the order they should be offered in the UI.
     * `passthrough` is always first as the "off" baseline; `auto` is last.
     */
    val all: List<Preset> = listOf(
        Preset(
            id = "passthrough",
            label = "Off (direct connection)",
            description = "No DPI evasion. Use when the destination is not filtered.",
            strategy = ZapretStrategy.PASSTHROUGH,
            hostlist = HostlistMatcher.Builder().build(),
        ),
        Preset(
            id = "youtube",
            label = "YouTube",
            description = "Split the TLS ClientHello at the SNI marker + MSS clamp to 1..1. " +
                "Beats the QUIC-block + ClientHello-SNI fingerprint that started ~Q3 2024.",
            strategy = ZapretStrategy(
                id = "youtube-chsni-mss",
                label = "YouTube: ClientHello SNI split + MSS=1",
                splitClientHelloAtSni = true,
                mssClamp = 1,
                autoFirstWave = true,
            ),
            hostlist = HostlistMatcher.Builder()
                .addExact("youtube.com")
                .addExact("www.youtube.com")
                .addExact("m.youtube.com")
                .addExact("music.youtube.com")
                .addExact("youtu.be")
                .addWildcard("googlevideo.com")
                .addWildcard("ytimg.com")
                .addWildcard("ggpht.com")
                .addExact("googleapis.com")
                .addExact("yt4.ggpht.com")
                .addRegex("""^.*\.googlevideo\.com$""")
                .build(),
        ),
        Preset(
            id = "discord",
            label = "Discord",
            description = "HTTP request split at offset 3 + hostspell. " +
                "Beats the SNI-based Discord voice/media block.",
            strategy = ZapretStrategy(
                id = "discord-split3-hostspell",
                label = "Discord: split-pos=3 + hostspell",
                splitPositions = listOf(3),
                hostspell = "host",
                autoFirstWave = true,
            ),
            hostlist = HostlistMatcher.Builder()
                .addExact("discord.com")
                .addExact("discordapp.com")
                .addExact("discord.gg")
                .addExact("discord.media")
                .addWildcard("discordapp.net")
                .addWildcard("discordapp.com")
                .addWildcard("discord.com")
                .build(),
        ),
        Preset(
            id = "chatgpt",
            label = "ChatGPT / OpenAI",
            description = "ClientHello SNI split only. OpenAI's edge is SNI-keyed; " +
                "MSS clamp breaks streaming.",
            strategy = ZapretStrategy(
                id = "openai-chsni",
                label = "ChatGPT: ClientHello SNI split",
                splitClientHelloAtSni = true,
                autoFirstWave = true,
            ),
            hostlist = HostlistMatcher.Builder()
                .addExact("openai.com")
                .addExact("chat.openai.com")
                .addExact("chatgpt.com")
                .addExact("ab.chatgpt.com")
                .addExact("ios.chat.openai.com")
                .addWildcard("oaistatic.com")
                .addWildcard("oaiusercontent.com")
                .build(),
        ),
        Preset(
            id = "instagram",
            label = "Instagram / Meta",
            description = "HTTP request split at offset 5 + hostspell. " +
                "Meta's CDN edge is HTTP-aware (not SNI).",
            strategy = ZapretStrategy(
                id = "meta-split5-hostspell",
                label = "Meta: split-pos=5 + hostspell",
                splitPositions = listOf(5),
                hostspell = "host",
            ),
            hostlist = HostlistMatcher.Builder()
                .addExact("instagram.com")
                .addExact("www.instagram.com")
                .addWildcard("cdninstagram.com")
                .addWildcard("fbcdn.net")
                .addExact("facebook.com")
                .addExact("www.facebook.com")
                .addWildcard("whatsapp.net")
                .addWildcard("whatsapp.com")
                .build(),
        ),
        Preset(
            id = "auto",
            label = "Auto (try the first-wave strategies in order)",
            description = "Iterates the strategies marked [ZapretStrategy.autoFirstWave] " +
                "until one carries real data. Equivalent to zapret2's `--mode=blockcheck`. " +
                "Full blockcheck-style probing is a follow-up; for now this is a round-robin " +
                "over the first-wave presets' hostlists.",
            strategy = ZapretStrategy(
                id = "auto",
                label = "Auto",
                splitClientHelloAtSni = true,
                splitPositions = listOf(3),
                hostspell = "host",
                mssClamp = 1,
                autoFirstWave = true,
            ),
            hostlist = HostlistMatcher.Builder().build(), // matches everything
        ),
    )

    /** Find a preset by id, or null. */
    fun byId(id: String): Preset? = all.firstOrNull { it.id == id }

    /** IDs only, for serialising into a preference. */
    val ids: List<String> get() = all.map { it.id }
}
