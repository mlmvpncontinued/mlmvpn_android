package com.mlmvpn.scanner.engines.mami

import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit
import java.util.regex.Pattern

/**
 * Mami host discovery -- the dead-drops. The service's own domain (yamyamvpn.top) is dead; the
 * live API host is published in two public Lorem-ipsum documents (a Google Doc and a GitHub raw
 * file), parsed by LINE_RE: the host sits after "volutpat." and a token after "commodo consequat."
 * Ported from the jadx'd MamiDeadDrop SOURCES + LINE_RE.
 */
object MamiDeadDrop {
    private val SOURCES = listOf(
        "https://docs.google.com/document/d/1jqH4YHTkBy-6m6Mdmw8LqQHESgLjOdlJv7XoXxgZuvI/export?format=txt",
        "https://raw.githubusercontent.com/YamYamVPN/refactored-barnacle/refs/heads/main/LOREM",
    )
    // host (group 1) after "volutpat.", token (group 2) after "commodo consequat."
    private val LINE_RE = Pattern.compile(
        "volutpat\\.[ \\t\\n\\u000B\\u000C\\r]+([A-Za-z0-9.-]{1,200})[ \\t\\n\\u000B\\u000C\\r]+Ut wisi enim" +
        "(?![A-Za-z0-9_])[^\\n\\r\\u2028\\u2029]*(?<![A-Za-z0-9_])commodo consequat\\.[ \\t\\n\\u000B\\u000C\\r]+\\.?([A-Za-z]{2,24})\\z"
    )
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(20, TimeUnit.SECONDS).build()

    /** The live API host from the dead-drops, or null if none reachable. */
    fun resolve(): String? {
        for (src in SOURCES) {
            try {
                val body = client.newCall(Request.Builder().url(src).get().build()).execute().use { res ->
                    if (res.isSuccessful) res.body?.string() else null
                } ?: continue
                val m = LINE_RE.matcher(body)
                if (m.find()) return m.group(1)
            } catch (_: Exception) {}
        }
        return null
    }
}
