package com.mlmvpn.scanner.utils

/**
 * Iran-hosted GitHub raw mirrors. `raw.githubusercontent.com` is filtered inside Iran, and the
 * jsDelivr CDN is often filtered too; these two public mirrors re-host raw file content under
 * `/raw/<owner>/<repo>/<branch>/<path>`, so a phone in Iran can still pull 0xRadikal's
 * Free-v2ray-Configs and Free-Telegram-Proxy pools. They are tried *after* the direct raw URL
 * and the jsDelivr mirror, never instead of them.
 *
 * Confirmed shape (both return the file verbatim, HTTP 200):
 *   https://scorpian.ir/raw/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt
 *   https://iran-git.ir/raw/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt
 */
object IranMirrors {
    private val RAW_RE = Regex("^https://raw\\.githubusercontent\\.com/(.+)$")

    /**
     * The two Iran mirror URLs for a `raw.githubusercontent.com` URL (owner/repo/branch/path
     * carried over verbatim), or an empty list if [rawUrl] is not a raw.githubusercontent URL
     * (jsDelivr or already-mirrored URLs are left alone -- a wrong shape would 404, not help).
     */
    fun of(rawUrl: String): List<String> {
        val rest = RAW_RE.matchEntire(rawUrl)?.groupValues?.get(1) ?: return emptyList()
        return listOf(
            "https://scorpian.ir/raw/$rest",
            "https://iran-git.ir/raw/$rest",
        )
    }
}
