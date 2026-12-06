package com.mlmvpn.scanner.engines.radikal

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «پروکسی رایگان» (Free proxy) — 0xRadikal's Free-Telegram-Proxy pool.
 *
 * The V2Ray-config half of 0xRadikal's output already lives in the Free Config tab
 * (engines/freeconfig/FreeConfigEngine, the same index.json source the free-config
 * wizard uses), so this screen keeps only the Telegram MTProto list: each row is a
 * `tg://proxy` / `https://t.me/proxy` deep link that Telegram itself turns on. An
 * MTProto proxy relays Telegram datacenter frames only -- it is not a general tunnel
 * and cannot be -- so it is handed off rather than connected as a device VPN.
 */
private object L {
    data class S(
        val title: String, val back: String, val refresh: String,
        val empty: String, val error: String, val openInTelegram: String,
        val source: String, val updated: String, val count: String,
    )
    private val EN = S(
        title = "Free proxy", back = "Back", refresh = "Update",
        empty = "Nothing yet — press Update", error = "Update failed",
        openInTelegram = "Open in Telegram",
        source = "0xRadikal/Free-Telegram-Proxy · verified pool", updated = "Updated",
        count = "proxies",
    )
    private val FA = S(
        title = "پروکسی رایگان", back = "بازگشت", refresh = "به‌روزرسانی",
        empty = "هنوز چیزی نیست — به‌روزرسانی را بزنید", error = "به‌روزرسانی ناموفق بود",
        openInTelegram = "بازکردن در تلگرام",
        source = "0xRadikal/Free-Telegram-Proxy · فهرست تأییدشده", updated = "به‌روز شد",
        count = "پروکسی",
    )
    private val RU = S(
        title = "Бесплатный прокси", back = "Назад", refresh = "Обновить",
        empty = "Пока ничего — нажмите «Обновить»", error = "Не удалось обновить",
        openInTelegram = "Открыть в Telegram",
        source = "0xRadikal/Free-Telegram-Proxy · verified", updated = "Обновлено",
        count = "прокси",
    )
    private val ZH = S(
        title = "免费代理", back = "返回", refresh = "更新",
        empty = "还没有内容 — 点更新", error = "更新失败",
        openInTelegram = "在 Telegram 中打开",
        source = "0xRadikal/Free-Telegram-Proxy · verified", updated = "已更新",
        count = "个代理",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

private const val TG_URL = "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt"
private const val TG_MIRROR = "https://cdn.jsdelivr.net/gh/0xRadikal/Free-Telegram-Proxy@main/top100.txt"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RadikalScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc
    val scope = rememberCoroutineScope()

    var tgLinks by remember { mutableStateOf(emptyList<String>()) }
    var status by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    suspend fun fetchText(url: String, mirror: String): String = withContext(Dispatchers.IO) {
        for (target in listOf(url, mirror) + com.mlmvpn.scanner.utils.IranMirrors.of(url)) {
            try {
                val conn = java.net.URL(target).openConnection() as java.net.HttpURLConnection
                conn.connectTimeout = 15000; conn.readTimeout = 20000
                if (conn.responseCode == 200) return@withContext conn.inputStream.bufferedReader().use { it.readText() }
            } catch (_: Exception) { /* mirror next */ }
        }
        throw Exception("HTTP fetch failed")
    }

    fun update() {
        scope.launch {
            busy = true; status = null
            try {
                val text = fetchText(TG_URL, TG_MIRROR)
                tgLinks = text.lines().map { it.trim() }
                    .filter { it.startsWith("tg://") || it.startsWith("https://t.me/") }
                    .distinct()
                status = "${s.updated}: ${tgLinks.size} ${s.count}"
            } catch (e: Exception) { status = "${s.error}: ${e.message?.take(60)}" }
            finally { busy = false }
        }
    }

    LaunchedEffect(Unit) { update() }

    Scaffold(
        containerColor = com.mlmvpn.scanner.ui.settings.Ios.Background,
        topBar = {
            TopAppBar(
                title = { Text(s.title, color = com.mlmvpn.scanner.ui.settings.Ios.Label) },
                navigationIcon = { TextButton(onClick = onBack) { Text(s.back) } }
            )
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).padding(16.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("${s.title} (${tgLinks.size})", style = MaterialTheme.typography.titleSmall)
                TextButton(onClick = { if (!busy) update() }, enabled = !busy) {
                    Icon(Icons.Default.Refresh, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text(s.refresh)
                }
            }
            Text(s.source, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            status?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            if (tgLinks.isEmpty()) {
                Text(s.empty, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            tgLinks.take(100).forEach { link ->
                Card(
                    Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = com.mlmvpn.scanner.ui.settings.Ios.Card),
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            link.removePrefix("tg://proxy?").removePrefix("tg://webproxy?")
                                .removePrefix("https://t.me/proxy?").removePrefix("https://t.me/webproxy?")
                                .substringBefore('&').take(48),
                            style = MaterialTheme.typography.bodyMedium,
                            color = com.mlmvpn.scanner.ui.settings.Ios.Label,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = {
                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(link))) }
                        }) {
                            Icon(Icons.Default.OpenInNew, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text(s.openInTelegram)
                        }
                    }
                }
            }
        }
    }
}
