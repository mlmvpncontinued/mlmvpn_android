package com.mlmvpn.scanner.engines.radikal

import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mlmvpn.scanner.MyVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «رادیکال» — 0xRadikal's public pools, as a screen of their own.
 *
 * Two lists, both auto-updated every ~15 minutes upstream and both verified upstream with a
 * real request (three rounds) before anything is published:
 *
 *   - VPN configs (VLESS/VMess/Trojan/SS) from Free-v2ray-Configs -- fetched from
 *     raw.githubusercontent.com with the jsDelivr mirror as fallback, connected through the
 *     app's own Xray core, exactly like any other NODE_URI config source.
 *   - Telegram MTProto proxies from Free-Telegram-Proxy -- these carry Telegram traffic only
 *     (an MTProto proxy is not a general tunnel and cannot be: the protocol relays Telegram
 *     DC frames, not arbitrary TCP), so they are listed with an "open in Telegram" tap.
 */
private object L {
    data class S(
        val title: String, val back: String, val vpnTab: String, val tgTab: String,
        val refresh: String, val connect: String, val disconnect: String, val connecting: String,
        val connected: String, val idle: String, val failed: String, val permDenied: String,
        val empty: String, val error: String, val openInTelegram: String, val pickServer: String,
        val source: String, val updated: String,
    )
    private val EN = S(
        title = "Radikal", back = "Back", vpnTab = "VPN configs", tgTab = "Telegram proxies",
        refresh = "Update", connect = "Connect", disconnect = "Disconnect", connecting = "Connecting…",
        connected = "Connected", idle = "Not connected", failed = "Failed", permDenied = "VPN permission denied",
        empty = "Nothing yet — press Update", error = "Update failed",
        openInTelegram = "Open in Telegram", pickServer = "Tap a server to connect",
        source = "0xRadikal/Free-v2ray-Configs · verified pool", updated = "Updated",
    )
    private val FA = S(
        title = "رادیکال", back = "بازگشت", vpnTab = "کانفیگ‌های VPN", tgTab = "پروکسی تلگرام",
        refresh = "به‌روزرسانی", connect = "اتصال", disconnect = "قطع", connecting = "در حال اتصال…",
        connected = "متصل", idle = "قطع", failed = "ناموفق", permDenied = "مجوز VPN رد شد",
        empty = "هنوز چیزی نیست — به‌روزرسانی را بزنید", error = "به‌روزرسانی ناموفق بود",
        openInTelegram = "بازکردن در تلگرام", pickServer = "سرور را بزنید تا وصل شود",
        source = "0xRadikal/Free-v2ray-Configs · فهرست تأییدشده", updated = "به‌روز شد",
    )
    private val RU = S(
        title = "Radikal", back = "Назад", vpnTab = "VPN-конфиги", tgTab = "Telegram-прокси",
        refresh = "Обновить", connect = "Подключить", disconnect = "Отключить", connecting = "Подключение…",
        connected = "Подключено", idle = "Нет подключения", failed = "Ошибка", permDenied = "Разрешение VPN отклонено",
        empty = "Пока ничего — нажмите «Обновить»", error = "Не удалось обновить",
        openInTelegram = "Открыть в Telegram", pickServer = "Нажмите сервер для подключения",
        source = "0xRadikal/Free-v2ray-Configs · verified", updated = "Обновлено",
    )
    private val ZH = S(
        title = "Radikal", back = "返回", vpnTab = "VPN 配置", tgTab = "Telegram 代理",
        refresh = "更新", connect = "连接", disconnect = "断开", connecting = "连接中…",
        connected = "已连接", idle = "未连接", failed = "失败", permDenied = "VPN 权限被拒绝",
        empty = "还没有内容 — 点更新", error = "更新失败",
        openInTelegram = "在 Telegram 中打开", pickServer = "点击服务器连接",
        source = "0xRadikal/Free-v2ray-Configs · verified", updated = "已更新",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

private const val VPN_URL = "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt"
private const val VPN_MIRROR = "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt"
private const val TG_URL = "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/top100.txt"
private const val TG_MIRROR = "https://cdn.jsdelivr.net/gh/0xRadikal/Free-Telegram-Proxy@main/top100.txt"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RadikalScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc
    val scope = rememberCoroutineScope()

    var tab by remember { mutableStateOf(0) }
    var vpnLinks by remember { mutableStateOf(emptyList<String>()) }
    var tgLinks by remember { mutableStateOf(emptyList<String>()) }
    var selected by remember { mutableStateOf<Int?>(null) }
    var status by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val activeNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = activeNode == "radikal"
    val connected = isOurs && phase == MyVpnService.Phase.CONNECTED
    val connecting = isOurs && phase == MyVpnService.Phase.CONNECTING

    var pendingUri by remember { mutableStateOf<String?>(null) }
    fun startVpn(uri: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", uri)
            putExtra("NODE_ID", "radikal")
            putExtra("PROXY_MODE", com.mlmvpn.scanner.utils.NetworkSettings.proxyMode(context))
            putExtra("LOCAL_PORT", com.mlmvpn.scanner.utils.LocalPort.getString(context))
        }
        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
    }
    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val uri = pendingUri; pendingUri = null
        if (res.resultCode == android.app.Activity.RESULT_OK && uri != null) startVpn(uri)
        else status = s.permDenied
    }
    fun connect(uri: String) {
        pendingUri = uri
        val prep = VpnService.prepare(context)
        if (prep != null) runCatching { vpnPrepare.launch(prep) }.onFailure { status = s.permDenied }
        else { pendingUri = null; startVpn(uri) }
    }

    suspend fun fetchText(url: String, mirror: String): String = withContext(Dispatchers.IO) {
        for (target in listOf(url, mirror)) {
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
                if (tab == 0) {
                    val text = fetchText(VPN_URL, VPN_MIRROR)
                    vpnLinks = com.mlmvpn.scanner.engines.mami.MamiCatalog.extractLinks(text)
                    if (selected == null) selected = 0
                    status = "${s.updated}: ${vpnLinks.size}"
                } else {
                    val text = fetchText(TG_URL, TG_MIRROR)
                    tgLinks = text.lines().map { it.trim() }
                        .filter { it.startsWith("tg://") || it.startsWith("https://t.me/") }
                        .distinct()
                    status = "${s.updated}: ${tgLinks.size}"
                }
            } catch (e: Exception) { status = "${s.error}: ${e.message?.take(60)}" }
            finally { busy = false }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(s.title) },
                navigationIcon = { TextButton(onClick = onBack) { Text(s.back) } }
            )
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).padding(16.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text(s.vpnTab) })
                Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text(s.tgTab) })
            }

            if (tab == 0) {
                // ── VPN configs ──
                val dialColor = when {
                    connected -> MaterialTheme.colorScheme.primary
                    connecting -> MaterialTheme.colorScheme.tertiary
                    isOurs && phase == MyVpnService.Phase.FAILED -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.outline
                }
                Text(
                    when {
                        connected -> s.connected; connecting -> s.connecting
                        isOurs && phase == MyVpnService.Phase.FAILED -> s.failed; else -> s.idle
                    },
                    style = MaterialTheme.typography.titleMedium, color = dialColor,
                )
                if (!connected) {
                    Button(
                        onClick = {
                            val uri = selected?.let { vpnLinks.getOrNull(it) }
                            if (uri == null) status = s.empty else connect(uri)
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !connecting,
                    ) { Text(if (connecting) s.connecting else s.connect) }
                } else {
                    Button(
                        onClick = {
                            val stop = Intent(context, MyVpnService::class.java).apply { action = "STOP" }
                            runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, stop) }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    ) { Text(s.disconnect) }
                }
                status?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("${s.vpnTab} (${vpnLinks.size})", style = MaterialTheme.typography.titleSmall)
                    TextButton(onClick = { if (!busy) update() }, enabled = !busy) {
                        Icon(Icons.Default.Refresh, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text(s.refresh)
                    }
                }
                Text(s.source, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (vpnLinks.isEmpty()) {
                    Text(s.empty, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    Text(s.pickServer, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    vpnLinks.take(100).forEachIndexed { i, link ->
                        val sel = selected == i
                        OutlinedCard(
                            onClick = { selected = i; if (!connected) connect(link) },
                            modifier = Modifier.fillMaxWidth(),
                            colors = if (sel) CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                            else CardDefaults.outlinedCardColors(),
                        ) {
                            Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                RadioButton(selected = sel, onClick = { selected = i })
                                Column(Modifier.padding(start = 8.dp)) {
                                    Text(com.mlmvpn.scanner.engines.mami.MamiCatalog.linkName(link), style = MaterialTheme.typography.bodyMedium)
                                }
                            }
                        }
                    }
                }
            } else {
                // ── Telegram MTProto proxies: carry Telegram traffic only, by design ──
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("${s.tgTab} (${tgLinks.size})", style = MaterialTheme.typography.titleSmall)
                    TextButton(onClick = { if (!busy) update() }, enabled = !busy) {
                        Icon(Icons.Default.Refresh, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text(s.refresh)
                    }
                }
                status?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (tgLinks.isEmpty()) {
                    Text(s.empty, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                tgLinks.take(100).forEach { link ->
                    OutlinedCard(Modifier.fillMaxWidth()) {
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
}
