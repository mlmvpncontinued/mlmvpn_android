package com.mlmvpn.scanner.engines.mami

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.mlmvpn.scanner.MyVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «مامی» — the Mami (YamYam) signed-catalog engine screen.
 *
 * Material3, built like the app's other engine pages: a connect dial at the top, the status
 * line, the catalog (persistently cached -- the configs survive a restart and a dead source
 * domain), the source descriptor with the four import options the owner asked for
 * (QR code / paste / subscription / text), and the base URL, defaulting to the service's own
 * domain.
 *
 * Language follows MLMVPN's own setting (AppLocaleManager), never the system locale.
 */
private object L {
    data class S(
        val title: String, val connect: String, val connecting: String, val connected: String,
        val disconnect: String, val idle: String, val failed: String, val permDenied: String,
        val back: String, val catalog: String, val refresh: String, val noCatalog: String,
        val addConfig: String, val qr: String, val paste: String, val subscription: String,
        val text: String, val source: String, val baseUrl: String, val save: String,
        val saved: String, val fetchError: String, val sourceError: String, val updateOk: String,
        val imported: String, val importFailed: String, val subUrl: String, val fetch: String,
        val emptyClipboard: String, val pickServer: String, val status: String, val delete: String,
    )
    private val EN = S(
        title = "Mami", connect = "Connect", connecting = "Connecting…", connected = "Connected",
        disconnect = "Disconnect", idle = "Not connected", failed = "Failed",
        permDenied = "VPN permission denied", back = "Back",
        catalog = "Catalog", refresh = "Update", noCatalog = "No servers yet — update the catalog",
        addConfig = "Add config", qr = "QR code", paste = "Paste", subscription = "Subscription",
        text = "Text", source = "Source config (JSON)", baseUrl = "Server base URL", save = "Save",
        saved = "Saved", fetchError = "Catalog update failed", sourceError = "Source config invalid",
        updateOk = "Catalog updated", imported = "Imported", importFailed = "Nothing usable in it",
        subUrl = "Subscription URL", fetch = "Fetch", emptyClipboard = "Clipboard is empty",
        pickServer = "Tap a server to connect", status = "Status", delete = "Delete",
    )
    private val FA = S(
        title = "مامی", connect = "اتصال", connecting = "در حال اتصال…", connected = "متصل",
        disconnect = "قطع", idle = "قطع", failed = "ناموفق",
        permDenied = "مجوز VPN رد شد", back = "بازگشت",
        catalog = "فهرست سرورها", refresh = "به‌روزرسانی", noCatalog = "هنوز سروری نیست — فهرست را به‌روزرسانی کنید",
        addConfig = "افزودن کانفیگ", qr = "QR code", paste = "چسباندن", subscription = "اشتراک",
        text = "متن", source = "کانفیگ منبع (JSON)", baseUrl = "نشانی پایهٔ سرور", save = "ذخیره",
        saved = "ذخیره شد", fetchError = "به‌روزرسانی فهرست ناموفق بود", sourceError = "کانفیگ منبع معتبر نیست",
        updateOk = "فهرست به‌روز شد", imported = "داخل شد", importFailed = "چیز قابل‌استفاده‌ای نداشت",
        subUrl = "نشانی اشتراک", fetch = "دریافت", emptyClipboard = "کلیپ‌بورد خالی است",
        pickServer = "سرور را بزنید تا وصل شود", status = "وضعیت", delete = "حذف",
    )
    private val RU = S(
        title = "Mami", connect = "Подключить", connecting = "Подключение…", connected = "Подключено",
        disconnect = "Отключить", idle = "Нет подключения", failed = "Ошибка",
        permDenied = "Разрешение VPN отклонено", back = "Назад",
        catalog = "Каталог", refresh = "Обновить", noCatalog = "Серверов нет — обновите каталог",
        addConfig = "Добавить конфиг", qr = "QR-код", paste = "Вставить", subscription = "Подписка",
        text = "Текст", source = "Конфиг источника (JSON)", baseUrl = "Базовый URL сервера", save = "Сохранить",
        saved = "Сохранено", fetchError = "Не удалось обновить каталог", sourceError = "Конфиг источника неверен",
        updateOk = "Каталог обновлён", imported = "Импортировано", importFailed = "Ничего подходящего",
        subUrl = "URL подписки", fetch = "Получить", emptyClipboard = "Буфер обмена пуст",
        pickServer = "Нажмите сервер для подключения", status = "Состояние", delete = "Удалить",
    )
    private val ZH = S(
        title = "Mami", connect = "连接", connecting = "连接中…", connected = "已连接",
        disconnect = "断开", idle = "未连接", failed = "失败",
        permDenied = "VPN 权限被拒绝", back = "返回",
        catalog = "服务器目录", refresh = "更新", noCatalog = "还没有服务器 — 先更新目录",
        addConfig = "添加配置", qr = "二维码", paste = "粘贴", subscription = "订阅",
        text = "文本", source = "源配置（JSON）", baseUrl = "服务器基础 URL", save = "保存",
        saved = "已保存", fetchError = "目录更新失败", sourceError = "源配置无效",
        updateOk = "目录已更新", imported = "已导入", importFailed = "没有可用的内容",
        subUrl = "订阅 URL", fetch = "获取", emptyClipboard = "剪贴板为空",
        pickServer = "点击服务器连接", status = "状态", delete = "删除",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

private val MamiPurple = Color(0xFFAF52DE)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MamiScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc
    val scope = rememberCoroutineScope()

    // Initialise the catalog client's app context (for the identity + token store) once.
    LaunchedEffect(Unit) { com.mlmvpn.scanner.engines.mami.MamiCatalog.init(context) }

    var sourceJson by remember { mutableStateOf(MamiConfig.sourceJson(context)) }
    var baseUrl by remember { mutableStateOf(MamiConfig.baseUrl(context)) }
    var links by remember { mutableStateOf(MamiConfig.cachedLinks(context)) }
    var selected by remember { mutableStateOf<Int?>(null) }
    var status by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var showImport by remember { mutableStateOf(false) }
    var pendingUri by remember { mutableStateOf<String?>(null) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val activeNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = activeNode == "mami"
    val connected = isOurs && phase == MyVpnService.Phase.CONNECTED
    val connecting = isOurs && phase == MyVpnService.Phase.CONNECTING

    fun startVpn(uri: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", uri)
            putExtra("NODE_ID", "mami")
            putExtra("PROXY_MODE", com.mlmvpn.scanner.utils.NetworkSettings.proxyMode(context))
            putExtra("LOCAL_PORT", com.mlmvpn.scanner.utils.LocalPort.getString(context))
        }
        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
    }

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val uri = pendingUri
        pendingUri = null
        if (res.resultCode == android.app.Activity.RESULT_OK && uri != null) startVpn(uri)
        else status = s.permDenied
    }

    fun connect(uri: String) {
        pendingUri = uri
        val prep = VpnService.prepare(context)
        if (prep != null) runCatching { vpnPrepare.launch(prep) }
            .onFailure { status = s.permDenied }
        else { pendingUri = null; startVpn(uri) }
    }

    fun updateCatalog() {
        scope.launch {
            busy = true; status = null
            try {
                val source = withContext(Dispatchers.Default) { MamiConfig.parseSource(sourceJson) }
                MamiConfig.setBaseUrl(context, baseUrl)
                val result = MamiCatalog.fetch(baseUrl, source)
                links = result.links
                MamiConfig.cacheCatalog(context, result.links)
                selected = 0
                status = "${s.updateOk} (${result.envelope} / ${result.decryptMode}, ${result.links.size})"
            } catch (e: Throwable) {
                MamiConfig.setLastError(context, e.message)
                status = "${s.fetchError}: ${e.message?.take(120)}"
            } finally { busy = false }
        }
    }

    /** Accept either a source descriptor JSON or a batch of vless:// lines. */
    fun importText(text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) { status = s.importFailed; return }
        if (trimmed.startsWith("{") && trimmed.contains("endpoint")) {
            try {
                MamiConfig.parseSource(trimmed)
                MamiConfig.setSourceJson(context, trimmed)
                sourceJson = trimmed
                status = s.saved
                return
            } catch (e: Throwable) { status = "${s.sourceError}: ${e.message?.take(80)}"; return }
        }
        val found = MamiCatalog.extractLinks(trimmed)
        if (found.isEmpty()) { status = s.importFailed; return }
        links = (links + found).distinct()
        MamiConfig.cacheCatalog(context, links)
        if (selected == null) selected = 0
        status = "${s.imported}: ${found.size}"
    }

    val qrLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { importText(it) } ?: run { status = s.importFailed }
    }

    // No screenshots while a password-bearing source config is on screen.
    DisposableEffect(Unit) {
        val window = (context as? android.app.Activity)?.window
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE) }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(s.title, color = MaterialTheme.colorScheme.onBackground) },
                navigationIcon = { TextButton(onClick = onBack) { Text(s.back) } }
            )
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).padding(16.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // ── the connect button: the app's canonical power dial ──
            ConnectButton(connected = connected, busy = connecting || busy) {
                when {
                    connected -> {
                        val stop = Intent(context, MyVpnService::class.java).apply { action = "STOP" }
                        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, stop) }
                    }
                    else -> {
                        val uri = selected?.let { links.getOrNull(it) }
                        if (uri == null) status = s.noCatalog
                        else connect(uri)
                    }
                }
            }
            Text(
                when {
                    connected -> s.connected
                    connecting -> s.connecting
                    isOurs && phase == MyVpnService.Phase.FAILED -> s.failed
                    else -> s.idle
                },
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            status?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }

            // ── the routing chips every engine page shows (all-apps / share-LAN / smart routing) ──
            com.mlmvpn.scanner.ui.RouteChips()

            // ── catalog ──
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("${s.catalog} (${links.size})", style = MaterialTheme.typography.titleSmall)
                TextButton(onClick = { if (!busy) updateCatalog() }, enabled = !busy) {
                    Icon(Icons.Default.Refresh, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text(s.refresh)
                }
            }
            if (links.isEmpty()) {
                Text(s.noCatalog, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Text(s.pickServer, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                links.take(50).forEachIndexed { i, link ->
                    val selectedRow = selected == i
                    OutlinedCard(
                        onClick = {
                            selected = i
                            if (!connected) connect(link)
                        },
                        modifier = Modifier.fillMaxWidth(),
                        colors = if (selectedRow) CardDefaults.outlinedCardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                        else CardDefaults.outlinedCardColors(),
                    ) {
                        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = selectedRow, onClick = { selected = i })
                            Column(Modifier.padding(start = 8.dp)) {
                                Text(MamiCatalog.linkName(link), style = MaterialTheme.typography.bodyMedium)
                                Text(link.take(56) + "…", style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }

            // ── add config: the four options ──
            OutlinedButton(onClick = { showImport = true }, Modifier.fillMaxWidth()) {
                Icon(Icons.Default.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(s.addConfig)
            }

            // ── source + base URL ──
            Text(s.source, style = MaterialTheme.typography.titleSmall)
            OutlinedTextField(
                value = sourceJson,
                onValueChange = { sourceJson = it },
                modifier = Modifier.fillMaxWidth(),
                minLines = 4, maxLines = 12,
            )
            OutlinedTextField(
                value = baseUrl,
                onValueChange = { baseUrl = it },
                label = { Text(s.baseUrl) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            Button(
                onClick = {
                    try {
                        MamiConfig.setSourceJson(context, sourceJson)
                        MamiConfig.setBaseUrl(context, baseUrl)
                        status = s.saved
                    } catch (e: Throwable) { status = "${s.sourceError}: ${e.message?.take(80)}" }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(s.save) }
        }
    }

    if (showImport) {
        ImportSheet(
            onDismiss = { showImport = false },
            onQr = {
                showImport = false
                val options = ScanOptions()
                options.setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                options.setPrompt(s.title)
                runCatching { qrLauncher.launch(options) }
                    .onFailure { status = s.importFailed }
            },
            onPaste = {
                showImport = false
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val text = cm?.primaryClip?.getItemAt(0)?.text?.toString()
                if (text.isNullOrBlank()) status = s.emptyClipboard else importText(text)
            },
            onText = { text ->
                showImport = false
                importText(text)
            },
            onFetch = { url ->
                showImport = false
                scope.launch {
                    busy = true; status = null
                    try {
                        val text = withContext(Dispatchers.IO) {
                            val conn = java.net.URL(url).openConnection() as java.net.HttpURLConnection
                            conn.connectTimeout = 15000; conn.readTimeout = 20000
                            conn.inputStream.bufferedReader().use { it.readText() }
                        }
                        importText(text)
                    } catch (e: Throwable) { status = "${s.fetchError}: ${e.message?.take(80)}" }
                    finally { busy = false }
                }
            },
        )
    }
}

/** The app's canonical power connect dial: 132dp circle, PowerSettingsNew icon, Ios ring. */
@Composable
private fun ConnectButton(connected: Boolean, busy: Boolean, onClick: () -> Unit) {
    val ring = when {
        connected -> MaterialTheme.colorScheme.primary
        busy -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.outline
    }
    val label = if (connected || busy) L.loc.disconnect else L.loc.connect
    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Box(
            modifier = Modifier
                .size(132.dp)
                .clip(CircleShape)
                .background(ring.copy(alpha = 0.18f))
                .border(3.dp, ring, CircleShape)
                .semantics { contentDescription = label }
                .clickable(role = Role.Button, onClick = onClick),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Default.PowerSettingsNew, contentDescription = null, tint = ring, modifier = Modifier.size(44.dp))
                Spacer(Modifier.height(4.dp))
                Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

/** The add-config sheet: QR code / paste / subscription / text. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ImportSheet(
    onDismiss: () -> Unit,
    onQr: () -> Unit,
    onPaste: () -> Unit,
    onText: (String) -> Unit,
    onFetch: (String) -> Unit,
) {
    val s = L.loc
    var url by remember { mutableStateOf("") }
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(s.addConfig) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onQr, Modifier.weight(1f)) {
                        Icon(Icons.Default.QrCodeScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(4.dp)); Text(s.qr)
                    }
                    OutlinedButton(onClick = onPaste, Modifier.weight(1f)) {
                        Icon(Icons.Default.ContentPaste, null, Modifier.size(18.dp)); Spacer(Modifier.width(4.dp)); Text(s.paste)
                    }
                }
                OutlinedTextField(
                    value = url, onValueChange = { url = it },
                    label = { Text(s.subUrl) },
                    modifier = Modifier.fillMaxWidth(), singleLine = true,
                    trailingIcon = {
                        IconButton(onClick = { if (url.isNotBlank()) onFetch(url.trim()) }) {
                            Icon(Icons.Default.Link, null)
                        }
                    },
                )
                OutlinedTextField(
                    value = text, onValueChange = { text = it },
                    label = { Text(s.text) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 3, maxLines = 8,
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = text.isNotBlank(),
                onClick = { onText(text) },
            ) { Text(s.save) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(s.back) } },
    )
}
