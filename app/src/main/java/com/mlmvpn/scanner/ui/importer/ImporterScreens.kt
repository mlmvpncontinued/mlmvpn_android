package com.mlmvpn.scanner.ui.importer

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.importer.DecryptorRegistry
import com.mlmvpn.scanner.importer.ImportRequest

/**
 * Generic config-import screen for the six proprietary formats the app's
 * DecryptorRegistry knows: HTTP Custom (.hc), TLS Tunnel (.tls), HA Tunnel (.hat),
 * SocksIP (.sip), NetMod (.nm), DarkTunnel (.dark).
 *
 * Each gets a home-screen tile; tapping it opens this screen with the matching
 * [formatId]. The user pastes the config text (or picks a file), taps the power
 * dial, and the screen decrypts the config, extracts the first V2Ray/Xray share
 * link, and starts MyVpnService with NODE_URI so the Xray core connects.
 *
 * Material3 like the other engine screens: 132dp power dial at top, RouteChips
 * below, four-language strings (en/fa/ru/zh).
 */

private data class ImportFormat(
    val id: String,
    val ext: String,
    val titleEn: String,
)
private val FORMATS = listOf(
    ImportFormat("httpcustom", ".hc",   "HTTP Custom"),
    ImportFormat("tlstunnel",  ".tls",  "TLS Tunnel"),
    ImportFormat("hatunnel",   ".hat",  "HA Tunnel Plus"),
    ImportFormat("socksip",    ".sip",  "SocksIP"),
    ImportFormat("netmod",     ".nm",   "NetMod"),
    ImportFormat("darktunnel", ".dark", "DarkTunnel"),
)
private fun formatOf(id: String): ImportFormat? = FORMATS.firstOrNull { it.id == id }

private data class L(
    val paste: String, val pickFile: String, val connect: String,
    val connecting: String, val connected: String, val disconnected: String,
    val empty: String, val noLinks: String, val decryptError: String,
    val pasteHint: String, val back: String,
)
private val LANGS = mapOf(
    "en" to L("Paste config", "Pick file", "Connect", "Connecting…", "Connected",
        "Disconnected", "Paste a config or pick a file first",
        "No share links found in the decrypted config",
        "Decrypt failed: ", "Paste your %s config here…", "Back"),
    "fa" to L("چسباندن کانفیگ", "انتخاب فایل", "اتصال", "در حال اتصال…", "متصل",
        "قطع شده", "ابتدا یک کانفیگ چسباندن یا فایلی انتخاب کنید",
        "هیچ لینک اشتراکی در کانفیگ رمزگشایی شده یافت نشد",
        "رمزگشایی ناموفق: ", "کانفیگ %s را اینجا چسباندن کنید…", "بازگشت"),
    "ru" to L("Вставить конфиг", "Выбрать файл", "Подключить", "Подключение…", "Подключено",
        "Отключено", "Сначала вставьте конфиг или выберите файл",
        "В расшифрованном конфиге не найдено ссылок",
        "Ошибка расшифровки: ", "Вставьте конфиг %s здесь…", "Назад"),
    "zh" to L("粘贴配置", "选择文件", "连接", "连接中…", "已连接",
        "未连接", "请先粘贴配置或选择文件",
        "解密后的配置中未找到分享链接",
        "解密失败：", "在此粘贴您的 %s 配置…", "返回"),
)
private fun localeTag(): String {
    val sys = java.util.Locale.getDefault().language
    return if (sys in LANGS) sys else "en"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImporterTileScreen(formatId: String, onBack: () -> Unit) {
    val fmt = formatOf(formatId) ?: run { onBack(); return }
    val ctx = LocalContext.current
    val L = LANGS[localeTag()]!!

    var rawText by remember { mutableStateOf("") }
    var status by remember { mutableStateOf(L.disconnected) }
    var error by remember { mutableStateOf<String?>(null) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val isRunning by MyVpnService.isRunningFlow.collectAsState()
    val connected = isRunning && phase == MyVpnService.Phase.CONNECTED
    val connecting = isRunning && phase == MyVpnService.Phase.CONNECTING

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == android.app.Activity.RESULT_OK) {
            doConnect(ctx, fmt, rawText) { ok, msg ->
                status = if (ok) L.connecting else L.disconnected
                error = msg
            }
        }
    }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) {
            try {
                val text = ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: ""
                if (text.isNotEmpty()) {
                    rawText = text
                    error = null
                }
            } catch (e: Exception) {
                error = "Read failed: ${e.message}"
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(fmt.titleEn, fontWeight = FontWeight.Bold) },
                navigationIcon = { TextButton(onClick = onBack) { Text(L.back) } },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            val dialColor = when {
                connected -> MaterialTheme.colorScheme.primary
                connecting -> MaterialTheme.colorScheme.tertiary
                else -> MaterialTheme.colorScheme.outline
            }
            Box(
                modifier = Modifier
                    .size(132.dp)
                    .clip(CircleShape)
                    .background(dialColor.copy(alpha = if (connected || connecting) 0.15f else 0.05f))
                    .border(3.dp, dialColor, CircleShape)
                    .clickable {
                        if (connected) {
                            ctx.stopService(Intent(ctx, MyVpnService::class.java))
                            status = L.disconnected
                        } else if (rawText.isNotBlank()) {
                            error = null
                            val prepare = android.net.VpnService.prepare(ctx)
                            if (prepare != null) vpnPrepare.launch(prepare)
                            else doConnect(ctx, fmt, rawText) { ok, msg ->
                                status = if (ok) L.connecting else L.disconnected
                                error = msg
                            }
                        } else {
                            error = L.empty
                        }
                    },
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Default.PowerSettingsNew, contentDescription = L.connect, tint = dialColor, modifier = Modifier.size(56.dp))
            }
            Spacer(Modifier.height(8.dp))
            Text(
                if (connected) L.connected else if (connecting) L.connecting else status,
                style = MaterialTheme.typography.bodyMedium,
                color = if (error != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            error?.let {
                Spacer(Modifier.height(4.dp))
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = rawText,
                onValueChange = { rawText = it; error = null },
                label = { Text(L.paste) },
                placeholder = { Text(L.pasteHint.format(fmt.titleEn)) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 240.dp),
                textStyle = LocalTextStyle.current.copy(fontSize = 12.sp, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace),
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { filePicker.launch("*/*") }, modifier = Modifier.fillMaxWidth()) { Text(L.pickFile) }
            Spacer(Modifier.height(16.dp))
            com.mlmvpn.scanner.ui.RouteChips()
        }
    }
}

private fun doConnect(
    ctx: android.content.Context,
    fmt: ImportFormat,
    rawText: String,
    onResult: (ok: Boolean, error: String?) -> Unit,
) {
    try {
        val fileName = "import${fmt.ext}"
        val (proto, payload) = DecryptorRegistry.splitContent(rawText.trim())
        val decryptor = DecryptorRegistry.find(fileName, proto) ?: run {
            onResult(false, "No decryptor matched for ${fmt.ext}")
            return
        }
        val req = ImportRequest(fileName = fileName, data = rawText.toByteArray(), proto = proto, payload = payload)
        val result = decryptor.decrypt(req)
        if (result.blockedReason != null) { onResult(false, result.blockedReason); return }
        val links = result.links.ifEmpty {
            result.text.lines()
                .filter { it.startsWith("vless://") || it.startsWith("vmess://") ||
                          it.startsWith("trojan://") || it.startsWith("ss://") }
        }
        if (links.isEmpty()) { onResult(false, "No share links found"); return }
        val intent = Intent(ctx, MyVpnService::class.java).apply {
            putExtra("NODE_URI", links.first())
        }
        ctx.startService(intent)
        onResult(true, null)
    } catch (e: Exception) {
        onResult(false, "Decrypt failed: ${e.message}")
    }
}
