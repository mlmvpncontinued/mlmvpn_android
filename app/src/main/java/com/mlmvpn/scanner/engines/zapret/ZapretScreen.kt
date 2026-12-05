package com.mlmvpn.scanner.engines.zapret

import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mlmvpn.scanner.MyVpnService

/**
 * Zapret DPI-evasion engine settings screen.
 *
 * Mirrors SlipNetScreen's pattern: a preset picker + optional custom hostlist,
 * a connect/disconnect button that hands off to MyVpnService via the
 * ZAPRET_CONFIG intent extra. The service resolves ZapretConfig from
 * preferences and starts ZapretInterceptor + the Tun2SocksManager bridge.
 *
 * Four-language UI strings (en/fa/ru/zh), picked by the system locale.
 */
private object L {
    data class S(
        val title: String, val preset: String, val customHostlist: String,
        val customHint: String, val connect: String, val disconnect: String,
        val connecting: String, val connected: String, val idle: String,
        val failed: String, val permDenied: String, val back: String,
        val listenPort: String, val strategy: String, val hostlist: String,
        val warnings: String,
    )
    private val EN = S(
        title = "Zapret DPI Bypass", preset = "Strategy preset",
        customHostlist = "Custom hostlist (used only with 'custom' preset)",
        customHint = "example.com\n*.googlevideo.com\n/^regex$/",
        connect = "Connect", disconnect = "Disconnect", connecting = "Connecting…",
        connected = "Connected", idle = "Not connected", failed = "Failed",
        permDenied = "VPN permission denied", back = "Back",
        listenPort = "SOCKS5 port", strategy = "Strategy", hostlist = "Hostlist",
        warnings = "Warnings",
    )
    private val FA = S(
        title = "دور زدن DPI Zapret", preset = "پیش‌تنظیم استراتژی",
        customHostlist = "فهرست میزبان سفارشی (فقط با پیش‌تنظیم 'سفارشی')",
        customHint = "example.com\n*.googlevideo.com\n/^regex$/",
        connect = "اتصال", disconnect = "قطع", connecting = "در حال اتصال…",
        connected = "متصل", idle = "قطع", failed = "ناموفق",
        permDenied = "مجوز VPN رد شد", back = "بازگشت",
        listenPort = "پورت SOCKS5", strategy = "استراتژی", hostlist = "فهرست میزبان",
        warnings = "هشدارها",
    )
    private val RU = S(
        title = "Обход DPI Zapret", preset = "Пресет стратегии",
        customHostlist = "Свой хостлист (только с пресетом 'custom')",
        customHint = "example.com\n*.googlevideo.com\n/^regex$/",
        connect = "Подключить", disconnect = "Отключить", connecting = "Подключение…",
        connected = "Подключено", idle = "Нет подключения", failed = "Ошибка",
        permDenied = "Разрешение VPN отклонено", back = "Назад",
        listenPort = "Порт SOCKS5", strategy = "Стратегия", hostlist = "Хостлист",
        warnings = "Предупреждения",
    )
    private val ZH = S(
        title = "Zapret DPI 绕过", preset = "策略预设",
        customHostlist = "自定义主机列表（仅限 'custom' 预设）",
        customHint = "example.com\n*.googlevideo.com\n/^regex$/",
        connect = "连接", disconnect = "断开", connecting = "连接中…",
        connected = "已连接", idle = "未连接", failed = "失败",
        permDenied = "VPN 权限被拒绝", back = "返回",
        listenPort = "SOCKS5 端口", strategy = "策略", hostlist = "主机列表",
        warnings = "警告",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    // The app's language setting, not the system locale (see SlipNetScreen).
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ZapretScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc

    // Load current prefs
    var presetId by remember { mutableStateOf(ZapretConfig.presetId(context)) }
    var customHostlist by remember { mutableStateOf(ZapretConfig.customHostlist(context)) }
    var listenPort by remember { mutableStateOf(ZapretConfig.listenPort(context).toString()) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val activeNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = activeNode == "zapret"
    val running = isOurs && (phase == MyVpnService.Phase.CONNECTED || phase == MyVpnService.Phase.CONNECTING)

    val presets = StrategyPresets.all
    val selectedPreset = StrategyPresets.byId(presetId) ?: presets.first()
    val resolved = remember(presetId, customHostlist) { ZapretConfig.resolve(context) }

    fun startVpn() {
        // Persist current edits before starting.
        ZapretConfig.setPresetId(context, presetId)
        ZapretConfig.setCustomHostlist(context, customHostlist)
        listenPort.toIntOrNull()?.let { ZapretConfig.setListenPort(context, it) }
        ZapretConfig.setEnabled(context, true)
        val intent = Intent(context, MyVpnService::class.java).apply { putExtra("ZAPRET_CONFIG", "1") }
        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
    }

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == android.app.Activity.RESULT_OK) startVpn()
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Status
            val statusText = when {
                isOurs && phase == MyVpnService.Phase.CONNECTED -> s.connected
                isOurs && phase == MyVpnService.Phase.CONNECTING -> s.connecting
                isOurs && phase == MyVpnService.Phase.FAILED -> s.failed
                else -> s.idle
            }
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp).fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(statusText, style = MaterialTheme.typography.titleSmall)
                    // Spinner only while CONNECTING -- a CONNECTED state must not keep
                    // spinning (the "connected but a circle is scrolling" report).
                    if (isOurs && phase == MyVpnService.Phase.CONNECTING) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    }
                }
            }

            // Preset picker
            Text(s.preset, style = MaterialTheme.typography.titleSmall)
            presets.forEach { p ->
                Row(
                    Modifier.fillMaxWidth().selectable(
                        selected = p.id == presetId,
                        onClick = { presetId = p.id }
                    ).padding(vertical = 4.dp),
                    verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                ) {
                    RadioButton(selected = p.id == presetId, onClick = { presetId = p.id })
                    Column(Modifier.weight(1f).padding(start = 8.dp)) {
                        Text(p.label, style = MaterialTheme.typography.bodyMedium)
                        Text(p.description, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            // Listen port
            OutlinedTextField(
                value = listenPort,
                onValueChange = { listenPort = it.filter { c -> c.isDigit() }.take(5) },
                label = { Text(s.listenPort) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )

            // Custom hostlist (only shown when preset is "custom")
            if (presetId == "custom") {
                Text(s.customHostlist, style = MaterialTheme.typography.titleSmall)
                OutlinedTextField(
                    value = customHostlist,
                    onValueChange = { customHostlist = it },
                    label = { Text(s.customHint) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 4, maxLines = 12,
                )
                if (resolved.hostlistWarnings.isNotEmpty()) {
                    Text("${s.warnings}: ${resolved.hostlistWarnings.joinToString("; ")}",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall)
                }
            }

            // Strategy detail
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(s.strategy, style = MaterialTheme.typography.titleSmall)
                    Field("ID", resolved.strategy.id)
                    Field("Split positions", resolved.strategy.splitPositions.joinToString(", ").ifEmpty { "-" })
                    Field("Hostspell", resolved.strategy.hostspell ?: "-")
                    Field("MSS clamp", resolved.strategy.mssClamp.let { if (it > 0) it.toString() else "-" })
                    Field("CH SNI split", if (resolved.strategy.splitClientHelloAtSni) "yes" else "no")
                    Field(s.hostlist, if (resolved.hostlist.isEmpty) "(empty = all hosts)" else "active")
                }
            }

            // Connect / Disconnect
            if (!running) {
                Button(
                    onClick = {
                        val prep = VpnService.prepare(context)
                        if (prep != null) vpnPrepare.launch(prep) else startVpn()
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(s.connect) }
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
        }
    }
}

@Composable
private fun Field(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
        Text(value, style = MaterialTheme.typography.bodySmall)
    }
}
