package com.mlmvpn.scanner.engines.cottendns

import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mlmvpn.scanner.MyVpnService

/** Four-language UI strings (en/ru/fa/zh), picked by the system locale. */
private object L {
    data class S(
        val title: String, val hint: String, val connect: String, val disconnect: String,
        val connecting: String, val connected: String, val idle: String, val failed: String,
        val permDenied: String, val pasteFirst: String, val back: String, val note: String,
    )

    private val EN = S(
        title = "CottenDns", hint = "Paste a client_config.toml", connect = "Connect",
        disconnect = "Disconnect", connecting = "Connecting…", connected = "Connected",
        idle = "Not connected", failed = "Failed", permDenied = "VPN permission denied",
        pasteFirst = "Paste a CottenDns TOML config first", back = "Back",
        note = "The client runs as libcottendns_client.so and its SOCKS5 port (LISTEN_PORT in the config) is bridged into the VPN.",
    )
    private val FA = S(
        title = "کاتن‌دی‌ان‌اس", hint = "فایل client_config.toml را بچسبانید", connect = "اتصال",
        disconnect = "قطع", connecting = "در حال اتصال…", connected = "متصل",
        idle = "قطع", failed = "ناموفق", permDenied = "مجوز VPN رد شد",
        pasteFirst = "اول کانفیگ TOML کاتن‌دی‌ان‌اس را بچسبانید", back = "بازگشت",
        note = "کلاینت به شکل libcottendns_client.so اجرا می‌شود و پورت SOCKS5 آن (LISTEN_PORT در کانفیگ) به VPN وصل می‌شود.",
    )
    private val RU = S(
        title = "CottenDns", hint = "Вставьте client_config.toml", connect = "Подключить",
        disconnect = "Отключить", connecting = "Подключение…", connected = "Подключено",
        idle = "Нет подключения", failed = "Ошибка", permDenied = "Разрешение VPN отклонено",
        pasteFirst = "Сначала вставьте TOML-конфиг CottenDns", back = "Назад",
        note = "Клиент работает как libcottendns_client.so, его SOCKS5-порт (LISTEN_PORT) подключается к VPN.",
    )
    private val ZH = S(
        title = "CottenDns", hint = "粘贴 client_config.toml", connect = "连接",
        disconnect = "断开", connecting = "连接中…", connected = "已连接",
        idle = "未连接", failed = "失败", permDenied = "VPN 权限被拒绝",
        pasteFirst = "请先粘贴 CottenDns TOML 配置", back = "返回",
        note = "客户端以 libcottendns_client.so 运行，其 SOCKS5 端口（LISTEN_PORT）桥接到 VPN。",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    val loc: S get() = byLang[java.util.Locale.getDefault().language] ?: EN
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CottenDnsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc
    var config by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val activeNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = activeNode == "cottendns"
    val running = isOurs && (phase == MyVpnService.Phase.CONNECTED || phase == MyVpnService.Phase.CONNECTING)

    fun startVpn() {
        val intent = Intent(context, MyVpnService::class.java).apply { putExtra("COTTEN_CONFIG", config) }
        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
            .onFailure { error = it.message }
    }

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        // Only start the VPN on an explicit grant from the permission dialog.
        if (res.resultCode == android.app.Activity.RESULT_OK) startVpn() else error = s.permDenied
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
            val statusText = when {
                isOurs && phase == MyVpnService.Phase.CONNECTED -> s.connected
                isOurs && phase == MyVpnService.Phase.CONNECTING -> s.connecting
                isOurs && phase == MyVpnService.Phase.FAILED -> s.failed
                else -> s.idle
            }
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp).fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(statusText, style = MaterialTheme.typography.titleSmall)
                    if (running) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                }
            }

            OutlinedTextField(
                value = config,
                onValueChange = { config = it; error = null },
                label = { Text(s.hint) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 6, maxLines = 14,
            )

            if (!running) {
                Button(
                    onClick = {
                        error = null
                        if (config.isBlank()) { error = s.pasteFirst; return@Button }
                        // FIX: when VpnService.prepare() returns null the permission is already
                        // granted -- start the VPN directly. Launching an empty Intent would come
                        // back as RESULT_CANCELED and read as "denied".
                        val prep = VpnService.prepare(context)
                        if (prep != null) vpnPrepare.launch(prep) else startVpn()
                    },
                    enabled = config.isNotBlank(),
                ) { Text(s.connect) }
            } else {
                Button(onClick = {
                    val stop = Intent(context, MyVpnService::class.java).apply { action = "STOP" }
                    runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, stop) }
                }) { Text(s.disconnect) }
            }

            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            Text(s.note, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
        }
    }
}
