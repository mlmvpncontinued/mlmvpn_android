package com.mlmvpn.scanner.engines.slipnet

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
import com.mlmvpn.scanner.importer.DecryptException

/** Four-language UI strings (en/ru/fa/zh), picked by the system locale. */
private object L {
    data class S(
        val title: String, val hint: String, val parse: String, val connect: String,
        val disconnect: String, val connecting: String, val connected: String,
        val idle: String, val failed: String, val permDenied: String, val unsupported: String,
        val profile: String, val tunnel: String, val domain: String, val resolvers: String,
        val pubkey: String, val socks: String, val version: String, val back: String,
    )

    private val EN = S(
        title = "SlipNet", hint = "Paste a slipnet-enc:// config", parse = "Parse",
        connect = "Connect", disconnect = "Disconnect", connecting = "Connecting…",
        connected = "Connected", idle = "Not connected", failed = "Failed",
        permDenied = "VPN permission denied", unsupported = "Profile version %s is not documented — display only",
        profile = "Profile", tunnel = "Tunnel", domain = "Domain", resolvers = "Resolvers",
        pubkey = "DNSTT key", socks = "SOCKS5 port", version = "Version", back = "Back",
    )
    private val FA = S(
        title = "اسلیپ‌نت", hint = "کانفیگ slipnet-enc:// را بچسبانید", parse = "بررسی",
        connect = "اتصال", disconnect = "قطع", connecting = "در حال اتصال…",
        connected = "متصل", idle = "قطع", failed = "ناموفق",
        permDenied = "مجوز VPN رد شد", unsupported = "نسخهٔ کانفیگ %s مستند نیست — فقط نمایش",
        profile = "پروفایل", tunnel = "تونل", domain = "دامنه", resolvers = "ری‌زالورها",
        pubkey = "کلید DNSTT", socks = "پورت SOCKS5", version = "نسخه", back = "بازگشت",
    )
    private val RU = S(
        title = "SlipNet", hint = "Вставьте конфиг slipnet-enc://", parse = "Разобрать",
        connect = "Подключить", disconnect = "Отключить", connecting = "Подключение…",
        connected = "Подключено", idle = "Нет подключения", failed = "Ошибка",
        permDenied = "Разрешение VPN отклонено", unsupported = "Версия профиля %s не документирована — только просмотр",
        profile = "Профиль", tunnel = "Туннель", domain = "Домен", resolvers = "Резолверы",
        pubkey = "Ключ DNSTT", socks = "Порт SOCKS5", version = "Версия", back = "Назад",
    )
    private val ZH = S(
        title = "SlipNet", hint = "粘贴 slipnet-enc:// 配置", parse = "解析",
        connect = "连接", disconnect = "断开", connecting = "连接中…",
        connected = "已连接", idle = "未连接", failed = "失败",
        permDenied = "VPN 权限被拒绝", unsupported = "配置版本 %s 未知 — 仅显示",
        profile = "配置", tunnel = "隧道", domain = "域名", resolvers = "解析器",
        pubkey = "DNSTT 密钥", socks = "SOCKS5 端口", version = "版本", back = "返回",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    // The app's own language setting, not the system locale: MLMVPN lets the user pick a
    // language in Settings and every screen must follow it (AppLocaleManager resolves
    // "auto" to the system locale, an explicit choice overrides it).
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SlipNetScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc
    var config by remember { mutableStateOf("") }
    var profile by remember { mutableStateOf<SlipNetEngine.Profile?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val activeNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = activeNode == "slipnet"
    val running = isOurs && (phase == MyVpnService.Phase.CONNECTED || phase == MyVpnService.Phase.CONNECTING)

    fun startVpn() {
        val intent = Intent(context, MyVpnService::class.java).apply { putExtra("SLIPNET_CONFIG", config) }
        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
            .onFailure { error = it.message }
    }

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        // The permission dialog's own result: only start the VPN on an explicit grant.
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
                    // Spinner only while CONNECTING -- a CONNECTED state must not keep spinning
                    // (the "connected but a circle is scrolling" report; ZapretScreen got the
                    // same fix on feature/fix-vpn-interface-leak).
                    if (isOurs && phase == MyVpnService.Phase.CONNECTING) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    }
                }
            }

            OutlinedTextField(
                value = config,
                onValueChange = { config = it; error = null; profile = null },
                label = { Text(s.hint) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 3, maxLines = 8,
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    error = null; profile = null
                    profile = try { SlipNetEngine.parse(config.trim()) }
                    catch (e: DecryptException) { error = e.message; null }
                    catch (e: Exception) { error = e.message; null }
                }) { Text(s.parse) }

                if (!running) {
                    Button(
                        onClick = {
                            error = null
                            val p = profile ?: try { SlipNetEngine.parse(config.trim()) }
                            catch (e: Exception) { error = e.message; null }
                            if (p == null) return@Button
                            if (!p.isConnectable) { error = s.unsupported.format(p.version); return@Button }
                            // FIX: when permission is already granted, VpnService.prepare() returns
                            // null and the VPN must be started directly -- launching an empty
                            // Intent would come back as RESULT_CANCELED and read as "denied".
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
            }

            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

            profile?.let { p ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(s.profile, style = MaterialTheme.typography.titleSmall)
                        Field(s.version, p.version + if (p.isConnectable) "" else "  ✕")
                        Field(s.tunnel, p.tunnelType)
                        Field(s.domain, p.domain)
                        Field(s.resolvers, p.resolvers)
                        Field(s.pubkey, if (p.dnsttPubkey.isEmpty()) "-" else p.dnsttPubkey.take(12) + "…")
                        Field(s.socks, p.socks5Port.toString())
                    }
                }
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
