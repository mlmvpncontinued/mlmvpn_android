package com.mlmvpn.scanner.engines.veepn

import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «VeePN» — the free VeePN guest-VPN screen. Material3 power dial + RouteChips + a location list
 * fetched from VeePN's /v3/location/extension/. The chosen region is persisted in SharedPreferences
 * and handed to MyVpnService as VEEPN_REGION; the service starts VeePnEngine (SOCKS5→HTTPS-CONNECT
 * relay on 10812) and bridges the TUN onto it.
 */
private object L {
    data class S(val title: String, val back: String, val connect: String, val disconnect: String,
        val connecting: String, val connected: String, val idle: String, val failed: String,
        val permDenied: String, val noLocations: String, val refresh: String, val pickRegion: String,
        val fetchError: String)
    private val EN = S("VeePN", "Back", "Connect", "Disconnect", "Connecting…", "Connected",
        "Not connected", "Failed", "VPN permission denied", "No locations yet — press Update",
        "Update", "Pick a region", "Fetch failed")
    private val FA = S("VeePN", "بازگشت", "اتصال", "قطع", "در حال اتصال…", "متصل",
        "قطع", "ناموفق", "مجوز VPN رد شد", "هنوز منطقه‌ای نیست — به‌روزرسانی را بزنید",
        "به‌روزرسانی", "منطقه را انتخاب کنید", "به‌روزرسانی ناموفق بود")
    private val RU = S("VeePN", "Назад", "Подключить", "Отключить", "Подключение…", "Подключено",
        "Нет подключения", "Ошибка", "Разрешение VPN отклонено", "Пока ничего — нажмите «Обновить»",
        "Обновить", "Выберите регион", "Не удалось обновить")
    private val ZH = S("VeePN", "返回", "连接", "断开", "连接中…", "已连接",
        "未连接", "失败", "VPN 权限被拒绝", "还没有区域 — 点更新", "更新", "选择区域", "更新失败")
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VeePnScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc
    val scope = rememberCoroutineScope()

    var locations by remember { mutableStateOf(emptyList<VeePnApi.Location>()) }
    var selectedRegion by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val activeNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = activeNode == "veepn"
    val connected = isOurs && phase == MyVpnService.Phase.CONNECTED
    val connecting = isOurs && phase == MyVpnService.Phase.CONNECTING

    fun startVpn(region: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_ID", "veepn")
            putExtra("VEEPN_REGION", region)
            putExtra("PROXY_MODE", com.mlmvpn.scanner.utils.NetworkSettings.proxyMode(context))
            putExtra("LOCAL_PORT", com.mlmvpn.scanner.utils.LocalPort.getString(context))
        }
        runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
    }
    var pendingRegion by remember { mutableStateOf<String?>(null) }
    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val r = pendingRegion; pendingRegion = null
        if (res.resultCode == android.app.Activity.RESULT_OK && r != null) startVpn(r)
        else status = s.permDenied
    }
    fun connect(region: String) {
        pendingRegion = region
        val prep = VpnService.prepare(context)
        if (prep != null) runCatching { vpnPrepare.launch(prep) }.onFailure { status = s.permDenied }
        else { pendingRegion = null; startVpn(region) }
    }

    fun update() {
        scope.launch {
            busy = true; status = null
            try {
                withContext(Dispatchers.IO) {
                    locations = VeePnApi.locations()
                    if (selectedRegion == null) selectedRegion = locations.firstOrNull()?.region
                }
                status = "${locations.size} regions"
            } catch (e: Exception) { status = "${s.fetchError}: ${e.message?.take(60)}" }
            finally { busy = false }
        }
    }

    LaunchedEffect(Unit) { if (locations.isEmpty()) update() }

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
            VeePnPowerButton(connected = connected, busy = connecting || busy) {
                if (connected) {
                    val stop = Intent(context, MyVpnService::class.java).apply { action = "STOP" }
                    runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, stop) }
                } else {
                    val r = selectedRegion
                    if (r == null) status = s.noLocations else connect(r)
                }
            }
            Text(
                when {
                    connected -> s.connected; connecting -> s.connecting
                    isOurs && phase == MyVpnService.Phase.FAILED -> s.failed; else -> s.idle
                },
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            status?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            com.mlmvpn.scanner.ui.RouteChips()

            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("${s.title} (${locations.size})", style = MaterialTheme.typography.titleSmall)
                TextButton(onClick = { if (!busy) update() }, enabled = !busy) {
                    Icon(Icons.Default.Refresh, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text(s.refresh)
                }
            }
            if (locations.isEmpty()) {
                Text(s.noLocations, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Text(s.pickRegion, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                locations.forEach { loc ->
                    val sel = selectedRegion == loc.region
                    Card(
                        onClick = { selectedRegion = loc.region; if (!connected) connect(loc.region) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = if (sel) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant),
                    ) {
                        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = sel, onClick = { selectedRegion = loc.region })
                            Column(Modifier.padding(start = 8.dp)) {
                                Text(loc.country.ifBlank { loc.region }, style = MaterialTheme.typography.bodyMedium)
                                Text(loc.region, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VeePnPowerButton(connected: Boolean, busy: Boolean, onClick: () -> Unit) {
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
