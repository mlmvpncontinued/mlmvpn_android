package com.mlmvpn.scanner.ui.tunnel

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.google.zxing.integration.android.IntentIntegrator
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.utils.AmneziaWgConfigGenerator
import com.mlmvpn.scanner.utils.NetworkSettings

// Moved from ui/WireguardTab.kt, where it sat in unreachable code after the transport
// migration: the reachable WireGuard screen is TransportScreen (transport = WIREGUARD),
// so the custom-config import now lives here and is opened from that screen's rows.

/** Four-language strings (en/fa/ru/zh), chosen by the system locale. */
internal object WgImportStrings {
    data class S(val title: String, val paste: String, val scan: String, val hint: String,
                 val connect: String, val cancel: String, val badConfig: String)
    private val byLang = mapOf(
        "fa" to S("وارد کردن کانفیگ وایرگارد", "متن", "اسکن QR", "محتوای فایل .conf را اینجا بچسبانید",
            "اتصال", "انصراف", "این یک کانفیگ وایرگارد معتبر نیست"),
        "ru" to S("Импорт конфигурации WireGuard", "Текст", "Скан QR", "Вставьте содержимое файла .conf",
            "Подключить", "Отмена", "Это не похоже на конфигурацию WireGuard"),
        "zh" to S("导入 WireGuard 配置", "文本", "扫描二维码", "粘贴 .conf 文件内容",
            "连接", "取消", "这不是有效的 WireGuard 配置"),
    )
    fun get(): S {
        val lang = java.util.Locale.getDefault().language
        return byLang[lang] ?: S("Import WireGuard config", "Plain text", "Scan QR", "Paste the .conf file contents",
            "Connect", "Cancel", "This isn't a valid WireGuard config")
    }
}

/** Parses a standard [Interface]/[Peer] .conf into AmneziaWgConfigGenerator's parameters. */
internal object WgConfigParser {
    class ParseException(message: String) : Exception(message)
    data class Parsed(
        val privateKey: String, val address: String, val serverPubkey: String, val endpoint: String,
        val mtu: Int, val dns: String, val allowedIps: List<String>,
        val jc: Int, val jmin: Int, val jmax: Int, val s1: Int, val s2: Int,
        val h1: Int, val h2: Int, val h3: Int, val h4: Int,
    )
    fun parse(text: String): Parsed {
        val sections = LinkedHashMap<String, LinkedHashMap<String, String>>()
        var current: LinkedHashMap<String, String>? = null
        for (raw in text.lines()) {
            val line = raw.substringBefore('#').substringBefore(';').trim()
            if (line.isEmpty()) continue
            if (line.startsWith('[') && line.endsWith(']')) {
                current = sections.getOrPut(line.substring(1, line.length - 1).trim().lowercase()) { LinkedHashMap() }
                continue
            }
            val eq = line.indexOf('='); if (eq < 0 || current == null) continue
            current.putIfAbsent(line.substring(0, eq).trim().lowercase(), line.substring(eq + 1).trim())
        }
        val iface = sections["interface"] ?: throw ParseException("Missing [Interface]")
        val peer = sections["peer"] ?: throw ParseException("Missing [Peer]")
        val privateKey = iface["privatekey"] ?: throw ParseException("Missing PrivateKey")
        val address = (iface["address"] ?: throw ParseException("Missing Address"))
            .split(',').first().trim().substringBefore('/').trim()
        val serverPubkey = peer["publickey"] ?: throw ParseException("Missing PublicKey")
        val endpoint = (peer["endpoint"] ?: throw ParseException("Missing Endpoint")).trim()
        if (!endpoint.contains(':')) throw ParseException("Endpoint must be host:port")
        fun i(s: Map<String, String>, k: String, d: Int) = s[k]?.toIntOrNull() ?: d
        return Parsed(
            privateKey = privateKey, address = address, serverPubkey = serverPubkey, endpoint = endpoint,
            mtu = iface["mtu"]?.toIntOrNull() ?: 1280, dns = iface["dns"]?.split(',')?.firstOrNull()?.trim() ?: "8.8.8.8",
            allowedIps = (peer["allowedips"] ?: "0.0.0.0/0").split(',').map { it.trim() }.filter { it.isNotEmpty() },
            jc = i(iface, "jc", 0), jmin = i(iface, "jmin", 0), jmax = i(iface, "jmax", 0),
            s1 = i(iface, "s1", 0), s2 = i(iface, "s2", 0),
            h1 = i(iface, "h1", 1), h2 = i(iface, "h2", 2), h3 = i(iface, "h3", 3), h4 = i(iface, "h4", 4),
        )
    }
}

internal fun connectCustomWireguardConfig(context: Context, cfg: WgConfigParser.Parsed) {
    val finalMtu = NetworkSettings.mtuOr(context, cfg.mtu)
    val jsonConfig = AmneziaWgConfigGenerator.generateAmneziaWgConfig(
        privateKey = cfg.privateKey, address = cfg.address, serverPubkey = cfg.serverPubkey, endpoint = cfg.endpoint,
        mtu = finalMtu, dns = cfg.dns, gameSubnets = cfg.allowedIps,
        jc = cfg.jc, jmin = cfg.jmin, jmax = cfg.jmax, s1 = cfg.s1, s2 = cfg.s2,
        h1 = cfg.h1, h2 = cfg.h2, h3 = cfg.h3, h4 = cfg.h4,
    )
    val intent = Intent(context, MyVpnService::class.java).apply {
        putExtra("NODE_URI", jsonConfig); putExtra("NODE_ID", "custom_wg_${System.currentTimeMillis()}")
    }
    com.mlmvpn.scanner.utils.SafeStart.service(context, intent)
}

/** Material 3 import dialog: paste a .conf or scan a QR, then connect through the existing engine. */
@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
internal fun ImportWireguardDialog(onDismiss: () -> Unit, onConnect: (WgConfigParser.Parsed) -> Unit) {
    val strings = remember { WgImportStrings.get() }
    var mode by remember { mutableStateOf(0) } // 0 = paste, 1 = scan
    var text by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val qrLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val scanned = IntentIntegrator.parseActivityResult(res.resultCode, res.data)?.contents
        if (scanned != null) { text = scanned; error = null }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(strings.title) },
        text = {
            Column {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = mode == 0, onClick = { mode = 0 },
                        label = { Text(strings.paste) }, leadingIcon = { Icon(Icons.Rounded.ContentPaste, null) })
                    FilterChip(selected = mode == 1, onClick = {
                        mode = 1
                        qrLauncher.launch(IntentIntegrator(context as Activity).createScanIntent())
                    }, label = { Text(strings.scan) }, leadingIcon = { Icon(Icons.Rounded.QrCodeScanner, null) })
                }
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = text, onValueChange = { text = it; error = null },
                    label = { Text(strings.hint) }, minLines = 6, maxLines = 12,
                    modifier = Modifier.fillMaxWidth(),
                )
                error?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                try { onConnect(WgConfigParser.parse(text)) }
                catch (e: WgConfigParser.ParseException) { error = e.message }
                catch (e: Exception) { error = strings.badConfig }
            }) { Text(strings.connect) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(strings.cancel) } },
    )
}

/** Convenience wrapper: prepare VPN permission (or start directly if already granted) and connect. */
@Composable
internal fun rememberWgImportLauncher(onDone: () -> Unit = {}): (WgConfigParser.Parsed) -> Unit {
    val context = LocalContext.current
    var pending by remember { mutableStateOf<WgConfigParser.Parsed?>(null) }
    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val p = pending
        if (res.resultCode == Activity.RESULT_OK && p != null) {
            connectCustomWireguardConfig(context, p)
            onDone()
        }
        pending = null
    }
    return remember { { parsed ->
        // VpnService.prepare() returns null when permission is already granted: connect
        // directly in that case -- launching an empty Intent would come back as
        // RESULT_CANCELED and read as "permission denied".
        val prep = VpnService.prepare(context)
        if (prep != null) { pending = parsed; vpnPrepare.launch(prep) }
        else { connectCustomWireguardConfig(context, parsed); onDone() }
    } }
}
