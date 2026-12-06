package com.mlmvpn.scanner.engines.injector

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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * HTTP Injector settings screen.
 *
 * Unlike SlipNetScreen / ZapretScreen, this is NOT a VPN engine connect screen.
 * The HTTP Injector is a local HTTP CONNECT proxy that runs alongside the Xray
 * core: it listens on 127.0.0.1:<port>, rewrites request headers per the user's
 * rules, and chains into Xray's HTTP inbound (default 127.0.0.1:10809) which
 * handles the actual tunneling.
 *
 * The user enables/disables it with a switch; the engine starts/stops directly
 * (no VPN intent, no TUN bridge). Apps that want to use it point their HTTP
 * proxy setting at 127.0.0.1:<listenPort>.
 *
 * Four-language UI strings (en/fa/ru/zh), picked by the system locale.
 */
private object L {
    data class S(
        val title: String, val enable: String, val running: String, val stopped: String,
        val listenPort: String, val upstream: String, val frontHost: String,
        val defaultUa: String, val headerRules: String, val rulesHint: String,
        val rulesHelp: String, val back: String, val warnings: String,
    )
    private val EN = S(
        title = "HTTP Injector", enable = "Enable local HTTP proxy",
        running = "Running", stopped = "Stopped",
        listenPort = "Listen port", upstream = "Upstream HTTP proxy",
        frontHost = "Front host (rewrites Host:)", defaultUa = "Default User-Agent",
        headerRules = "Header rules (one per line)",
        rulesHint = "Host: example.com\nappend X-Online-Host: foo\nremove Referer\nset User-Agent: Mozilla/5.0",
        rulesHelp = "Actions: set (default), set-if-absent, append, remove. " +
            "Shorthand 'Host: value' = 'set Host: value'.",
        back = "Back", warnings = "Warnings",
    )
    private val FA = S(
        title = "تزریق‌گر HTTP", enable = "فعال‌سازی پروکسی HTTP محلی",
        running = "در حال اجرا", stopped = "متوقف",
        listenPort = "پورت شنود", upstream = "پروکسی HTTP بالادستی",
        frontHost = "میزبان جلویی (بازنویسی Host:)", defaultUa = "User-Agent پیش‌فرض",
        headerRules = "قوانین هدر (یکی در هر خط)",
        rulesHint = "Host: example.com\nappend X-Online-Host: foo\nremove Referer\nset User-Agent: Mozilla/5.0",
        rulesHelp = "عملیات: set (پیش‌فرض)، set-if-absent، append، remove. " +
            "مختصر 'Host: value' = 'set Host: value'.",
        back = "بازگشت", warnings = "هشدارها",
    )
    private val RU = S(
        title = "HTTP Injector", enable = "Включить локальный HTTP-прокси",
        running = "Работает", stopped = "Остановлен",
        listenPort = "Порт прослушивания", upstream = "Вышестоящий HTTP-прокси",
        frontHost = "Front host (перезаписывает Host:)", defaultUa = "User-Agent по умолчанию",
        headerRules = "Правила заголовков (по одному в строке)",
        rulesHint = "Host: example.com\nappend X-Online-Host: foo\nremove Referer\nset User-Agent: Mozilla/5.0",
        rulesHelp = "Действия: set (по умолчанию), set-if-absent, append, remove. " +
            "Сокращение 'Host: value' = 'set Host: value'.",
        back = "Назад", warnings = "Предупреждения",
    )
    private val ZH = S(
        title = "HTTP 注入器", enable = "启用本地 HTTP 代理",
        running = "运行中", stopped = "已停止",
        listenPort = "监听端口", upstream = "上游 HTTP 代理",
        frontHost = "前端主机（重写 Host:）", defaultUa = "默认 User-Agent",
        headerRules = "头规则（每行一条）",
        rulesHint = "Host: example.com\nappend X-Online-Host: foo\nremove Referer\nset User-Agent: Mozilla/5.0",
        rulesHelp = "操作：set（默认）、set-if-absent、append、remove。" +
            "简写 'Host: value' = 'set Host: value'。",
        back = "返回", warnings = "警告",
    )
    private val byLang = mapOf("fa" to FA, "ru" to RU, "zh" to ZH)
    // The app's language setting, not the system locale (see SlipNetScreen).
    val loc: S get() = byLang[com.mlmvpn.scanner.utils.AppLocaleManager.getResolvedLocale().language] ?: EN
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InjectorScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val s = L.loc

    // Load current prefs
    var enabled by remember { mutableStateOf(InjectorConfig.enabled(context)) }
    var listenPort by remember { mutableStateOf(InjectorConfig.listenPort(context).toString()) }
    var upstream by remember { mutableStateOf(InjectorConfig.upstream(context)) }
    var frontHost by remember { mutableStateOf(InjectorConfig.frontHost(context)) }
    var defaultUa by remember { mutableStateOf(InjectorConfig.defaultUserAgent(context)) }
    var rulesText by remember {
        mutableStateOf(InjectorConfig.rules(context).joinToString("\n") { rule ->
            val action = rule.action.name.lowercase()
            if (rule.action == HeaderRule.Action.REMOVE) "$action ${rule.name}"
            else "$action ${rule.name}: ${rule.value}"
        })
    }
    var warnings by remember { mutableStateOf<List<String>>(emptyList()) }

    val isRunning = HttpInjectorServer.isRunning

    fun applyAndStart() {
        listenPort.toIntOrNull()?.let { InjectorConfig.setListenPort(context, it) }
        InjectorConfig.setUpstream(context, upstream)
        InjectorConfig.setFrontHost(context, frontHost)
        InjectorConfig.setDefaultUserAgent(context, defaultUa)
        // Parse the DSL and persist; surface a warning if any non-comment lines
        // were dropped (invalid syntax).
        val nonBlank = rulesText.lines().count { it.isNotBlank() && !it.trim().startsWith("#") }
        val reparsed = HeaderRule.parseDsl(rulesText)
        InjectorConfig.setRules(context, reparsed)
        warnings = if (reparsed.size < nonBlank) listOf(s.rulesHelp) else emptyList()
        InjectorConfig.setEnabled(context, true)
        val resolved = InjectorConfig.resolve(context)
        HttpInjectorServer.start(resolved)
        enabled = true
    }

    fun stop() {
        HttpInjectorServer.stop()
        InjectorConfig.setEnabled(context, false)
        enabled = false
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // ── the power dial: enable/disable the local injector ──
            InjectorPowerButton(running = isRunning) {
                if (isRunning) stop() else applyAndStart()
            }
            Text(
                if (isRunning) s.running else s.stopped,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            // ── the routing chips every engine page shows (all-apps / share-LAN / smart routing) ──
            com.mlmvpn.scanner.ui.RouteChips()

            OutlinedTextField(
                value = listenPort,
                onValueChange = { listenPort = it.filter { c -> c.isDigit() }.take(5) },
                label = { Text(s.listenPort) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = upstream,
                onValueChange = { upstream = it },
                label = { Text(s.upstream) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = frontHost,
                onValueChange = { frontHost = it },
                label = { Text(s.frontHost) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = defaultUa,
                onValueChange = { defaultUa = it },
                label = { Text(s.defaultUa) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )

            Text(s.headerRules, style = MaterialTheme.typography.titleSmall)
            OutlinedTextField(
                value = rulesText,
                onValueChange = { rulesText = it },
                label = { Text(s.rulesHint) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 4, maxLines = 12,
            )
            Text(s.rulesHelp, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)

            if (warnings.isNotEmpty()) {
                Text("${s.warnings}: ${warnings.joinToString("; ")}",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

/** Material3 power dial for the injector's enable/disable toggle (not a VPN connect, but the
 *  same dial shape every engine page uses, so the app reads as one design). */
@Composable
private fun InjectorPowerButton(running: Boolean, onClick: () -> Unit) {
    val ring = if (running) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline
    val label = if (running) L.loc.running else L.loc.stopped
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
