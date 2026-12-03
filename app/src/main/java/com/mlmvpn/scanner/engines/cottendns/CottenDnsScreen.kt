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

/**
 * CottenDns screen: paste a CottenDns TOML config (client_config.toml), then Connect.
 * Connect prepares VPN permission and hands the TOML to MyVpnService (COTTEN_CONFIG extra),
 * which runs libcottendns_client.so via the linker and bridges its SOCKS5 port into the TUN.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CottenDnsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var config by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == android.app.Activity.RESULT_OK) {
            val intent = Intent(context, com.mlmvpn.scanner.MyVpnService::class.java).apply {
                putExtra("COTTEN_CONFIG", config)
            }
            runCatching { com.mlmvpn.scanner.utils.SafeStart.service(context, intent) }
                .onFailure { error = "Could not start VPN: ${it.message}" }
        } else {
            error = "VPN permission denied"
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("CottenDns") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } }
            )
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).padding(16.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Paste a CottenDns client_config.toml:", style = MaterialTheme.typography.bodyMedium)
            OutlinedTextField(
                value = config,
                onValueChange = { config = it; error = null },
                label = { Text("TUNNEL_MODE = …\nDOMAINS = …\nLISTEN_PORT = …") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 6, maxLines = 14,
            )
            Button(
                onClick = {
                    error = null
                    if (config.isBlank()) { error = "Paste a CottenDns TOML config first"; return@Button }
                    val prep = VpnService.prepare(context)
                    if (prep != null) vpnPrepare.launch(prep) else vpnPrepare.launch(Intent(""))
                },
                enabled = config.isNotBlank(),
            ) { Text("Connect") }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
