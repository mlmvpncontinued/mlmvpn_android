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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mlmvpn.scanner.importer.DecryptException

/**
 * A standalone SlipNet screen: paste a slipnet-enc:// config, decrypt + parse it
 * into a [SlipNetEngine.Profile], show the fields, and prepare the VPN to connect.
 *
 * The actual VPN start (MyVpnService handing its TUN fd to [SlipNetEngine.start])
 * is the next integration step; this screen parses, validates, and requests VPN
 * permission so the wiring only has to read the intent extra.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SlipNetScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    var config by remember { mutableStateOf("") }
    var profile by remember { mutableStateOf<SlipNetEngine.Profile?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val vpnPrepare = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == android.app.Activity.RESULT_OK) {
            // VPN permission granted -- the MyVpnService integration (read the config,
            // establish the TUN, call SlipNetEngine.start(tunFd, profile)) is the next step.
            // For now we hand the config to MyVpnService as an intent extra.
            val intent = Intent(context, com.mlmvpn.scanner.MyVpnService::class.java).apply {
                putExtra("SLIPNET_CONFIG", config)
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
                title = { Text("SlipNet") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } }
            )
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).padding(16.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Paste a slipnet-enc://, slipnet://, or slipnet-bundle-enc:// config:", style = MaterialTheme.typography.bodyMedium)
            OutlinedTextField(
                value = config,
                onValueChange = { config = it; error = null; profile = null },
                label = { Text("slipnet-enc://…") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 3, maxLines = 8,
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    error = null
                    profile = null
                    profile = try { SlipNetEngine.parse(config.trim()) }
                    catch (e: DecryptException) { error = e.message ?: "Decryption failed"; null }
                    catch (e: Exception) { error = e.message ?: "Parse failed"; null }
                }) { Text("Parse") }

                Button(
                    onClick = {
                        val prep = VpnService.prepare(context)
                        if (prep != null) vpnPrepare.launch(prep) else vpnPrepare.launch(Intent(""))
                    },
                    enabled = profile?.isConnectable == true,
                ) { Text("Connect") }
            }

            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

            profile?.let { p ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Profile version: ${p.version}" + if (p.isConnectable) "" else "  (not connectable yet — display only)", style = MaterialTheme.typography.titleSmall)
                        Field("Tunnel type", p.tunnelType)
                        Field("Name", p.name)
                        Field("Domain", p.domain)
                        Field("Resolvers", p.resolvers)
                        Field("DNSTT public key", if (p.dnsttPubkey.isEmpty()) "(empty)" else "${p.dnsttPubkey.take(12)}…")
                        Field("SOCKS5 port", p.socks5Port.toString())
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
