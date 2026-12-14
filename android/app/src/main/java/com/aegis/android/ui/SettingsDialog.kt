package com.aegis.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.aegis.android.core.config.AegisSettings

@Composable
fun SettingsDialog(
    current: AegisSettings,
    onDismiss: () -> Unit,
    onSave: (AegisSettings) -> Unit,
    onClearCache: () -> Unit,
) {
    var baseUrl by remember { mutableStateOf(current.baseUrl) }
    var token by remember { mutableStateOf(current.debugBearerToken) }
    var probe by remember { mutableStateOf(current.enableRedirectAndTlsProbe) }
    var webView by remember { mutableStateOf(current.useHardenedInAppWebView) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("AEGIS Settings") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedTextField(
                    value = baseUrl,
                    onValueChange = { baseUrl = it },
                    label = { Text("Worker Base URL") },
                    supportingText = { Text("Emulator: http://10.0.2.2:8787 • USB adb: http://127.0.0.1:8787") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = token,
                    onValueChange = { token = it },
                    label = { Text("Local Debug Token (AEGIS_TOKEN)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("TLS & Redirect Probe", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Run bounded OkHttp HEAD & certificate checks on non-sensitive links.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = probe, onCheckedChange = { probe = it })
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Prefer Hardened In-App WebView", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Default opens cleared links in an external browser.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = webView, onCheckedChange = { webView = it })
                }
                OutlinedButton(onClick = onClearCache, modifier = Modifier.fillMaxWidth()) {
                    Text("Clear Local Host Cache")
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    onSave(
                        AegisSettings(
                            baseUrl = baseUrl,
                            debugBearerToken = token,
                            enableRedirectAndTlsProbe = probe,
                            useHardenedInAppWebView = webView,
                        ),
                    )
                },
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
