package com.aegis.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.aegis.android.core.model.LinkIntakeSource
import com.aegis.android.feature.browser.BrowserHandoffManager
import com.aegis.android.feature.browser.HardenedWebViewScreen
import com.aegis.android.feature.intake.BrowserRoleHelper
import com.aegis.android.feature.intake.IntentIntakeParser
import com.aegis.android.feature.scanner.QrScannerScreen
import com.aegis.android.ui.ActiveScreen
import com.aegis.android.ui.AegisTheme
import com.aegis.android.ui.AegisViewModel
import com.aegis.android.ui.HomeScreen
import com.aegis.android.ui.SettingsDialog
import com.aegis.android.ui.VerdictScreen

class MainActivity : ComponentActivity() {

    private val viewModel: AegisViewModel by viewModels {
        AegisViewModel.factory(application as AegisApplication)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)

        setContent {
            AegisTheme {
                val state by viewModel.uiState.collectAsState()

                val roleLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.StartActivityForResult(),
                ) {
                    viewModel.updateDefaultBrowserStatus(BrowserRoleHelper.isDefaultBrowser(this))
                }

                LaunchedEffect(Unit) {
                    viewModel.updateDefaultBrowserStatus(BrowserRoleHelper.isDefaultBrowser(this@MainActivity))
                }

                when (val screen = state.screen) {
                    is ActiveScreen.Home -> {
                        HomeScreen(
                            state = state,
                            onUrlInputChange = viewModel::updateUrlInput,
                            onCheckUrlClick = {
                                viewModel.inspectUrl(state.urlInput, LinkIntakeSource.MANUAL_INPUT)
                            },
                            onScanQrClick = viewModel::openQrScanner,
                            onRequestBrowserRoleClick = {
                                roleLauncher.launch(BrowserRoleHelper.createBrowserRoleIntent(this))
                            },
                            onRefreshHealthClick = viewModel::refreshBackendHealth,
                            onOpenSettingsClick = { viewModel.toggleSettingsDialog(true) },
                        )
                    }
                    is ActiveScreen.QrScanner -> {
                        QrScannerScreen(
                            onQrScanned = { decoded ->
                                viewModel.inspectUrl(decoded, LinkIntakeSource.QR_SCAN)
                            },
                            onClose = viewModel::returnHome,
                        )
                    }
                    is ActiveScreen.Inspecting -> {
                        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                            Column(
                                modifier = Modifier.fillMaxSize(),
                                verticalArrangement = Arrangement.Center,
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                CircularProgressIndicator()
                                Spacer(modifier = Modifier.height(16.dp))
                                Text("Inspecting host, Safe Browsing hashes, and TLS...")
                            }
                        }
                    }
                    is ActiveScreen.VerdictView -> {
                        VerdictScreen(
                            report = screen.report,
                            isBusyAction = state.isBusyAction,
                            useHardenedWebView = state.settings.useHardenedInAppWebView,
                            showDeepIntelConfirm = state.showDeepIntelConfirm,
                            showPublicScanConfirm = state.showPublicScanConfirm,
                            onBack = viewModel::returnHome,
                            onRetry = {
                                viewModel.inspectUrl(
                                    screen.report.rawUrl,
                                    screen.report.intakeSource,
                                    bypassCache = true,
                                )
                            },
                            onExpandBitly = viewModel::expandBitly,
                            onOpenExternalBrowser = {
                                val launched = BrowserHandoffManager.openExternally(
                                    this,
                                    screen.report.sanitizedUrl,
                                )
                                if (!launched) {
                                    viewModel.reportActionMessage("No external browser found; opening hardened view.")
                                    viewModel.openHardenedWebView(screen.report)
                                }
                            },
                            onOpenProtectedWebView = { viewModel.openHardenedWebView(screen.report) },
                            onRequestDeepUrlIntel = { viewModel.requestDeepUrlIntelConfirm(true) },
                            onDismissDeepUrlIntel = { viewModel.requestDeepUrlIntelConfirm(false) },
                            onConfirmDeepUrlIntel = viewModel::confirmDeepUrlIntel,
                            onRequestPublicScan = { viewModel.requestPublicScanConfirm(true) },
                            onDismissPublicScan = { viewModel.requestPublicScanConfirm(false) },
                            onConfirmPublicScan = viewModel::confirmPublicRootScan,
                        )
                    }
                    is ActiveScreen.HardenedBrowser -> {
                        HardenedWebViewScreen(
                            initialUrl = screen.url,
                            allowedHost = screen.host,
                            initialJavaScriptEnabled = screen.jsEnabled,
                            onCrossDomainNavigation = { nextUrl ->
                                viewModel.inspectUrl(nextUrl, LinkIntakeSource.BROWSER_INTENT)
                            },
                            onClose = viewModel::returnHome,
                        )
                    }
                }

                if (state.showSettingsDialog) {
                    SettingsDialog(
                        current = state.settings,
                        onDismiss = { viewModel.toggleSettingsDialog(false) },
                        onSave = viewModel::saveSettings,
                        onClearCache = viewModel::clearLocalCache,
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val payload = IntentIntakeParser.parse(intent) ?: return
        viewModel.inspectUrl(payload.rawText, payload.source)
    }
}
