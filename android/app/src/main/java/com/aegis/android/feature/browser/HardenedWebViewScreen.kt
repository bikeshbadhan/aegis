package com.aegis.android.feature.browser

import android.annotation.SuppressLint
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.webkit.WebViewFeature

/**
 * Optional hardened in-app WebView for protected browsing:
 * - Disables file/content access, mixed HTTP content, popups, geolocation, and DB storage.
 * - Blocks automatic downloads and non-HTTP(S) schemes.
 * - Re-intercepts cross-domain navigations back into the AEGIS verdict pipeline.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun HardenedWebViewScreen(
    initialUrl: String,
    allowedHost: String,
    initialJavaScriptEnabled: Boolean,
    onCrossDomainNavigation: (String) -> Unit,
    onClose: () -> Unit,
) {
    var currentUrl by remember { mutableStateOf(initialUrl) }
    var jsEnabled by remember { mutableStateOf(initialJavaScriptEnabled) }
    var notice by remember { mutableStateOf<String?>(null) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            webViewRef?.apply {
                stopLoading()
                clearHistory()
                clearCache(true)
                destroy()
            }
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(modifier = Modifier.fillMaxSize()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0xFF0F172A))
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                IconButton(onClick = onClose) {
                    Icon(Icons.Default.Close, contentDescription = "Close browser", tint = Color.White)
                }
                Icon(Icons.Default.Lock, contentDescription = null, tint = Color(0xFF93C5FD))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Protected View ($allowedHost)",
                        color = Color.White,
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = currentUrl,
                        color = Color(0xFFCBD5E1),
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text("JS", color = Color.White, style = MaterialTheme.typography.labelSmall)
                Switch(
                    checked = jsEnabled,
                    onCheckedChange = { enabled ->
                        jsEnabled = enabled
                        webViewRef?.settings?.javaScriptEnabled = enabled
                        webViewRef?.reload()
                    },
                )
            }

            if (notice != null) {
                Text(
                    text = notice!!,
                    color = Color.White,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0xFFB45309))
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }

            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { context ->
                    WebView(context).apply {
                        webViewRef = this
                        settings.apply {
                            javaScriptEnabled = jsEnabled
                            javaScriptCanOpenWindowsAutomatically = false
                            allowFileAccess = false
                            allowContentAccess = false
                            @Suppress("DEPRECATION")
                            allowFileAccessFromFileURLs = false
                            @Suppress("DEPRECATION")
                            allowUniversalAccessFromFileURLs = false
                            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                            domStorageEnabled = false
                            databaseEnabled = false
                            @Suppress("DEPRECATION")
                            setGeolocationEnabled(false)
                            setSupportMultipleWindows(false)
                            if (WebViewFeature.isFeatureSupported(WebViewFeature.SAFE_BROWSING_ENABLE)) {
                                safeBrowsingEnabled = true
                            }
                        }
                        setDownloadListener { _, _, _, _, _ ->
                            notice = "File downloads are blocked in AEGIS Protected View."
                        }
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(
                                view: WebView?,
                                request: WebResourceRequest?,
                            ): Boolean {
                                val targetUri = request?.url ?: return true
                                val scheme = targetUri.scheme?.lowercase()
                                if (scheme != "http" && scheme != "https") {
                                    notice = "Blocked navigation to non-web scheme ($scheme:)."
                                    return true
                                }
                                val targetHost = targetUri.host?.lowercase() ?: return true
                                if (request.isForMainFrame && targetHost != allowedHost && !targetHost.endsWith(".$allowedHost")) {
                                    // Re-inspect cross-domain transitions before allowing navigation.
                                    onCrossDomainNavigation(targetUri.toString())
                                    return true
                                }
                                currentUrl = targetUri.toString()
                                return false
                            }
                        }
                        loadUrl(initialUrl)
                    }
                },
            )
        }
    }
}
