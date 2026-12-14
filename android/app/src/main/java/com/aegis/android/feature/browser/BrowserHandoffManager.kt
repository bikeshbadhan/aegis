package com.aegis.android.feature.browser

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.browser.customtabs.CustomTabsIntent

data class ExternalBrowserTarget(
    val packageName: String,
    val label: String,
)

/**
 * Safely hands off cleared URLs to an external browser or Custom Tab,
 * explicitly excluding AEGIS itself to prevent an infinite Default-Browser loop.
 */
object BrowserHandoffManager {

    fun discoverExternalBrowsers(context: Context): List<ExternalBrowserTarget> {
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val pm = context.packageManager
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(
                probe,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(probe, PackageManager.MATCH_ALL)
        }
        return resolved
            .asSequence()
            .mapNotNull { info ->
                val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == context.packageName) return@mapNotNull null
                ExternalBrowserTarget(
                    packageName = pkg,
                    label = info.loadLabel(pm).toString(),
                )
            }
            .distinctBy { it.packageName }
            .toList()
    }

    /**
     * Opens [url] in a Custom Tab bound to the preferred external browser package,
     * or falls back to a targeted VIEW intent excluding AEGIS. Returns false if no external browser exists.
     */
    fun openExternally(context: Context, url: String, preferredPackage: String? = null): Boolean {
        val uri = runCatching { Uri.parse(url) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") return false

        val browsers = discoverExternalBrowsers(context)
        if (browsers.isEmpty()) return false

        val chosen = preferredPackage?.let { p -> browsers.firstOrNull { it.packageName == p } }
            ?: browsers.firstOrNull { it.packageName == "com.android.chrome" }
            ?: browsers.first()

        return try {
            val customTabsIntent = CustomTabsIntent.Builder()
                .setShowTitle(true)
                .setUrlBarHidingEnabled(false)
                .build()
            customTabsIntent.intent.setPackage(chosen.packageName)
            customTabsIntent.launchUrl(context, uri)
            true
        } catch (_: Exception) {
            runCatching {
                val viewIntent = Intent(Intent.ACTION_VIEW, uri).apply {
                    addCategory(Intent.CATEGORY_BROWSABLE)
                    setPackage(chosen.packageName)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(viewIntent)
                true
            }.getOrDefault(false)
        }
    }
}
