package com.aegis.android.core.config

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.aegis.android.BuildConfig

data class AegisSettings(
    val baseUrl: String = BuildConfig.DEFAULT_BASE_URL,
    val debugBearerToken: String = BuildConfig.DEBUG_AEGIS_TOKEN,
    val enableRedirectAndTlsProbe: Boolean = true,
    val useHardenedInAppWebView: Boolean = false,
)

class SettingsRepository(private val prefs: SharedPreferences) {

    fun load(): AegisSettings = AegisSettings(
        baseUrl = prefs.getString(KEY_BASE_URL, BuildConfig.DEFAULT_BASE_URL)
            ?.trim()?.takeIf { it.isNotEmpty() } ?: BuildConfig.DEFAULT_BASE_URL,
        debugBearerToken = prefs.getString(KEY_TOKEN, BuildConfig.DEBUG_AEGIS_TOKEN)
            ?: BuildConfig.DEBUG_AEGIS_TOKEN,
        enableRedirectAndTlsProbe = prefs.getBoolean(KEY_PROBE, true),
        useHardenedInAppWebView = prefs.getBoolean(KEY_WEBVIEW, false),
    )

    fun save(settings: AegisSettings) {
        prefs.edit()
            .putString(KEY_BASE_URL, settings.baseUrl.trim().trimEnd('/'))
            .putString(KEY_TOKEN, settings.debugBearerToken.trim())
            .putBoolean(KEY_PROBE, settings.enableRedirectAndTlsProbe)
            .putBoolean(KEY_WEBVIEW, settings.useHardenedInAppWebView)
            .apply()
    }

    companion object {
        private const val KEY_BASE_URL = "base_url"
        private const val KEY_TOKEN = "debug_token"
        private const val KEY_PROBE = "enable_probe"
        private const val KEY_WEBVIEW = "use_webview"

        fun create(context: Context): SettingsRepository {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val prefs = EncryptedSharedPreferences.create(
                context,
                "aegis_settings_v1",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
            return SettingsRepository(prefs)
        }
    }
}
