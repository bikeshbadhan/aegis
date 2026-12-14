package com.aegis.android.core.cache

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.aegis.android.core.engine.LocalRiskEngine
import com.aegis.android.core.model.Action
import com.aegis.android.core.model.EvidenceBreakdown
import com.aegis.android.core.model.Verdict
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

@Serializable
data class CachedHostVerdict(
    val verdict: String,
    val action: String,
    val reasons: List<String>,
    val googleEvidence: String,
    val dnsEvidence: String,
    val radarEvidence: String,
    val intelEvidence: String,
    val threatDbEvidence: String,
    val attributionLabel: String? = null,
    val attributionUrl: String? = null,
    val expiresAtMs: Long,
    val ruleVersion: Int,
)

/**
 * Privacy-preserving host reputation cache.
 * Keys entries by an HMAC-SHA256 digest of the normalized ASCII hostname so browsing history
 * is not stored in plaintext, enforces TTL <= 900s, and skips TTL == 0 or incomplete results.
 */
class HostReputationCache(
    private val keyBytes: ByteArray,
    private val store: CacheStore,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    interface CacheStore {
        fun get(key: String): String?
        fun put(key: String, value: String)
        fun remove(key: String)
        fun clear()
    }

    private val json = Json { ignoreUnknownKeys = true }

    fun get(asciiHost: String): CachedHostVerdict? {
        val cacheKey = digestHost(asciiHost)
        val raw = store.get(cacheKey) ?: return null
        val entry = runCatching { json.decodeFromString<CachedHostVerdict>(raw) }.getOrNull()
        val now = clockMs()
        if (entry == null || entry.ruleVersion != LocalRiskEngine.RULE_VERSION || entry.expiresAtMs <= now) {
            store.remove(cacheKey)
            return null
        }
        return entry
    }

    fun put(
        asciiHost: String,
        ttlSeconds: Int,
        verdict: Verdict,
        action: Action,
        reasons: List<String>,
        evidence: EvidenceBreakdown,
        attributionLabel: String? = null,
        attributionUrl: String? = null,
        requestTimestampMs: Long = clockMs(),
    ) {
        // README contract: skip zero-TTL entries and never cache incomplete or short-code results.
        if (ttlSeconds <= 0 || verdict == Verdict.UNABLE_TO_VERIFY) return
        val cappedTtl = minOf(ttlSeconds, 900)
        val expiresAtMs = requestTimestampMs + cappedTtl * 1000L
        if (expiresAtMs <= clockMs()) return

        val entry = CachedHostVerdict(
            verdict = verdict.name,
            action = action.name,
            reasons = reasons,
            googleEvidence = evidence.google,
            dnsEvidence = evidence.dns,
            radarEvidence = evidence.radar,
            intelEvidence = evidence.intel,
            threatDbEvidence = evidence.threatdb,
            attributionLabel = attributionLabel,
            attributionUrl = attributionUrl,
            expiresAtMs = expiresAtMs,
            ruleVersion = LocalRiskEngine.RULE_VERSION,
        )
        store.put(digestHost(asciiHost), json.encodeToString(entry))
    }

    fun clearAll() = store.clear()

    internal fun digestHost(asciiHost: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        val payload = "${LocalRiskEngine.RULE_VERSION}:${asciiHost.lowercase()}".toByteArray(Charsets.UTF_8)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(payload))
    }

    companion object {
        fun createAndroid(context: Context): HostReputationCache {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val prefs: SharedPreferences = EncryptedSharedPreferences.create(
                context,
                "aegis_host_cache_v1",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
            val keyPref = "__device_hmac_key__"
            val existing = prefs.getString(keyPref, null)
            val keyBytes = if (existing != null) {
                Base64.getDecoder().decode(existing)
            } else {
                ByteArray(32).also { bytes ->
                    SecureRandom().nextBytes(bytes)
                    prefs.edit().putString(keyPref, Base64.getEncoder().encodeToString(bytes)).apply()
                }
            }
            val store = object : CacheStore {
                override fun get(key: String): String? = prefs.getString("h:$key", null)
                override fun put(key: String, value: String) {
                    prefs.edit().putString("h:$key", value).apply()
                }
                override fun remove(key: String) {
                    prefs.edit().remove("h:$key").apply()
                }
                override fun clear() {
                    val savedKey = prefs.getString(keyPref, null)
                    prefs.edit().clear().apply()
                    if (savedKey != null) prefs.edit().putString(keyPref, savedKey).apply()
                }
            }
            return HostReputationCache(keyBytes, store)
        }
    }
}
