package com.aegis.android.core.cache

import com.aegis.android.core.model.Action
import com.aegis.android.core.model.EvidenceBreakdown
import com.aegis.android.core.model.Verdict
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class HostReputationCacheTest {

    private class InMemoryStore : HostReputationCache.CacheStore {
        val map = mutableMapOf<String, String>()
        override fun get(key: String): String? = map[key]
        override fun put(key: String, value: String) { map[key] = value }
        override fun remove(key: String) { map.remove(key) }
        override fun clear() { map.clear() }
    }

    @Test
    fun `stores keyed digests without plaintext hostnames and enforces ttl and subdomains`() {
        var nowMs = 1_000_000L
        val store = InMemoryStore()
        val cache = HostReputationCache(ByteArray(32) { 7 }, store) { nowMs }

        cache.put(
            asciiHost = "example.org",
            ttlSeconds = 300,
            verdict = Verdict.LOW_RISK,
            action = Action.CONTINUE_CHECKS,
            reasons = listOf("NO_HOST_MATCH"),
            evidence = EvidenceBreakdown(google = "NO_MATCH"),
        )

        // Plaintext hostname must never be the cache key
        assertFalse(store.map.keys.any { it.contains("example.org") })
        assertNotNull(cache.get("example.org"))
        // Parent clearance must never satisfy a child subdomain
        assertNull(cache.get("login.example.org"))

        // Zero TTL and UNABLE_TO_VERIFY are never cached
        cache.put("zero.example.org", 0, Verdict.LOW_RISK, Action.CONTINUE_CHECKS, emptyList(), EvidenceBreakdown())
        assertNull(cache.get("zero.example.org"))
        cache.put("hold.example.org", 300, Verdict.UNABLE_TO_VERIFY, Action.HOLD, emptyList(), EvidenceBreakdown())
        assertNull(cache.get("hold.example.org"))

        // Expires strictly after TTL
        nowMs += 300_001L
        assertNull(cache.get("example.org"))
    }
}
