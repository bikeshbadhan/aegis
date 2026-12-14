package com.aegis.android.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class SafeBrowsingHasherTest {

    @Test
    fun `canonicalization matches backend threat-db test vector`() {
        val url = "https://MALWARE.example.org/a/../dropper.bin#ignored"
        val canonical = SafeBrowsingHasher.canonicalUrlExpression(url)
        assertNotNull(canonical)
        assertEquals("malware.example.org/dropper.bin", canonical!!.first)
        assertEquals("malware.example.org", canonical.second)

        val expectedDigest = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256")
                .digest("malware.example.org/dropper.bin".toByteArray(Charsets.UTF_8)),
        )
        val generated = SafeBrowsingHasher.generateForUrl(url)!!
        assertTrue(generated.fullDigests.contains(expectedDigest))
        assertTrue(generated.prefixes.all { Regex("""^[A-Za-z0-9+/]{5}[AQgw]==$""").matches(it) })
        assertTrue(generated.expressions.size in 1..30)
    }
}
