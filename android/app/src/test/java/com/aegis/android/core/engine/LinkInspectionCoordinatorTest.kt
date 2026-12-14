package com.aegis.android.core.engine

import com.aegis.android.core.auth.DebugTokenAuthProvider
import com.aegis.android.core.cache.HostReputationCache
import com.aegis.android.core.model.Action
import com.aegis.android.core.model.LinkIntakeSource
import com.aegis.android.core.model.Verdict
import com.aegis.android.core.network.AegisApiClient
import com.aegis.android.core.network.TransportInspector
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class LinkInspectionCoordinatorTest {

    private lateinit var server: MockWebServer
    private lateinit var coordinator: LinkInspectionCoordinator
    private lateinit var cache: HostReputationCache
    private val recordedPaths = mutableListOf<String>()

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        val store = object : HostReputationCache.CacheStore {
            val data = mutableMapOf<String, String>()
            override fun get(key: String): String? = data[key]
            override fun put(key: String, value: String) { data[key] = value }
            override fun remove(key: String) { data.remove(key) }
            override fun clear() { data.clear() }
        }
        cache = HostReputationCache(ByteArray(32) { 1 }, store)
        val client = AegisApiClient(
            baseUrlSupplier = { server.url("/").toString().trimEnd('/') },
            authTokenProvider = DebugTokenAuthProvider { "test-local-token-32-chars-minimum-1234" },
        )
        coordinator = LinkInspectionCoordinator(
            localRiskEngine = LocalRiskEngine(),
            hostCache = cache,
            apiClient = client,
            transportInspector = TransportInspector(),
        )
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun `prefix collision alone does not block while exact 32-byte digest match blocks`() = runTest {
        val targetUrl = "https://malware.example.org/dropper.bin#secret"
        val exprSet = SafeBrowsingHasher.generateForUrl(targetUrl)!!
        val prefix = exprSet.prefixes.first()
        val exactFull = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256")
                .digest("malware.example.org/dropper.bin".toByteArray(Charsets.UTF_8)),
        )
        // Colliding fake full digest sharing the same 4-byte prefix
        val prefixBytes = Base64.getDecoder().decode(prefix)
        val collisionBytes = ByteArray(32) { i -> if (i < 4) prefixBytes[i] else 0x55 }
        val collisionFull = Base64.getEncoder().encodeToString(collisionBytes)

        var returnExactMatch = false

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                recordedPaths += request.path.orEmpty()
                assertEquals("Bearer test-local-token-32-chars-minimum-1234", request.getHeader("Authorization"))
                return when (request.path) {
                    "/v1/check" -> MockResponse().setResponseCode(200).setBody(
                        """{"scope":"HOST_ONLY","domain":"malware.example.org","verdict":"LOW_RISK","action":"CONTINUE_CHECKS","reasons":["NO_HOST_MATCH"],"reputation":"NO_MATCH","ttlSeconds":300,"evidence":{"google":"NO_MATCH","dns":"DISABLED","radar":"DISABLED","intel":"DISABLED","threatdb":"NO_MATCH"}}""",
                    )
                    "/v1/url-hashes" -> MockResponse().setResponseCode(200).setBody(
                        """{"scope":"URL_HASHES","prefixCount":${exprSet.prefixes.size},"matches":[{"full":"$collisionFull","threat":"MALWARE"}],"ttlSeconds":300}""",
                    )
                    "/v1/threat-hashes" -> {
                        val candidate = if (returnExactMatch) exactFull else collisionFull
                        MockResponse().setResponseCode(503).setBody(
                            """{"error":"THREAT_FEEDS_UNAVAILABLE","scope":"THREAT_DB_HASHES","prefixCount":${exprSet.prefixes.size},"matches":[{"full":"$candidate","threat":"MALWARE","source":"urlhaus"}],"ttlSeconds":0}""",
                        )
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        // 1. Prefix collision + 503 THREAT_FEEDS_UNAVAILABLE must HOLD (never block on prefix alone, never clear on 503)
        val holdReport = coordinator.inspect(targetUrl, LinkIntakeSource.SHARE_SHEET, enableProbe = false)
        assertEquals(Action.HOLD, holdReport.action)
        assertEquals(Verdict.UNABLE_TO_VERIFY, holdReport.verdict)
        assertFalse(holdReport.sanitizedUrl.contains("secret"))

        // 2. Exact match inside 503 THREAT_FEEDS_UNAVAILABLE must still BLOCK!
        returnExactMatch = true
        val blockReport = coordinator.inspect(targetUrl, LinkIntakeSource.SHARE_SHEET, enableProbe = false, bypassCache = true)
        assertEquals(Action.BLOCK, blockReport.action)
        assertEquals(Verdict.HIGH_RISK, blockReport.verdict)
        assertTrue(blockReport.reasons.contains("THREAT_DB_URLHAUS"))
    }

    @Test
    fun `bitly short links hold until explicit tap expansion`() = runTest {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val body = request.body.readUtf8()
                assertTrue(body.contains("\"bitlyCode\":\"Demo\""))
                assertTrue(body.contains("\"userInitiated\":true"))
                return MockResponse().setResponseCode(200).setBody(
                    """{"scope":"HOST_ONLY","domain":"evil-phish.example.net","verdict":"HIGH_RISK","action":"BLOCK","reasons":["SOCIAL_ENGINEERING"],"reputation":"MATCH","ttlSeconds":0,"evidence":{"google":"MATCH","dns":"DISABLED","radar":"DISABLED","intel":"DISABLED","threatdb":"NO_MATCH"},"attribution":{"label":"Advisory provided by Google","url":"https://developers.google.com/safe-browsing/v4/advisory"}}""",
                )
            }
        }

        val initial = coordinator.inspect("https://bit.ly/Demo", LinkIntakeSource.BROWSER_INTENT, enableProbe = false)
        assertEquals(Action.HOLD, initial.action)
        assertTrue(initial.canExpandBitly)
        assertEquals("Demo", initial.bitlyCode)
        assertEquals(0, server.requestCount) // Never auto-expands!

        val expanded = coordinator.expandBitlyAndInspect("Demo", LinkIntakeSource.BROWSER_INTENT, enableProbe = false)
        assertEquals(Action.BLOCK, expanded.action)
        assertEquals("evil-phish.example.net", expanded.asciiHost)
        assertNotNull(expanded.attribution)
        assertEquals(0, expanded.ttlSeconds)
    }
}
