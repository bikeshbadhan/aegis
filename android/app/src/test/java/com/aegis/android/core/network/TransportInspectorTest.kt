package com.aegis.android.core.network

import com.aegis.android.core.engine.LocalUrlParser
import com.aegis.android.core.model.UrlParseOutcome
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class TransportInspectorTest {

    private lateinit var server: MockWebServer

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun `skips automatic probe for sensitive reset links`() = runTest {
        val link = (LocalUrlParser.parse("https://example.org/reset?token=single-use-secret") as UrlParseOutcome.Valid).link
        val inspector = TransportInspector()
        val report = inspector.inspect(link, forceProbe = false)
        assertFalse(report.executed)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `detects cross-domain redirect to ip without auto-following blindly`() = runTest {
        server.enqueue(
            MockResponse()
                .setResponseCode(302)
                .addHeader("Location", "http://127.0.0.1:${server.port}/landing"),
        )

        val probeUrl = "http://localhost:${server.port}/start"
        val link = (LocalUrlParser.parse(probeUrl) as UrlParseOutcome.Valid).link
        val inspector = TransportInspector()
        val report = inspector.inspect(link, forceProbe = true)

        assertTrue(report.executed)
        assertEquals(1, report.hops.size)
        assertEquals(302, report.hops[0].statusCode)
        assertEquals("127.0.0.1", report.hops[0].asciiHost)
        assertTrue(report.warnings.any { it.code == "CROSS_DOMAIN_REDIRECT" })
        assertTrue(report.warnings.any { it.code == "REDIRECT_TO_NON_PUBLIC_HOST" })
    }

    @Test
    fun `follows bounded same-host redirect chain via head requests`() = runTest {
        server.enqueue(
            MockResponse()
                .setResponseCode(301)
                .addHeader("Location", "/final"),
        )
        server.enqueue(MockResponse().setResponseCode(200))

        val probeUrl = "http://localhost:${server.port}/start"
        val link = (LocalUrlParser.parse(probeUrl) as UrlParseOutcome.Valid).link
        val inspector = TransportInspector()
        val report = inspector.inspect(link, forceProbe = true)

        assertTrue(report.executed)
        assertEquals(2, report.hops.size)
        assertEquals(301, report.hops[0].statusCode)
        assertEquals(200, report.hops[1].statusCode)
        assertEquals("HEAD", server.takeRequest().method)
        assertEquals("HEAD", server.takeRequest().method)
    }
}
