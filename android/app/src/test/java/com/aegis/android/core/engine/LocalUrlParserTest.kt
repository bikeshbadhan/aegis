package com.aegis.android.core.engine

import com.aegis.android.core.model.UrlParseOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalUrlParserTest {

    @Test
    fun `extracts url from shared sms text and strips fragment`() {
        val shared = "Your package needs confirmation: https://Example.ORG/track/123?id=9#oauth=secret-token! Reply STOP"
        val extracted = LocalUrlParser.extractCandidate(shared)
        assertEquals("https://Example.ORG/track/123?id=9#oauth=secret-token", extracted)

        val parsed = LocalUrlParser.parse(extracted!!) as UrlParseOutcome.Valid
        assertEquals("example.org", parsed.link.asciiHost)
        assertEquals("https://example.org/track/123?id=9", parsed.link.sanitizedUrl)
        assertFalse(parsed.link.sanitizedUrl.contains("secret-token"))
    }

    @Test
    fun `blocks dangerous non-http schemes`() {
        val jsOutcome = LocalUrlParser.parse("javascript:alert(1)")
        assertTrue(jsOutcome is UrlParseOutcome.DangerousScheme)
        assertEquals("javascript", (jsOutcome as UrlParseOutcome.DangerousScheme).scheme)

        val fileOutcome = LocalUrlParser.parse("file:///etc/passwd")
        assertTrue(fileOutcome is UrlParseOutcome.DangerousScheme)
    }

    @Test
    fun `extracts bitly code only for plain single-segment bitly urls`() {
        val plain = (LocalUrlParser.parse("https://bit.ly/DemoCode_1") as UrlParseOutcome.Valid).link
        assertTrue(plain.isShortener)
        assertEquals("DemoCode_1", plain.bitlyCode)

        val withQuery = (LocalUrlParser.parse("https://bit.ly/Demo?token=abc") as UrlParseOutcome.Valid).link
        assertTrue(withQuery.isShortener)
        assertNull(withQuery.bitlyCode)

        val multiPath = (LocalUrlParser.parse("https://bit.ly/a/b") as UrlParseOutcome.Valid).link
        assertNull(multiPath.bitlyCode)
    }

    @Test
    fun `detects userinfo ip literal and sensitive reset tokens`() {
        val link = (LocalUrlParser.parse("http://paypal.com@192.0.2.10:8080/reset?token=one-time") as UrlParseOutcome.Valid).link
        assertTrue(link.hasUserInfo)
        assertTrue(link.isIpLiteral)
        assertTrue(link.hasNonStandardPort)
        assertTrue(link.isHttpOnly)
        assertTrue(link.isSensitiveCredentialLink)
        assertNotNull(link.port)

        val localhostLink = (LocalUrlParser.parse("http://localhost:8787/health") as UrlParseOutcome.Valid).link
        assertTrue(localhostLink.isPrivateOrLocalHost)
        assertEquals("localhost", localhostLink.asciiHost)
        assertNull(SafeBrowsingHasher.generateForUrl("http://localhost:8787/health"))
    }
}
