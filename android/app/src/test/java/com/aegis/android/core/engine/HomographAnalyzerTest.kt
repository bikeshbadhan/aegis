package com.aegis.android.core.engine

import com.aegis.android.core.model.FindingSeverity
import org.junit.Assert.assertTrue
import org.junit.Test

class HomographAnalyzerTest {

    @Test
    fun `detects mixed script cyrillic homograph spoofing paypal`() {
        // Cyrillic 'а' (\u0430) in pаypal.com
        val display = "p\u0430ypal.com"
        val ascii = LocalUrlParser.toAsciiHostname(display)!!
        val findings = HomographAnalyzer.analyze(display, ascii)

        assertTrue(findings.any { it.code == "MIXED_SCRIPT_IDN" })
        assertTrue(findings.any { it.code == "UNICODE_HOMOGRAPH_BRAND" })
    }

    @Test
    fun `blocks hidden zero width unicode formatting characters`() {
        val findings = HomographAnalyzer.analyze("pay\u200Bpal.com", "paypal.com")
        assertTrue(findings.any { it.code == "INVISIBLE_UNICODE_CHARS" && it.severity == FindingSeverity.BLOCK })
    }

    @Test
    fun `detects digit and hyphen lookalikes and brand keywords`() {
        val lookalike = HomographAnalyzer.analyze("paypa1.com", "paypa1.com")
        assertTrue(lookalike.any { it.code == "POSSIBLE_BRAND_IMPERSONATION" })

        val keyword = HomographAnalyzer.analyze("paypal-secure-login.example.org", "paypal-secure-login.example.org")
        assertTrue(keyword.any { it.code == "BRAND_AND_ACCOUNT_TERMS" })
    }

    @Test
    fun `clean ascii domain produces no warnings`() {
        val findings = HomographAnalyzer.analyze("example.org", "example.org")
        assertTrue(findings.isEmpty())
    }
}
