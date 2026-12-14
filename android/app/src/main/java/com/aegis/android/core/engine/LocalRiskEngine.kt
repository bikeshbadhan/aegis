package com.aegis.android.core.engine

import com.aegis.android.core.model.FindingSeverity
import com.aegis.android.core.model.LocalFinding
import com.aegis.android.core.model.ParsedLink
import com.aegis.android.core.model.RiskSignalProvider

/**
 * Deterministic on-device URL risk analyzer covering non-HTTPS, IP literals, userinfo tricks,
 * non-standard ports, shorteners, credential/reset warnings, and explicit homograph checks.
 */
class LocalRiskEngine(
    private val extraProviders: List<RiskSignalProvider> = emptyList(),
) {
    companion object {
        const val RULE_VERSION = 1
    }

    fun evaluate(link: ParsedLink): List<LocalFinding> {
        val findings = mutableListOf<LocalFinding>()

        if (link.hasUserInfo) {
            findings += LocalFinding(
                code = "URL_HAS_USERINFO",
                severity = FindingSeverity.BLOCK,
                title = "Embedded username/password in URL",
                detail = "The URL uses '@' authority syntax, commonly abused to disguise the true destination host.",
            )
        }

        if (link.isIpLiteral) {
            findings += LocalFinding(
                code = "IP_LITERAL_HOST",
                severity = FindingSeverity.WARN,
                title = "Raw IP address destination",
                detail = "This link targets a numeric IP (${link.asciiHost}) rather than a verified domain name.",
            )
        } else if (link.isPrivateOrLocalHost) {
            findings += LocalFinding(
                code = "PRIVATE_OR_LOCAL_HOST",
                severity = FindingSeverity.HOLD,
                title = "Local or non-public hostname",
                detail = "'${link.asciiHost}' is a local/private network name that cannot be verified externally.",
            )
        }

        if (link.isHttpOnly) {
            findings += LocalFinding(
                code = "UNENCRYPTED_DESTINATION",
                severity = FindingSeverity.WARN,
                title = "Unencrypted HTTP connection",
                detail = "This link uses plain HTTP instead of HTTPS. Data in transit is not encrypted or server-authenticated.",
            )
        }

        if (link.hasNonStandardPort) {
            findings += LocalFinding(
                code = "NON_STANDARD_PORT",
                severity = FindingSeverity.WARN,
                title = "Non-standard network port (${link.port})",
                detail = "Web links normally use port 443 (HTTPS) or 80 (HTTP). Unusual ports warrant caution.",
            )
        }

        if (link.isShortener) {
            findings += LocalFinding(
                code = "SHORT_LINK_REQUIRES_RESOLUTION",
                severity = FindingSeverity.HOLD,
                title = "Shortened link destination unknown",
                detail = if (link.bitlyCode != null) {
                    "Shortened bit.ly links mask the final host. Tap 'Expand bit.ly link' to inspect without visiting."
                } else {
                    "Shortener '${link.asciiHost}' hides the final destination and is not expanded automatically."
                },
            )
        }

        if (link.isSensitiveCredentialLink) {
            findings += LocalFinding(
                code = "SENSITIVE_TOKEN_OR_AUTH_LINK",
                severity = FindingSeverity.INFO,
                title = "Possible sign-in or reset link",
                detail = "Background HTTP probing is paused automatically so single-use tokens or credentials are not triggered.",
            )
        }

        if (link.hasLikelyPrivateHostIdentifier) {
            findings += LocalFinding(
                code = "HOST_MAY_CONTAIN_PRIVATE_ID",
                severity = FindingSeverity.HOLD,
                title = "Hostname may contain account identifier",
                detail = "Skipped cloud hostname lookup to keep long token-like subdomain identifiers on this device.",
            )
        }

        if (!link.isIpLiteral) {
            findings += HomographAnalyzer.analyze(link.displayHost, link.asciiHost)
        }

        for (provider in extraProviders) {
            findings += provider.evaluate(link)
        }

        return findings.distinctBy { it.code }
    }
}
