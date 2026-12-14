package com.aegis.android.core.engine

import com.aegis.android.core.model.ParsedLink
import com.aegis.android.core.model.UrlParseOutcome
import java.net.IDN
import java.net.URI

/**
 * Parses and normalizes user-supplied, shared, QR, or intent URLs strictly on-device.
 * Strips URL fragments locally and classifies shorteners, credentialed links, and unsafe schemes.
 */
object LocalUrlParser {

    private val urlExtractionRegex = Regex(
        """https?://[^\s<>"'\])]+""",
        RegexOption.IGNORE_CASE,
    )

    private val schemeRegex = Regex("""^\s*([a-zA-Z][a-zA-Z0-9+.-]*):""")
    private val ipv4Regex = Regex("""^(?:\d{1,3}\.){3}\d{1,3}$""")
    private val ipv6BracketRegex = Regex("""^\[[0-9a-fA-F:]+(?:%25[a-zA-Z0-9._-]+)?\]$""")
    private val asciiLabelRegex = Regex("""^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$""")
    private val bitlyCodeRegex = Regex("""^[A-Za-z0-9_-]{1,64}$""")
    private val sensitiveParamRegex = Regex(
        """(?:^|[&?])(?:token|code|otp|reset|auth|session|sid|ticket|invite|magic|key|secret|password|passwd|sig|signature)=""",
        RegexOption.IGNORE_CASE,
    )
    private val sensitivePathRegex = Regex(
        """/(?:reset|verify|signin|sign-in|login|auth|oauth|callback|magic|invite|activate|confirm)(?:/|$)""",
        RegexOption.IGNORE_CASE,
    )
    private val uuidRegex = Regex("""[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}""", RegexOption.IGNORE_CASE)
    private val longHexOrTokenLabelRegex = Regex("""^[a-z0-9_-]{24,}$""", RegexOption.IGNORE_CASE)

    /** Matches the backend shortener list in src/input.ts. */
    val knownShorteners: Set<String> = setOf(
        "bit.ly",
        "bitly.com",
        "tinyurl.com",
        "t.co",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
        "goo.gl",
        "lnkd.in",
        "youtu.be",
        "forms.gle",
        "amzn.to",
    )

    /** Extract the first candidate URL from shared message text without keeping surrounding SMS text. */
    fun extractCandidate(rawText: String): String? {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return null

        val match = urlExtractionRegex.find(trimmed)?.value
        if (match != null) {
            return match.trimEnd('.', ',', ';', '!', '?', ')')
        }

        val schemeMatch = schemeRegex.find(trimmed)
        if (schemeMatch != null) {
            return trimmed
        }

        // Support bare domain paste (e.g. "paypa1.com" or "example.org/login")
        if (!trimmed.contains(' ') && trimmed.contains('.')) {
            return "https://$trimmed"
        }
        return null
    }

    fun parse(rawInput: String): UrlParseOutcome {
        val candidate = rawInput.trim()
        if (candidate.isEmpty() || candidate.length > 4096) {
            return UrlParseOutcome.Invalid("EMPTY_OR_TOO_LONG", rawInput)
        }
        if (candidate.any { it < ' ' || it == '\u007f' || it == '\\' }) {
            return UrlParseOutcome.Invalid("UNSAFE_CONTROL_CHARACTERS", rawInput)
        }

        val detectedScheme = schemeRegex.find(candidate)?.groupValues?.getOrNull(1)?.lowercase()
        if (detectedScheme == null) {
            return UrlParseOutcome.Invalid("MISSING_SCHEME", rawInput)
        }
        if (detectedScheme != "http" && detectedScheme != "https") {
            return UrlParseOutcome.DangerousScheme(detectedScheme, rawInput)
        }

        val uri = try {
            URI(candidate)
        } catch (_: Exception) {
            return UrlParseOutcome.Invalid("MALFORMED_URI", rawInput)
        }

        val authority = uri.rawAuthority
        if (authority.isNullOrBlank()) {
            return UrlParseOutcome.Invalid("MISSING_AUTHORITY", rawInput)
        }
        val hasUserInfo = authority.contains('@') || !uri.rawUserInfo.isNullOrEmpty()

        // Extract raw host string cleanly without userinfo or port
        val hostPort = authority.substringAfterLast('@')
        val rawHost = extractHostFromAuthority(hostPort)
            ?: return UrlParseOutcome.Invalid("INVALID_HOST", rawInput)

        val port = extractPortFromAuthority(hostPort)
        if (port != null && (port < 1 || port > 65535)) {
            return UrlParseOutcome.Invalid("INVALID_PORT", rawInput)
        }

        val isIpv6 = ipv6BracketRegex.matches(rawHost)
        val isIpv4 = !isIpv6 && isValidIpv4(rawHost)
        val isIpLiteral = isIpv4 || isIpv6

        val displayHost = rawHost.lowercase().trimEnd('.')
        val asciiHost = if (isIpLiteral) {
            displayHost
        } else {
            toAsciiHostname(displayHost, allowLocalhost = true)
                ?: return UrlParseOutcome.Invalid("INVALID_IDNA_HOST", rawInput)
        }

        val isPrivate = isIpLiteral || isPrivateOrReservedHost(asciiHost)
        val standardPort = if (detectedScheme == "http") 80 else 443
        val hasNonStandardPort = port != null && port != standardPort

        val rawPath = uri.rawPath.orEmpty().ifEmpty { "/" }
        val rawQuery = uri.rawQuery?.takeIf { it.isNotEmpty() }?.let { "?$it" }.orEmpty()
        val pathAndQuery = rawPath + rawQuery

        // Strip #fragment locally so client anchors / OAuth state never leave the device.
        val portSuffix = if (port != null && port != standardPort) ":$port" else ""
        val sanitizedUrl = "$detectedScheme://$asciiHost$portSuffix$pathAndQuery"

        val isShortener = !isIpLiteral && isKnownShortenerHost(asciiHost)
        val bitlyCode = extractPlainBitlyCode(
            asciiHost = asciiHost,
            rawPath = rawPath,
            rawQuery = uri.rawQuery,
            hasUserInfo = hasUserInfo,
            hasNonStandardPort = port != null,
            hasFragment = !uri.rawFragment.isNullOrEmpty(),
        )

        val isSensitive = hasUserInfo ||
            sensitiveParamRegex.containsMatchIn(pathAndQuery) ||
            sensitivePathRegex.containsMatchIn(rawPath)

        val hasPrivateHostId = !isIpLiteral && hasSensitiveHostIdentifier(asciiHost)

        return UrlParseOutcome.Valid(
            ParsedLink(
                originalInput = rawInput,
                sanitizedUrl = sanitizedUrl,
                scheme = detectedScheme,
                asciiHost = asciiHost,
                displayHost = displayHost,
                port = port,
                pathAndQuery = pathAndQuery,
                isHttpOnly = detectedScheme == "http",
                hasUserInfo = hasUserInfo,
                hasNonStandardPort = hasNonStandardPort,
                isIpLiteral = isIpLiteral,
                isPrivateOrLocalHost = isPrivate,
                isShortener = isShortener,
                bitlyCode = bitlyCode,
                isSensitiveCredentialLink = isSensitive,
                hasLikelyPrivateHostIdentifier = hasPrivateHostId,
            ),
        )
    }

    fun toAsciiHostname(host: String, allowLocalhost: Boolean = false): String? {
        val trimmed = host.trim().trimEnd('.').lowercase()
        if (trimmed.isEmpty() || trimmed.length > 253) return null
        val ascii = try {
            IDN.toASCII(trimmed, IDN.USE_STD3_ASCII_RULES or IDN.ALLOW_UNASSIGNED).lowercase()
        } catch (_: Exception) {
            return null
        }
        val hasDotOrLocalhost = ascii.contains('.') || (allowLocalhost && ascii == "localhost")
        if (ascii.isEmpty() || ascii.length > 253 || !hasDotOrLocalhost) return null
        val labels = ascii.split('.')
        if (labels.any { !asciiLabelRegex.matches(it) }) return null
        return ascii
    }

    fun isKnownShortenerHost(asciiHost: String): Boolean {
        val h = asciiHost.lowercase()
        return knownShorteners.any { s -> h == s || h.endsWith(".$s") }
    }

    private fun extractPlainBitlyCode(
        asciiHost: String,
        rawPath: String,
        rawQuery: String?,
        hasUserInfo: Boolean,
        hasNonStandardPort: Boolean,
        hasFragment: Boolean,
    ): String? {
        if (asciiHost != "bit.ly" && asciiHost != "www.bit.ly") return null
        if (hasUserInfo || hasNonStandardPort || !rawQuery.isNullOrEmpty() || hasFragment) return null
        val trimmed = rawPath.removePrefix("/")
        if (trimmed.isEmpty() || trimmed.contains('/')) return null
        return if (bitlyCodeRegex.matches(trimmed)) trimmed else null
    }

    private fun extractHostFromAuthority(hostPort: String): String? {
        if (hostPort.isEmpty()) return null
        if (hostPort.startsWith('[')) {
            val end = hostPort.indexOf(']')
            if (end <= 1) return null
            return hostPort.substring(0, end + 1)
        }
        val colon = hostPort.indexOf(':')
        val host = if (colon >= 0) hostPort.substring(0, colon) else hostPort
        return host.takeIf { it.isNotEmpty() }
    }

    private fun extractPortFromAuthority(hostPort: String): Int? {
        val afterHost = if (hostPort.startsWith('[')) {
            val end = hostPort.indexOf(']')
            if (end < 0) return null
            hostPort.substring(end + 1)
        } else {
            val colon = hostPort.indexOf(':')
            if (colon < 0) "" else hostPort.substring(colon)
        }
        if (afterHost.isEmpty()) return null
        if (!afterHost.startsWith(':')) return null
        return afterHost.substring(1).toIntOrNull()
    }

    private fun isValidIpv4(host: String): Boolean {
        if (!ipv4Regex.matches(host)) return false
        return host.split('.').all { octet ->
            val n = octet.toIntOrNull() ?: return@all false
            n in 0..255
        }
    }

    private fun isPrivateOrReservedHost(asciiHost: String): Boolean {
        if (asciiHost == "localhost" || asciiHost.endsWith(".localhost")) return true
        val tld = asciiHost.substringAfterLast('.')
        return tld in setOf("local", "internal", "home", "arpa", "lan", "corp", "invalid", "test")
    }

    private fun hasSensitiveHostIdentifier(asciiHost: String): Boolean {
        val labels = asciiHost.split('.')
        if (labels.size <= 2) return false
        val subdomains = labels.dropLast(2)
        return subdomains.any { label ->
            uuidRegex.containsMatchIn(label) || longHexOrTokenLabelRegex.matches(label)
        }
    }
}
