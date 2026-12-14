package com.aegis.android.core.model

enum class Verdict {
    LOW_RISK,
    SUSPICIOUS,
    HIGH_RISK,
    UNABLE_TO_VERIFY,
}

enum class Action {
    CONTINUE_CHECKS,
    WARN,
    BLOCK,
    HOLD,
}

enum class LinkIntakeSource(val label: String) {
    BROWSER_INTENT("Intercepted Link"),
    SHARE_SHEET("Shared Message"),
    QR_SCAN("QR Code"),
    MANUAL_INPUT("Manual Check"),
}

enum class FindingSeverity {
    BLOCK,
    HOLD,
    WARN,
    INFO,
}

data class LocalFinding(
    val code: String,
    val severity: FindingSeverity,
    val title: String,
    val detail: String,
)

data class ParsedLink(
    val originalInput: String,
    val sanitizedUrl: String,
    val scheme: String,
    val asciiHost: String,
    val displayHost: String,
    val port: Int?,
    val pathAndQuery: String,
    val isHttpOnly: Boolean,
    val hasUserInfo: Boolean,
    val hasNonStandardPort: Boolean,
    val isIpLiteral: Boolean,
    val isPrivateOrLocalHost: Boolean,
    val isShortener: Boolean,
    val bitlyCode: String?,
    val isSensitiveCredentialLink: Boolean,
    val hasLikelyPrivateHostIdentifier: Boolean,
)

sealed interface UrlParseOutcome {
    data class Valid(val link: ParsedLink) : UrlParseOutcome
    data class DangerousScheme(val scheme: String, val rawInput: String) : UrlParseOutcome
    data class Invalid(val reason: String, val rawInput: String) : UrlParseOutcome
}

data class EvidenceBreakdown(
    val google: String = "NOT_CHECKED",
    val dns: String = "NOT_CHECKED",
    val radar: String = "NOT_CHECKED",
    val intel: String = "NOT_CHECKED",
    val threatdb: String = "NOT_CHECKED",
    val urlIntel: String? = null,
)

data class Attribution(
    val label: String,
    val url: String,
)

data class TlsInspectionResult(
    val checked: Boolean,
    val passed: Boolean,
    val tlsVersion: String? = null,
    val cipherSuite: String? = null,
    val subjectCn: String? = null,
    val issuerCn: String? = null,
    val sanValid: Boolean? = null,
    val expiresSoon: Boolean = false,
    val warning: String? = null,
    val error: String? = null,
)

data class RedirectHop(
    val url: String,
    val asciiHost: String,
    val statusCode: Int,
    val location: String?,
    val downgradedToHttp: Boolean = false,
)

data class TransportInspectionReport(
    val executed: Boolean,
    val skippedReason: String? = null,
    val hops: List<RedirectHop> = emptyList(),
    val finalUrl: String? = null,
    val finalHost: String? = null,
    val tls: TlsInspectionResult? = null,
    val warnings: List<LocalFinding> = emptyList(),
)

data class PublicScanState(
    val status: String, // IDLE, PENDING, COMPLETE, ERROR
    val scope: String? = null, // PUBLIC_ROOT_ONLY or PUBLIC_URL
    val target: String? = null,
    val ticket: String? = null,
    val signal: String? = null,
    val action: Action? = null,
    val message: String? = null,
)

data class InspectionReport(
    val intakeSource: LinkIntakeSource,
    val rawUrl: String,
    val sanitizedUrl: String,
    val displayHost: String,
    val asciiHost: String,
    val verdict: Verdict,
    val action: Action,
    val reasons: List<String>,
    val explanations: List<LocalFinding>,
    val evidence: EvidenceBreakdown,
    val attribution: Attribution? = null,
    val ttlSeconds: Int = 0,
    val fromLocalCache: Boolean = false,
    val canExpandBitly: Boolean = false,
    val bitlyCode: String? = null,
    val canRunDeepUrlIntel: Boolean = false,
    val canRunPublicScan: Boolean = false,
    val publicScan: PublicScanState? = null,
    val transport: TransportInspectionReport? = null,
    val retryAfterSeconds: Int? = null,
    val isSensitiveCredentialLink: Boolean = false,
    val isShortener: Boolean = false,
)

/** Optional future hook for on-device ML/TFLite URL scoring without altering cloud privacy bounds. */
fun interface RiskSignalProvider {
    fun evaluate(link: ParsedLink): List<LocalFinding>
}
