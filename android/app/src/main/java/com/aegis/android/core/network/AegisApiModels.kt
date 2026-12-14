package com.aegis.android.core.network

import kotlinx.serialization.Serializable

@Serializable
data class HealthResponse(
    val status: String,
    val version: Int,
)

@Serializable
data class ApiErrorResponse(
    val error: String,
    val action: String? = null,
)

@Serializable
data class CheckDomainRequest(
    val domain: String,
)

@Serializable
data class CheckBitlyRequest(
    val bitlyCode: String,
    val userInitiated: Boolean = true,
)

@Serializable
data class CheckEvidenceDto(
    val google: String = "UNAVAILABLE",
    val dns: String = "DISABLED",
    val radar: String = "DISABLED",
    val intel: String = "DISABLED",
    val threatdb: String = "DISABLED",
)

@Serializable
data class AttributionDto(
    val label: String,
    val url: String,
)

@Serializable
data class CheckResponse(
    val scope: String,
    val domain: String? = null,
    val verdict: String,
    val action: String,
    val reasons: List<String>,
    val evidence: CheckEvidenceDto? = null,
    val reputation: String,
    val ttlSeconds: Int = 0,
    val attribution: AttributionDto? = null,
)

@Serializable
data class PrefixesRequest(
    val prefixes: List<String>,
)

@Serializable
data class UrlHashCandidateDto(
    val full: String,
    val threat: String,
)

@Serializable
data class UrlHashesResponse(
    val scope: String,
    val prefixCount: Int,
    val matches: List<UrlHashCandidateDto> = emptyList(),
    val ttlSeconds: Int = 0,
)

@Serializable
data class ThreatHashCandidateDto(
    val full: String,
    val threat: String,
    val source: String,
)

@Serializable
data class ThreatHashesResponse(
    val error: String? = null,
    val scope: String = "THREAT_DB_HASHES",
    val prefixCount: Int = 0,
    val matches: List<ThreatHashCandidateDto> = emptyList(),
    val ttlSeconds: Int = 0,
)

@Serializable
data class UrlIntelRequest(
    val url: String,
    val userInitiated: Boolean = true,
    val sendFullUrl: Boolean = true,
)

@Serializable
data class UrlIntelEvidenceDto(
    val urlIntel: String = "UNAVAILABLE",
)

@Serializable
data class UrlIntelResponse(
    val scope: String,
    val domain: String,
    val verdict: String,
    val action: String,
    val reasons: List<String> = emptyList(),
    val reputation: String,
    val ttlSeconds: Int = 0,
    val evidence: UrlIntelEvidenceDto? = null,
)

@Serializable
data class PublicRootScanRequest(
    val domain: String,
    val userInitiated: Boolean = true,
    val publishPublicly: Boolean = true,
)

@Serializable
data class PublicUrlScanRequest(
    val url: String,
    val userInitiated: Boolean = true,
    val publishPublicly: Boolean = true,
    val scanFullUrl: Boolean = true,
)

@Serializable
data class PublicScanPollDomainRequest(
    val domain: String,
    val ticket: String,
)

@Serializable
data class PublicScanPollUrlRequest(
    val url: String,
    val ticket: String,
)

@Serializable
data class PublicScanPendingResponse(
    val ticket: String,
    val status: String,
    val visibility: String,
    val action: String,
)

@Serializable
data class PublicScanCompleteResponse(
    val status: String,
    val scope: String,
    val domain: String,
    val visibility: String,
    val signal: String,
    val action: String,
)
