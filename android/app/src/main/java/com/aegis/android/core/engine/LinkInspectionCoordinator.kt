package com.aegis.android.core.engine

import com.aegis.android.core.cache.HostReputationCache
import com.aegis.android.core.model.Action
import com.aegis.android.core.model.Attribution
import com.aegis.android.core.model.EvidenceBreakdown
import com.aegis.android.core.model.FindingSeverity
import com.aegis.android.core.model.InspectionReport
import com.aegis.android.core.model.LinkIntakeSource
import com.aegis.android.core.model.LocalFinding
import com.aegis.android.core.model.ParsedLink
import com.aegis.android.core.model.PublicScanState
import com.aegis.android.core.model.TransportInspectionReport
import com.aegis.android.core.model.UrlParseOutcome
import com.aegis.android.core.model.Verdict
import com.aegis.android.core.network.ApiResult
import com.aegis.android.core.network.AegisApiClient
import com.aegis.android.core.network.CheckResponse
import com.aegis.android.core.network.ThreatHashesResponse
import com.aegis.android.core.network.TransportInspector
import com.aegis.android.core.network.UrlHashesResponse
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope

/**
 * Coordinates local rules, device-keyed cache, AEGIS Worker reputation/hash checks,
 * and optional bounded OkHttp TLS/redirect analysis with strict fail-closed precedence.
 */
class LinkInspectionCoordinator(
    private val localRiskEngine: LocalRiskEngine,
    private val hostCache: HostReputationCache,
    private val apiClient: AegisApiClient,
    private val transportInspector: TransportInspector,
) {
    suspend fun inspect(
        rawInput: String,
        intakeSource: LinkIntakeSource,
        enableProbe: Boolean,
        bypassCache: Boolean = false,
    ): InspectionReport {
        val candidate = LocalUrlParser.extractCandidate(rawInput) ?: rawInput.trim()
        when (val outcome = LocalUrlParser.parse(candidate)) {
            is UrlParseOutcome.DangerousScheme -> {
                val finding = LocalFinding(
                    code = "DANGEROUS_SCHEME_${outcome.scheme.uppercase()}",
                    severity = FindingSeverity.BLOCK,
                    title = "Blocked non-web link scheme (${outcome.scheme}:)",
                    detail = "AEGIS only permits HTTP/HTTPS navigation. Links using '${outcome.scheme}:' can execute local handlers or scripts.",
                )
                return InspectionReport(
                    intakeSource = intakeSource,
                    rawUrl = rawInput,
                    sanitizedUrl = candidate,
                    displayHost = outcome.scheme,
                    asciiHost = outcome.scheme,
                    verdict = Verdict.HIGH_RISK,
                    action = Action.BLOCK,
                    reasons = listOf(finding.code),
                    explanations = listOf(finding),
                    evidence = EvidenceBreakdown(),
                )
            }
            is UrlParseOutcome.Invalid -> {
                val finding = LocalFinding(
                    code = outcome.reason,
                    severity = FindingSeverity.HOLD,
                    title = "Invalid or unsupported link",
                    detail = "AEGIS could not safely parse this link (${outcome.reason}). Navigation is held closed.",
                )
                return InspectionReport(
                    intakeSource = intakeSource,
                    rawUrl = rawInput,
                    sanitizedUrl = candidate,
                    displayHost = candidate,
                    asciiHost = "",
                    verdict = Verdict.UNABLE_TO_VERIFY,
                    action = Action.HOLD,
                    reasons = listOf(outcome.reason),
                    explanations = listOf(finding),
                    evidence = EvidenceBreakdown(),
                )
            }
            is UrlParseOutcome.Valid -> {
                return inspectParsedLink(outcome.link, intakeSource, enableProbe, bypassCache)
            }
        }
    }

    private suspend fun inspectParsedLink(
        link: ParsedLink,
        intakeSource: LinkIntakeSource,
        enableProbe: Boolean,
        bypassCache: Boolean,
    ): InspectionReport = coroutineScope {
        val localFindings = localRiskEngine.evaluate(link).toMutableList()

        // Shorteners & non-public/sensitive hosts never get cleared without explicit expansion/checks.
        if (link.isShortener || link.isPrivateOrLocalHost || link.hasLikelyPrivateHostIdentifier) {
            return@coroutineScope buildReport(
                link = link,
                intakeSource = intakeSource,
                localFindings = localFindings,
                hostResponse = null,
                urlHashes = null,
                threatHashes = null,
                transport = TransportInspectionReport(
                    executed = false,
                    skippedReason = "Cloud lookup and active probing skipped for shortener or private host.",
                ),
                fromCache = false,
                retryAfter = null,
            )
        }

        val requestStartedMs = System.currentTimeMillis()
        val cached = if (!bypassCache) hostCache.get(link.asciiHost) else null
        val exprSet = SafeBrowsingHasher.generateForUrl(link.sanitizedUrl)

        val hostDeferred = if (cached == null) {
            async { apiClient.checkDomain(link.asciiHost) }
        } else null
        val urlHashDeferred = if (exprSet != null) {
            async { apiClient.lookupUrlHashes(exprSet.prefixes) }
        } else null
        val threatHashDeferred = if (exprSet != null) {
            async { apiClient.lookupThreatHashes(exprSet.prefixes) }
        } else null
        val transportDeferred = if (enableProbe) {
            async { transportInspector.inspect(link, forceProbe = false) }
        } else null

        val hostResult = hostDeferred?.await()
        val urlHashResult = urlHashDeferred?.await()
        val threatHashResult = threatHashDeferred?.await()
        val transportReport = transportDeferred?.await()

        var retryAfter: Int? = null
        var hostCheck: CheckResponse? = null
        var fromCache = false

        if (cached != null) {
            fromCache = true
            hostCheck = CheckResponse(
                scope = "HOST_ONLY",
                domain = link.asciiHost,
                verdict = cached.verdict,
                action = cached.action,
                reasons = cached.reasons,
                evidence = com.aegis.android.core.network.CheckEvidenceDto(
                    google = cached.googleEvidence,
                    dns = cached.dnsEvidence,
                    radar = cached.radarEvidence,
                    intel = cached.intelEvidence,
                    threatdb = cached.threatDbEvidence,
                ),
                reputation = if (cached.verdict == Verdict.HIGH_RISK.name) "MATCH" else "NO_MATCH",
                ttlSeconds = ((cached.expiresAtMs - System.currentTimeMillis()) / 1000L).toInt().coerceAtLeast(0),
                attribution = if (cached.attributionLabel != null && cached.attributionUrl != null) {
                    com.aegis.android.core.network.AttributionDto(
                        cached.attributionLabel,
                        cached.attributionUrl,
                    )
                } else null,
            )
        } else if (hostResult != null) {
            when (hostResult) {
                is ApiResult.Success -> {
                    hostCheck = hostResult.data
                    val parsedVerdict = runCatching { Verdict.valueOf(hostCheck.verdict) }.getOrDefault(Verdict.UNABLE_TO_VERIFY)
                    val parsedAction = runCatching { Action.valueOf(hostCheck.action) }.getOrDefault(Action.HOLD)
                    val ev = EvidenceBreakdown(
                        google = hostCheck.evidence?.google ?: "UNAVAILABLE",
                        dns = hostCheck.evidence?.dns ?: "DISABLED",
                        radar = hostCheck.evidence?.radar ?: "DISABLED",
                        intel = hostCheck.evidence?.intel ?: "DISABLED",
                        threatdb = hostCheck.evidence?.threatdb ?: "DISABLED",
                    )
                    hostCache.put(
                        asciiHost = link.asciiHost,
                        ttlSeconds = hostCheck.ttlSeconds,
                        verdict = parsedVerdict,
                        action = parsedAction,
                        reasons = hostCheck.reasons,
                        evidence = ev,
                        attributionLabel = hostCheck.attribution?.label,
                        attributionUrl = hostCheck.attribution?.url,
                        requestTimestampMs = requestStartedMs,
                    )
                }
                is ApiResult.RateLimited -> {
                    retryAfter = hostResult.retryAfterSeconds
                    localFindings += LocalFinding(
                        code = "RATE_LIMITED",
                        severity = FindingSeverity.HOLD,
                        title = "Verification rate limit reached",
                        detail = "Wait ${hostResult.retryAfterSeconds}s before retrying.",
                    )
                }
                is ApiResult.Failure -> {
                    localFindings += LocalFinding(
                        code = hostResult.errorCode,
                        severity = FindingSeverity.HOLD,
                        title = "Host reputation lookup unavailable",
                        detail = "Could not verify host with AEGIS backend (${hostResult.errorCode}).",
                    )
                }
                else -> Unit
            }
        }

        // Exact local 32-byte digest matching for /v1/url-hashes
        var exactGoogleUrlThreat: String? = null
        var urlHashesIncomplete = false
        if (urlHashResult != null && exprSet != null) {
            when (urlHashResult) {
                is ApiResult.Success -> {
                    if (urlHashResult.data.prefixCount != exprSet.prefixes.size) {
                        urlHashesIncomplete = true
                    } else {
                        val hit = urlHashResult.data.matches.firstOrNull { it.full in exprSet.fullDigests }
                        if (hit != null) exactGoogleUrlThreat = hit.threat
                    }
                }
                is ApiResult.RateLimited -> {
                    retryAfter = maxOf(retryAfter ?: 0, urlHashResult.retryAfterSeconds)
                    urlHashesIncomplete = true
                }
                is ApiResult.Failure -> {
                    // Missing Google API key (503 PROVIDER_NOT_CONFIGURED) still keeps check unverified
                    urlHashesIncomplete = true
                    localFindings += LocalFinding(
                        code = "URL_HASHES_${urlHashResult.errorCode}",
                        severity = FindingSeverity.HOLD,
                        title = "Full URL Safe Browsing check incomplete",
                        detail = "Google Safe Browsing URL prefix check did not complete (${urlHashResult.errorCode}).",
                    )
                }
                else -> urlHashesIncomplete = true
            }
        }

        // Exact local 32-byte digest matching for /v1/threat-hashes
        var exactD1UrlThreat: Pair<String, String>? = null
        var threatDbIncomplete = false
        if (threatHashResult != null && exprSet != null) {
            when (threatHashResult) {
                is ApiResult.Success -> {
                    if (threatHashResult.data.prefixCount != exprSet.prefixes.size) {
                        threatDbIncomplete = true
                    } else {
                        val hit = threatHashResult.data.matches.firstOrNull { it.full in exprSet.fullDigests }
                        if (hit != null) exactD1UrlThreat = hit.threat to hit.source
                    }
                }
                is ApiResult.PartialThreatDb -> {
                    // README: 503 THREAT_FEEDS_UNAVAILABLE can include unexpired candidates; exact matches still block.
                    val hit = threatHashResult.partial.matches.firstOrNull { it.full in exprSet.fullDigests }
                    if (hit != null) {
                        exactD1UrlThreat = hit.threat to hit.source
                    } else {
                        threatDbIncomplete = true
                        localFindings += LocalFinding(
                            code = "THREAT_FEEDS_UNAVAILABLE",
                            severity = FindingSeverity.HOLD,
                            title = "Threat feed snapshots incomplete",
                            detail = "D1 threat feed coverage is stale or unavailable; navigation is held closed.",
                        )
                    }
                }
                is ApiResult.RateLimited -> {
                    retryAfter = maxOf(retryAfter ?: 0, threatHashResult.retryAfterSeconds)
                    threatDbIncomplete = true
                }
                is ApiResult.Failure -> {
                    // If D1 isn't bound or feeds aren't configured, fail closed if service errored;
                    // PROVIDER_NOT_CONFIGURED on THREAT_DB is recorded transparently.
                    if (threatHashResult.errorCode != "PROVIDER_NOT_CONFIGURED") {
                        threatDbIncomplete = true
                        localFindings += LocalFinding(
                            code = "THREAT_DB_${threatHashResult.errorCode}",
                            severity = FindingSeverity.HOLD,
                            title = "Threat database check unavailable",
                            detail = "D1 threat hash lookup failed (${threatHashResult.errorCode}).",
                        )
                    }
                }
                else -> threatDbIncomplete = true
            }
        }

        // If OkHttp redirect analysis moved to a different host, verify that final host too!
        val finalHost = transportReport?.finalHost
        if (finalHost != null && finalHost != link.asciiHost && !LocalUrlParser.isKnownShortenerHost(finalHost)) {
            val redirectHostCheck = apiClient.checkDomain(finalHost)
            if (redirectHostCheck is ApiResult.Success && redirectHostCheck.data.action == "BLOCK") {
                localFindings += LocalFinding(
                    code = "REDIRECT_DESTINATION_HIGH_RISK",
                    severity = FindingSeverity.BLOCK,
                    title = "Redirect destination is flagged dangerous",
                    detail = "Redirect target '$finalHost' returned HIGH_RISK (${redirectHostCheck.data.reasons.joinToString()}).",
                )
            } else if (redirectHostCheck is ApiResult.Success && redirectHostCheck.data.action == "WARN") {
                localFindings += LocalFinding(
                    code = "REDIRECT_DESTINATION_SUSPICIOUS",
                    severity = FindingSeverity.WARN,
                    title = "Redirect destination looks suspicious",
                    detail = "Redirect target '$finalHost' raised warnings (${redirectHostCheck.data.reasons.joinToString()}).",
                )
            }
        }

        buildReport(
            link = link,
            intakeSource = intakeSource,
            localFindings = localFindings,
            hostResponse = hostCheck,
            urlHashes = if (exactGoogleUrlThreat != null) exactGoogleUrlThreat else if (urlHashesIncomplete) "INCOMPLETE" else "NO_MATCH",
            threatHashes = exactD1UrlThreat?.let { "${it.second.uppercase()}:${it.first}" }
                ?: if (threatDbIncomplete) "INCOMPLETE" else null,
            transport = transportReport,
            fromCache = fromCache,
            retryAfter = retryAfter,
            exactGoogleUrlThreat = exactGoogleUrlThreat,
            exactD1UrlThreat = exactD1UrlThreat,
            urlHashesIncomplete = urlHashesIncomplete,
            threatDbIncomplete = threatDbIncomplete,
        )
    }

    suspend fun expandBitlyAndInspect(
        bitlyCode: String,
        intakeSource: LinkIntakeSource,
        enableProbe: Boolean,
    ): InspectionReport {
        val expanded = apiClient.expandBitly(bitlyCode)
        return when (expanded) {
            is ApiResult.Success -> {
                val res = expanded.data
                val destHost = res.domain
                if (res.scope == "UNRESOLVED" || destHost.isNullOrBlank()) {
                    val reason = res.reasons.firstOrNull() ?: "EXPANSION_FAILED"
                    InspectionReport(
                        intakeSource = intakeSource,
                        rawUrl = "https://bit.ly/$bitlyCode",
                        sanitizedUrl = "https://bit.ly/$bitlyCode",
                        displayHost = "bit.ly",
                        asciiHost = "bit.ly",
                        verdict = Verdict.UNABLE_TO_VERIFY,
                        action = Action.HOLD,
                        reasons = res.reasons,
                        explanations = listOf(
                            LocalFinding(
                                code = reason,
                                severity = FindingSeverity.HOLD,
                                title = "Bitly expansion unavailable",
                                detail = "Could not resolve bit.ly/$bitlyCode ($reason).",
                            ),
                        ),
                        evidence = EvidenceBreakdown(),
                        isShortener = true,
                    )
                } else {
                    // Never cache short-code approvals (ttlSeconds = 0). Inspect resolved host rules locally too.
                    val parsedDest = LocalUrlParser.parse("https://$destHost/")
                    val localFindings = if (parsedDest is UrlParseOutcome.Valid) {
                        localRiskEngine.evaluate(parsedDest.link).toMutableList()
                    } else mutableListOf()

                    val transport = if (enableProbe && parsedDest is UrlParseOutcome.Valid && !parsedDest.link.isShortener) {
                        transportInspector.inspect(parsedDest.link, forceProbe = false)
                    } else null

                    buildReport(
                        link = (parsedDest as? UrlParseOutcome.Valid)?.link ?: ParsedLink(
                            originalInput = "https://$destHost/",
                            sanitizedUrl = "https://$destHost/",
                            scheme = "https",
                            asciiHost = destHost,
                            displayHost = destHost,
                            port = null,
                            pathAndQuery = "/",
                            isHttpOnly = res.reasons.contains("UNENCRYPTED_DESTINATION"),
                            hasUserInfo = false,
                            hasNonStandardPort = false,
                            isIpLiteral = false,
                            isPrivateOrLocalHost = false,
                            isShortener = false,
                            bitlyCode = null,
                            isSensitiveCredentialLink = false,
                            hasLikelyPrivateHostIdentifier = false,
                        ),
                        intakeSource = intakeSource,
                        localFindings = localFindings,
                        hostResponse = res.copy(ttlSeconds = 0),
                        urlHashes = null,
                        threatHashes = null,
                        transport = transport,
                        fromCache = false,
                        retryAfter = null,
                    )
                }
            }
            is ApiResult.RateLimited -> InspectionReport(
                intakeSource = intakeSource,
                rawUrl = "https://bit.ly/$bitlyCode",
                sanitizedUrl = "https://bit.ly/$bitlyCode",
                displayHost = "bit.ly",
                asciiHost = "bit.ly",
                verdict = Verdict.UNABLE_TO_VERIFY,
                action = Action.HOLD,
                reasons = listOf("RATE_LIMITED"),
                explanations = listOf(
                    LocalFinding("RATE_LIMITED", FindingSeverity.HOLD, "Rate limit reached", "Wait ${expanded.retryAfterSeconds}s and retry."),
                ),
                evidence = EvidenceBreakdown(),
                retryAfterSeconds = expanded.retryAfterSeconds,
                canExpandBitly = true,
                bitlyCode = bitlyCode,
                isShortener = true,
            )
            is ApiResult.Failure -> InspectionReport(
                intakeSource = intakeSource,
                rawUrl = "https://bit.ly/$bitlyCode",
                sanitizedUrl = "https://bit.ly/$bitlyCode",
                displayHost = "bit.ly",
                asciiHost = "bit.ly",
                verdict = Verdict.UNABLE_TO_VERIFY,
                action = Action.HOLD,
                reasons = listOf(expanded.errorCode),
                explanations = listOf(
                    LocalFinding(expanded.errorCode, FindingSeverity.HOLD, "Bitly expansion failed", "Backend returned ${expanded.errorCode}."),
                ),
                evidence = EvidenceBreakdown(),
                canExpandBitly = true,
                bitlyCode = bitlyCode,
                isShortener = true,
            )
            else -> error("Unexpected result for expandBitly")
        }
    }

    suspend fun runDeepUrlIntelligence(report: InspectionReport): InspectionReport {
        val result = apiClient.checkUrlIntelligence(report.sanitizedUrl)
        return when (result) {
            is ApiResult.Success -> {
                val res = result.data
                val finding = when (res.action) {
                    "BLOCK" -> LocalFinding(
                        code = "CF_URL_INTEL_${res.evidence?.urlIntel ?: "RISK"}",
                        severity = FindingSeverity.BLOCK,
                        title = "Cloudflare URL Intelligence flagged malicious URL",
                        detail = "Reasons: ${res.reasons.joinToString()}",
                    )
                    "WARN" -> LocalFinding(
                        code = "CF_URL_INTEL_${res.evidence?.urlIntel ?: "WARN"}",
                        severity = FindingSeverity.WARN,
                        title = "Cloudflare URL Intelligence warning",
                        detail = "Reasons: ${res.reasons.joinToString()}",
                    )
                    else -> LocalFinding(
                        code = "CF_URL_INTEL_${res.evidence?.urlIntel ?: "UNVERIFIED"}",
                        severity = FindingSeverity.INFO,
                        title = "Cloudflare URL Intelligence result: ${res.evidence?.urlIntel ?: res.verdict}",
                        detail = "A negative or unclassified URL Intel result does not override prior warnings.",
                    )
                }
                val combinedAction = maxAction(report.action, runCatching { Action.valueOf(res.action) }.getOrDefault(Action.HOLD))
                val combinedVerdict = actionToVerdict(combinedAction)
                report.copy(
                    verdict = combinedVerdict,
                    action = combinedAction,
                    reasons = (res.reasons + report.reasons).distinct(),
                    explanations = (listOf(finding) + report.explanations).distinctBy { it.code },
                    evidence = report.evidence.copy(urlIntel = res.evidence?.urlIntel),
                )
            }
            is ApiResult.RateLimited -> report.copy(
                retryAfterSeconds = result.retryAfterSeconds,
                explanations = report.explanations + LocalFinding(
                    "URL_INTEL_RATE_LIMITED",
                    FindingSeverity.HOLD,
                    "Rate limited",
                    "Wait ${result.retryAfterSeconds}s before retrying.",
                ),
            )
            is ApiResult.Failure -> report.copy(
                explanations = report.explanations + LocalFinding(
                    "URL_INTEL_${result.errorCode}",
                    FindingSeverity.INFO,
                    "URL Intelligence unavailable",
                    "Backend returned ${result.errorCode}.",
                ),
            )
            else -> report
        }
    }

    suspend fun submitPublicRootScan(domain: String): PublicScanState {
        return when (val result = apiClient.submitPublicRootScan(domain)) {
            is ApiResult.PendingScan -> PublicScanState(
                status = "PENDING",
                scope = "PUBLIC_ROOT_ONLY",
                target = domain,
                ticket = result.pending.ticket,
                action = Action.HOLD,
                message = "Scan queued on Cloudflare Radar. Polling in ${result.retryAfterSeconds}s...",
            )
            is ApiResult.RateLimited -> PublicScanState(
                status = "ERROR",
                action = Action.HOLD,
                message = "Public scan rate limited. Retry after ${result.retryAfterSeconds}s.",
            )
            is ApiResult.Failure -> PublicScanState(
                status = "ERROR",
                action = Action.HOLD,
                message = "Public scan failed (${result.errorCode}). Never resubmit automatically.",
            )
            is ApiResult.Success -> PublicScanState(
                status = "COMPLETE",
                scope = result.data.scope,
                target = domain,
                signal = result.data.signal,
                action = runCatching { Action.valueOf(result.data.action) }.getOrDefault(Action.HOLD),
                message = "Scan complete: ${result.data.signal}",
            )
            else -> PublicScanState(status = "ERROR", action = Action.HOLD, message = "Unexpected response")
        }
    }

    suspend fun pollPublicRootScan(domain: String, ticket: String): PublicScanState {
        return when (val result = apiClient.pollPublicRootScan(domain, ticket)) {
            is ApiResult.PendingScan -> PublicScanState(
                status = "PENDING",
                scope = "PUBLIC_ROOT_ONLY",
                target = domain,
                ticket = result.pending.ticket,
                action = Action.HOLD,
                message = "Scan still running on Cloudflare Radar...",
            )
            is ApiResult.Success -> PublicScanState(
                status = "COMPLETE",
                scope = result.data.scope,
                target = domain,
                signal = result.data.signal,
                action = runCatching { Action.valueOf(result.data.action) }.getOrDefault(Action.HOLD),
                message = if (result.data.signal == "MALICIOUS") {
                    "Public scan flagged this site as MALICIOUS."
                } else {
                    "Public scan returned NO_MATCH (does not guarantee safety on other paths)."
                },
            )
            is ApiResult.RateLimited -> PublicScanState(
                status = "PENDING",
                scope = "PUBLIC_ROOT_ONLY",
                target = domain,
                ticket = ticket,
                action = Action.HOLD,
                message = "Scanner rate limited; waiting ${result.retryAfterSeconds}s before polling again.",
            )
            is ApiResult.Failure -> PublicScanState(
                status = "ERROR",
                action = Action.HOLD,
                message = "Scan could not be verified (${result.errorCode}).",
            )
            else -> PublicScanState(status = "ERROR", action = Action.HOLD, message = "Scan unverified")
        }
    }

    private fun buildReport(
        link: ParsedLink,
        intakeSource: LinkIntakeSource,
        localFindings: MutableList<LocalFinding>,
        hostResponse: CheckResponse?,
        urlHashes: String?,
        threatHashes: String?,
        transport: TransportInspectionReport?,
        fromCache: Boolean,
        retryAfter: Int?,
        exactGoogleUrlThreat: String? = null,
        exactD1UrlThreat: Pair<String, String>? = null,
        urlHashesIncomplete: Boolean = false,
        threatDbIncomplete: Boolean = false,
    ): InspectionReport {
        if (transport != null) {
            localFindings += transport.warnings
        }
        if (exactGoogleUrlThreat != null) {
            localFindings += LocalFinding(
                code = "GOOGLE_URL_MATCH_$exactGoogleUrlThreat",
                severity = FindingSeverity.BLOCK,
                title = "Dangerous URL matched Google Safe Browsing",
                detail = "Exact 32-byte URL digest matched ($exactGoogleUrlThreat). This site may be deceptive.",
            )
        }
        if (exactD1UrlThreat != null) {
            localFindings += LocalFinding(
                code = "THREAT_DB_URL_${exactD1UrlThreat.second.uppercase()}",
                severity = FindingSeverity.BLOCK,
                title = "Dangerous URL matched threat feed (${exactD1UrlThreat.second})",
                detail = "Exact 32-byte digest matched ${exactD1UrlThreat.second} (${exactD1UrlThreat.first}).",
            )
        }

        val dedupedFindings = localFindings.distinctBy { it.code }
        val localMaxAction = when {
            dedupedFindings.any { it.severity == FindingSeverity.BLOCK } -> Action.BLOCK
            dedupedFindings.any { it.severity == FindingSeverity.HOLD } || urlHashesIncomplete || threatDbIncomplete -> Action.HOLD
            dedupedFindings.any { it.severity == FindingSeverity.WARN } -> Action.WARN
            else -> Action.CONTINUE_CHECKS
        }

        val backendAction = hostResponse?.let {
            runCatching { Action.valueOf(it.action) }.getOrDefault(Action.HOLD)
        } ?: Action.HOLD

        // Strict precedence: BLOCK > HOLD > WARN > CONTINUE_CHECKS.
        val finalAction = maxAction(localMaxAction, backendAction)
        val finalVerdict = actionToVerdict(finalAction)

        val reasons = buildList {
            if (exactGoogleUrlThreat != null) add(exactGoogleUrlThreat)
            if (exactD1UrlThreat != null) add("THREAT_DB_${exactD1UrlThreat.second.uppercase()}")
            hostResponse?.reasons?.let { addAll(it) }
            dedupedFindings.forEach { add(it.code) }
        }.distinct()

        val attribution = when {
            hostResponse?.attribution != null -> Attribution(
                hostResponse.attribution.label,
                hostResponse.attribution.url,
            )
            exactGoogleUrlThreat != null -> Attribution(
                label = "Advisory provided by Google",
                url = "https://developers.google.com/safe-browsing/v4/advisory",
            )
            else -> null
        }

        val evidence = EvidenceBreakdown(
            google = when {
                exactGoogleUrlThreat != null -> "MATCH"
                hostResponse?.evidence?.google != null -> hostResponse.evidence.google
                urlHashes == "INCOMPLETE" -> "UNAVAILABLE"
                else -> "NOT_CHECKED"
            },
            dns = hostResponse?.evidence?.dns ?: "NOT_CHECKED",
            radar = hostResponse?.evidence?.radar ?: "NOT_CHECKED",
            intel = hostResponse?.evidence?.intel ?: "NOT_CHECKED",
            threatdb = when {
                exactD1UrlThreat != null -> "MATCH"
                threatDbIncomplete -> "UNAVAILABLE"
                hostResponse?.evidence?.threatdb != null -> hostResponse.evidence.threatdb
                else -> "NOT_CHECKED"
            },
        )

        val canPublicRootScan = !link.isShortener && !link.isPrivateOrLocalHost && !link.hasLikelyPrivateHostIdentifier && !link.isSensitiveCredentialLink
        val canUrlIntel = !link.isShortener && !link.isPrivateOrLocalHost

        return InspectionReport(
            intakeSource = intakeSource,
            rawUrl = link.originalInput,
            sanitizedUrl = link.sanitizedUrl,
            displayHost = link.displayHost,
            asciiHost = link.asciiHost,
            verdict = finalVerdict,
            action = finalAction,
            reasons = reasons,
            explanations = dedupedFindings,
            evidence = evidence,
            attribution = attribution,
            ttlSeconds = if (fromCache || finalAction == Action.CONTINUE_CHECKS) hostResponse?.ttlSeconds ?: 0 else 0,
            fromLocalCache = fromCache,
            canExpandBitly = link.bitlyCode != null,
            bitlyCode = link.bitlyCode,
            canRunDeepUrlIntel = canUrlIntel,
            canRunPublicScan = canPublicRootScan,
            transport = transport,
            retryAfterSeconds = retryAfter,
            isSensitiveCredentialLink = link.isSensitiveCredentialLink,
            isShortener = link.isShortener,
        )
    }

    private fun maxAction(a: Action, b: Action): Action {
        val rank = mapOf(
            Action.BLOCK to 3,
            Action.HOLD to 2,
            Action.WARN to 1,
            Action.CONTINUE_CHECKS to 0,
        )
        return if ((rank[a] ?: 2) >= (rank[b] ?: 2)) a else b
    }

    private fun actionToVerdict(action: Action): Verdict = when (action) {
        Action.BLOCK -> Verdict.HIGH_RISK
        Action.WARN -> Verdict.SUSPICIOUS
        Action.CONTINUE_CHECKS -> Verdict.LOW_RISK
        Action.HOLD -> Verdict.UNABLE_TO_VERIFY
    }
}
