package com.aegis.android.core.network

import com.aegis.android.core.engine.LocalUrlParser
import com.aegis.android.core.model.FindingSeverity
import com.aegis.android.core.model.LocalFinding
import com.aegis.android.core.model.ParsedLink
import com.aegis.android.core.model.RedirectHop
import com.aegis.android.core.model.TlsInspectionResult
import com.aegis.android.core.model.TransportInspectionReport
import com.aegis.android.core.model.UrlParseOutcome
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Handshake
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.URI
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * Performs bounded, manual OkHttp redirect and TLS certificate inspection.
 * Never auto-probes shorteners or sensitive reset/sign-in token URLs unless explicitly requested.
 */
class TransportInspector(
    private val client: OkHttpClient = defaultInspectorClient(),
) {
    suspend fun inspect(link: ParsedLink, forceProbe: Boolean = false): TransportInspectionReport =
        withContext(Dispatchers.IO) {
            if (!forceProbe && (link.isShortener || link.isSensitiveCredentialLink || link.isPrivateOrLocalHost)) {
                val reason = when {
                    link.isShortener -> "Shortened URLs are not probed automatically."
                    link.isSensitiveCredentialLink -> "Skipped automatic probing to avoid triggering a reset or sign-in token."
                    else -> "Local/private hosts are not probed automatically."
                }
                return@withContext TransportInspectionReport(
                    executed = false,
                    skippedReason = reason,
                )
            }

            val hops = mutableListOf<RedirectHop>()
            val warnings = mutableListOf<LocalFinding>()
            val visitedUrls = hashSetOf<String>()

            var currentUrl = link.sanitizedUrl
            var currentHost = link.asciiHost
            var currentWasHttps = !link.isHttpOnly
            var lastTls: TlsInspectionResult? = null

            for (step in 0 until MAX_HOPS) {
                if (!visitedUrls.add(currentUrl)) {
                    warnings += LocalFinding(
                        code = "REDIRECT_LOOP",
                        severity = FindingSeverity.WARN,
                        title = "Redirect loop detected",
                        detail = "The destination redirected back to an already-visited URL ($currentHost).",
                    )
                    break
                }

                val request = Request.Builder()
                    .url(currentUrl)
                    .head()
                    .header("User-Agent", "AEGIS-Link-Inspector/0.2")
                    .build()

                try {
                    client.newCall(request).execute().use { response ->
                        val tls = extractTls(response.handshake, currentWasHttps)
                        if (tls != null) {
                            lastTls = tls
                            if (tls.expiresSoon) {
                                warnings += LocalFinding(
                                    code = "TLS_CERT_EXPIRING_SOON",
                                    severity = FindingSeverity.INFO,
                                    title = "TLS certificate expires soon",
                                    detail = tls.warning ?: "The server certificate expires within 14 days.",
                                )
                            }
                        }

                        val status = response.code
                        val location = response.header("Location")
                        if (status in 300..399 && !location.isNullOrBlank()) {
                            val resolvedTarget = resolveRedirectUrl(currentUrl, location)
                            val parsedTarget = resolvedTarget?.let { LocalUrlParser.parse(it) }
                            when (parsedTarget) {
                                is UrlParseOutcome.Valid -> {
                                    val nextLink = parsedTarget.link
                                    val downgraded = currentWasHttps && nextLink.isHttpOnly
                                    hops += RedirectHop(
                                        url = nextLink.sanitizedUrl,
                                        asciiHost = nextLink.asciiHost,
                                        statusCode = status,
                                        location = nextLink.sanitizedUrl,
                                        downgradedToHttp = downgraded,
                                    )
                                    if (downgraded) {
                                        warnings += LocalFinding(
                                            code = "HTTPS_TO_HTTP_DOWNGRADE",
                                            severity = FindingSeverity.WARN,
                                            title = "HTTPS downgraded to unencrypted HTTP",
                                            detail = "Redirect from $currentHost dropped encryption when moving to ${nextLink.asciiHost}.",
                                        )
                                    }
                                    if (nextLink.asciiHost != link.asciiHost) {
                                        warnings += LocalFinding(
                                            code = "CROSS_DOMAIN_REDIRECT",
                                            severity = FindingSeverity.INFO,
                                            title = "Redirects to a different domain",
                                            detail = "Link redirects from ${link.asciiHost} to ${nextLink.asciiHost}.",
                                        )
                                    }
                                    if ((nextLink.isIpLiteral || nextLink.isPrivateOrLocalHost) &&
                                        nextLink.asciiHost != link.asciiHost
                                    ) {
                                        warnings += LocalFinding(
                                            code = "REDIRECT_TO_NON_PUBLIC_HOST",
                                            severity = FindingSeverity.WARN,
                                            title = "Redirects to IP or private host",
                                            detail = "Redirect points to ${nextLink.asciiHost}, which cannot be verified publicly.",
                                        )
                                        return@withContext TransportInspectionReport(
                                            executed = true,
                                            hops = hops,
                                            finalUrl = nextLink.sanitizedUrl,
                                            finalHost = nextLink.asciiHost,
                                            tls = lastTls,
                                            warnings = warnings.distinctBy { it.code },
                                        )
                                    }
                                    currentUrl = nextLink.sanitizedUrl
                                    currentHost = nextLink.asciiHost
                                    currentWasHttps = !nextLink.isHttpOnly
                                }
                                is UrlParseOutcome.DangerousScheme -> {
                                    warnings += LocalFinding(
                                        code = "REDIRECT_TO_DANGEROUS_SCHEME",
                                        severity = FindingSeverity.BLOCK,
                                        title = "Redirect to non-web scheme (${parsedTarget.scheme}:)",
                                        detail = "The server attempted to redirect to '${parsedTarget.scheme}:', which is blocked.",
                                    )
                                    return@withContext TransportInspectionReport(
                                        executed = true,
                                        hops = hops,
                                        finalUrl = currentUrl,
                                        finalHost = currentHost,
                                        tls = lastTls,
                                        warnings = warnings.distinctBy { it.code },
                                    )
                                }
                                else -> {
                                    warnings += LocalFinding(
                                        code = "MALFORMED_REDIRECT_TARGET",
                                        severity = FindingSeverity.WARN,
                                        title = "Malformed redirect destination",
                                        detail = "The server returned an invalid redirect target.",
                                    )
                                    return@withContext TransportInspectionReport(
                                        executed = true,
                                        hops = hops,
                                        finalUrl = currentUrl,
                                        finalHost = currentHost,
                                        tls = lastTls,
                                        warnings = warnings.distinctBy { it.code },
                                    )
                                }
                            }
                        } else {
                            hops += RedirectHop(
                                url = currentUrl,
                                asciiHost = currentHost,
                                statusCode = status,
                                location = null,
                            )
                            if (step == MAX_HOPS - 1 && status in 300..399) {
                                warnings += LocalFinding(
                                    code = "EXCESSIVE_REDIRECTS",
                                    severity = FindingSeverity.WARN,
                                    title = "Excessive redirect chain",
                                    detail = "Exceeded $MAX_HOPS redirect hops without reaching a final destination.",
                                )
                            }
                            return@withContext TransportInspectionReport(
                                executed = true,
                                hops = hops,
                                finalUrl = currentUrl,
                                finalHost = currentHost,
                                tls = lastTls,
                                warnings = warnings.distinctBy { it.code },
                            )
                        }
                    }
                } catch (ssl: SSLPeerUnverifiedException) {
                    val certResult = TlsInspectionResult(
                        checked = true,
                        passed = false,
                        error = "Certificate hostname mismatch",
                    )
                    warnings += LocalFinding(
                        code = "TLS_HOSTNAME_MISMATCH",
                        severity = FindingSeverity.BLOCK,
                        title = "TLS certificate does not match domain",
                        detail = "The server certificate presented by $currentHost failed hostname verification (${ssl.message ?: "mismatch"}).",
                    )
                    return@withContext TransportInspectionReport(
                        executed = true,
                        hops = hops,
                        finalUrl = currentUrl,
                        finalHost = currentHost,
                        tls = certResult,
                        warnings = warnings.distinctBy { it.code },
                    )
                } catch (ssl: SSLHandshakeException) {
                    val certResult = TlsInspectionResult(
                        checked = true,
                        passed = false,
                        error = "Untrusted or invalid TLS certificate",
                    )
                    warnings += LocalFinding(
                        code = "TLS_HANDSHAKE_FAILED",
                        severity = FindingSeverity.BLOCK,
                        title = "HTTPS certificate validation failed",
                        detail = "Could not verify a trusted TLS certificate chain for $currentHost (${ssl.message ?: "handshake error"}).",
                    )
                    return@withContext TransportInspectionReport(
                        executed = true,
                        hops = hops,
                        finalUrl = currentUrl,
                        finalHost = currentHost,
                        tls = certResult,
                        warnings = warnings.distinctBy { it.code },
                    )
                } catch (_: Exception) {
                    warnings += LocalFinding(
                        code = "TRANSPORT_PROBE_UNAVAILABLE",
                        severity = FindingSeverity.INFO,
                        title = "Destination network check unreachable",
                        detail = "Could not complete live redirect/TLS check for $currentHost.",
                    )
                    return@withContext TransportInspectionReport(
                        executed = true,
                        hops = hops,
                        finalUrl = currentUrl,
                        finalHost = currentHost,
                        tls = lastTls,
                        warnings = warnings.distinctBy { it.code },
                    )
                }
            }

            if (hops.size >= MAX_HOPS && hops.lastOrNull()?.location != null) {
                warnings += LocalFinding(
                    code = "EXCESSIVE_REDIRECTS",
                    severity = FindingSeverity.WARN,
                    title = "Excessive redirect chain",
                    detail = "Stopped inspecting after $MAX_HOPS redirect hops.",
                )
            }

            TransportInspectionReport(
                executed = true,
                hops = hops,
                finalUrl = currentUrl,
                finalHost = currentHost,
                tls = lastTls,
                warnings = warnings.distinctBy { it.code },
            )
        }

    private fun extractTls(handshake: Handshake?, isHttps: Boolean): TlsInspectionResult? {
        if (!isHttps || handshake == null) return null
        val leaf = handshake.peerCertificates.firstOrNull() as? X509Certificate
        val subject = leaf?.subjectX500Principal?.name?.let { parseCn(it) }
        val issuer = leaf?.issuerX500Principal?.name?.let { parseCn(it) }
        val nowMs = System.currentTimeMillis()
        val expiresMs = leaf?.notAfter?.time
        val expiresSoon = expiresMs != null && (expiresMs - nowMs) in 0..(14L * 24 * 3600 * 1000)

        return TlsInspectionResult(
            checked = true,
            passed = true,
            tlsVersion = handshake.tlsVersion.javaName,
            cipherSuite = handshake.cipherSuite.javaName,
            subjectCn = subject,
            issuerCn = issuer,
            sanValid = true,
            expiresSoon = expiresSoon,
            warning = if (expiresSoon) "Certificate expires within 14 days." else null,
        )
    }

    private fun parseCn(principalName: String): String {
        val match = Regex("""(?:^|,\s*)CN=([^,]+)""").find(principalName)
        return match?.groupValues?.getOrNull(1) ?: principalName
    }

    private fun resolveRedirectUrl(baseUrl: String, location: String): String? = try {
        URI(baseUrl).resolve(location.trim()).toString()
    } catch (_: Exception) {
        null
    }

    companion object {
        const val MAX_HOPS = 5

        fun defaultInspectorClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS)
            .build()
    }
}
