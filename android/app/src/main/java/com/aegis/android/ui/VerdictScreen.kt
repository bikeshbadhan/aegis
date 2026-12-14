package com.aegis.android.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.HourglassTop
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import com.aegis.android.core.model.Action
import com.aegis.android.core.model.FindingSeverity
import com.aegis.android.core.model.InspectionReport

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VerdictScreen(
    report: InspectionReport,
    isBusyAction: Boolean,
    useHardenedWebView: Boolean,
    showDeepIntelConfirm: Boolean,
    showPublicScanConfirm: Boolean,
    onBack: () -> Unit,
    onRetry: () -> Unit,
    onExpandBitly: () -> Unit,
    onOpenExternalBrowser: () -> Unit,
    onOpenProtectedWebView: () -> Unit,
    onRequestDeepUrlIntel: () -> Unit,
    onDismissDeepUrlIntel: () -> Unit,
    onConfirmDeepUrlIntel: () -> Unit,
    onRequestPublicScan: () -> Unit,
    onDismissPublicScan: () -> Unit,
    onConfirmPublicScan: () -> Unit,
) {
    val context = LocalContext.current

    val (bannerColor, bannerIcon, headline, guidance) = when (report.action) {
        Action.BLOCK -> Quad(
            Color(0xFFB91C1C),
            Icons.Default.Block,
            "Navigation Blocked (${report.verdict.name})",
            if (report.attribution != null) {
                "This site may be deceptive. Navigation has been stopped."
            } else {
                "High-risk security threats were detected. Navigation has been stopped."
            },
        )
        Action.HOLD -> Quad(
            Color(0xFFB45309),
            Icons.Default.HourglassTop,
            "Held for Verification (${report.verdict.name})",
            "AEGIS could not fully verify this link. Keep it closed unless you can confirm the destination.",
        )
        Action.WARN -> Quad(
            Color(0xFFD97706),
            Icons.Default.Warning,
            "Suspicious Signals Detected",
            "Review the warnings and destination host below carefully before deciding whether to proceed.",
        )
        Action.CONTINUE_CHECKS -> Quad(
            Color(0xFF15803D),
            Icons.Default.CheckCircle,
            "No Known Threat Match",
            "No host or hash match was found, but a clean check cannot guarantee safety. Verify the sender.",
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Link Inspection (${report.intakeSource.label})") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Go back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // Verdict banner
            Card(
                colors = CardDefaults.cardColors(containerColor = bannerColor),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(bannerIcon, contentDescription = null, tint = Color.White)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(headline, color = Color.White, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    }
                    Text(guidance, color = Color.White.copy(alpha = 0.95f), style = MaterialTheme.typography.bodyMedium)
                    if (report.attribution != null) {
                        Text(
                            text = report.attribution.label,
                            color = Color.White,
                            style = MaterialTheme.typography.labelMedium.copy(textDecoration = TextDecoration.Underline),
                            modifier = Modifier.clickable {
                                runCatching {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(report.attribution.url)))
                                }
                            },
                        )
                    }
                }
            }

            if (isBusyAction) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    CircularProgressIndicator(modifier = Modifier.height(20.dp).width(20.dp), strokeWidth = 2.dp)
                    Text("Running requested check...", style = MaterialTheme.typography.bodySmall)
                }
            }

            // Destination details (host separated prominently from path/query)
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Destination Host", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(report.displayHost, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    if (report.asciiHost.isNotEmpty() && report.asciiHost != report.displayHost) {
                        Text("Punycode ASCII: ${report.asciiHost}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    Text("Sanitized URL (fragment stripped):", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(report.sanitizedUrl, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    val cacheInfo = if (report.fromLocalCache) {
                        "Host verdict from encrypted device cache (${report.ttlSeconds}s left)"
                    } else if (report.ttlSeconds > 0) {
                        "Host cache TTL: ${report.ttlSeconds}s"
                    } else {
                        "Not cached (TTL: 0s)"
                    }
                    Text(cacheInfo, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }

            // Primary Navigation Actions
            Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                if (report.action == Action.BLOCK || report.action == Action.WARN || report.action == Action.HOLD) {
                    Button(
                        onClick = onBack,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Go Back (Recommended)")
                    }
                }

                if (report.canExpandBitly) {
                    Button(
                        onClick = onExpandBitly,
                        enabled = !isBusyAction,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Expand bit.ly/${report.bitlyCode} Without Visiting")
                    }
                }

                if (report.action == Action.HOLD) {
                    OutlinedButton(onClick = onRetry, enabled = !isBusyAction, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Default.Refresh, contentDescription = null)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Retry Verification")
                    }
                }

                if (report.action == Action.CONTINUE_CHECKS) {
                    Button(
                        onClick = if (useHardenedWebView) onOpenProtectedWebView else onOpenExternalBrowser,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Default.OpenInBrowser, contentDescription = null)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (useHardenedWebView) "Open in Protected View" else "Open in External Browser")
                    }
                    OutlinedButton(
                        onClick = if (useHardenedWebView) onOpenExternalBrowser else onOpenProtectedWebView,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (useHardenedWebView) "Open in External Browser" else "Open in Hardened In-App View")
                    }
                } else if (report.action == Action.WARN) {
                    OutlinedButton(onClick = onOpenProtectedWebView, modifier = Modifier.fillMaxWidth()) {
                        Text("Open in Hardened Protected View Anyway")
                    }
                    TextButton(onClick = onOpenExternalBrowser, modifier = Modifier.fillMaxWidth()) {
                        Text("Open in External Browser Anyway")
                    }
                }
            }

            // Explainable Reasons & Local Findings
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Explainable Findings", style = MaterialTheme.typography.titleSmall)
                    if (report.explanations.isEmpty()) {
                        Text("No local warning rules triggered.", style = MaterialTheme.typography.bodySmall)
                    } else {
                        report.explanations.forEach { finding ->
                            val badgeColor = when (finding.severity) {
                                FindingSeverity.BLOCK -> Color(0xFFEF4444)
                                FindingSeverity.HOLD -> Color(0xFFF59E0B)
                                FindingSeverity.WARN -> Color(0xFFFB923C)
                                FindingSeverity.INFO -> Color(0xFF60A5FA)
                            }
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp))
                                    .padding(10.dp),
                            ) {
                                Text(
                                    text = "${finding.severity.name}: ${finding.title}",
                                    color = badgeColor,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(finding.detail, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    if (report.reasons.isNotEmpty()) {
                        Text(
                            text = "Signals: ${report.reasons.joinToString()}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            // Provider Evidence Matrix
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Provider Evidence", style = MaterialTheme.typography.titleSmall)
                    EvidenceRow("Google Safe Browsing", report.evidence.google)
                    EvidenceRow("D1 Threat Feeds", report.evidence.threatdb)
                    EvidenceRow("Cloudflare Radar", report.evidence.radar)
                    EvidenceRow("DNS Filtering", report.evidence.dns)
                    EvidenceRow("Domain Intelligence", report.evidence.intel)
                    if (report.evidence.urlIntel != null) {
                        EvidenceRow("URL Intelligence", report.evidence.urlIntel)
                    }
                }
            }

            // OkHttp TLS & Redirect Analysis
            if (report.transport != null) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("HTTPS Certificate & Redirect Analysis", style = MaterialTheme.typography.titleSmall)
                        if (!report.transport.executed) {
                            Text(
                                text = report.transport.skippedReason ?: "Network probe skipped.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            val tls = report.transport.tls
                            if (tls != null) {
                                val tlsText = if (tls.passed) {
                                    "TLS ${tls.tlsVersion} • ${tls.subjectCn ?: report.asciiHost} (Issuer: ${tls.issuerCn ?: "Verified"})"
                                } else {
                                    "FAILED: ${tls.error}"
                                }
                                Text(tlsText, style = MaterialTheme.typography.bodySmall)
                            }
                            if (report.transport.hops.isNotEmpty()) {
                                Text("Redirect hops (${report.transport.hops.size}):", style = MaterialTheme.typography.labelSmall)
                                report.transport.hops.forEachIndexed { idx, hop ->
                                    Text(
                                        text = "${idx + 1}. [${hop.statusCode}] ${hop.asciiHost}${if (hop.location != null) " -> ${hop.location}" else ""}",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Explicit Consent Cloud Actions (URL Intel & Public Radar Scan)
            if (report.canRunDeepUrlIntel || report.canRunPublicScan) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Optional Explicit-Consent Cloud Checks", style = MaterialTheme.typography.titleSmall)
                        if (report.canRunDeepUrlIntel) {
                            OutlinedButton(onClick = onRequestDeepUrlIntel, enabled = !isBusyAction, modifier = Modifier.fillMaxWidth()) {
                                Icon(Icons.Default.Security, contentDescription = null)
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Run Deep URL Intelligence (/v1/url-intel)")
                            }
                        }
                        if (report.canRunPublicScan) {
                            OutlinedButton(onClick = onRequestPublicScan, enabled = !isBusyAction, modifier = Modifier.fillMaxWidth()) {
                                Icon(Icons.Default.Public, contentDescription = null)
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Publish Public Root Scan (/v1/public-scan)")
                            }
                        }
                        if (report.publicScan != null) {
                            Text(
                                text = "Public Scan (${report.publicScan.status}): ${report.publicScan.message ?: ""}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }
    }

    if (showDeepIntelConfirm) {
        AlertDialog(
            onDismissRequest = onDismissDeepUrlIntel,
            title = { Text("Send full URL to Cloudflare URL Intel?") },
            text = {
                Text(
                    "This sends '${report.sanitizedUrl}' (fragment stripped) to Cloudflare URL Intelligence and consumes 1 monthly quota slot. Your SMS/sender details stay on this device.",
                )
            },
            confirmButton = {
                Button(onClick = onConfirmDeepUrlIntel) { Text("Send URL Check") }
            },
            dismissButton = {
                TextButton(onClick = onDismissDeepUrlIntel) { Text("Cancel") }
            },
        )
    }

    if (showPublicScanConfirm) {
        AlertDialog(
            onDismissRequest = onDismissPublicScan,
            title = { Text("Publish public root scan?") },
            text = {
                Text(
                    "Publish a scan of https://${report.asciiHost}/ on Cloudflare Radar? Anyone may find the address, redirects, screenshots and report. The site will be visited by Cloudflare. Your message and sender details stay on this device.",
                )
            },
            confirmButton = {
                Button(onClick = onConfirmPublicScan) { Text("Publish public scan") }
            },
            dismissButton = {
                TextButton(onClick = onDismissPublicScan) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun EvidenceRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
    }
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
