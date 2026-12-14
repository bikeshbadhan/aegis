package com.aegis.android.core.engine

import java.net.URI
import java.security.MessageDigest
import java.util.Base64

data class SafeBrowsingExpressionSet(
    val canonicalExpression: String,
    val expressions: List<String>,
    val fullDigests: Set<String>,
    val prefixes: List<String>,
)

/**
 * Implements Google Safe Browsing v5 URL canonicalization and SHA-256 hash-prefix generation.
 * Output expressions align byte-for-byte with backend `canonicalUrlExpression` in src/threat-db.ts.
 */
object SafeBrowsingHasher {

    private val percentHexRegex = Regex("""%([0-9a-fA-F]{2})""")

    fun canonicalUrlExpression(rawUrl: String): Pair<String, String>? {
        val cleaned = rawUrl.trim().replace(Regex("[\t\r\n]"), "")
        if (cleaned.isEmpty() || cleaned.length > 2048 || cleaned.any { it < ' ' || it == '\u007f' || it == '\\' }) {
            return null
        }
        val uri = try {
            URI(cleaned)
        } catch (_: Exception) {
            return null
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") return null
        val rawHost = uri.host ?: return null
        val cleanHost = LocalUrlParser.toAsciiHostname(
            rawHost.trim('.').replace(Regex("\\.+"), "."),
        ) ?: return null

        val decodedPath = unescapeBytes(uri.rawPath.orEmpty())
        val segments = ArrayDeque<String>()
        for (piece in decodedPath.split('/')) {
            if (piece.isEmpty() || piece == ".") continue
            if (piece == "..") {
                if (segments.isNotEmpty()) segments.removeLast()
            } else {
                segments.addLast(piece)
            }
        }
        val trailingSlash = if (segments.isNotEmpty() && Regex("""/(?:\.{1,2})?$""").containsMatchIn(decodedPath)) "/" else ""
        val normalizedPath = escapeBytes("/" + segments.joinToString("/") + trailingSlash)
        val rawQuery = uri.rawQuery?.let { "?$it" }.orEmpty()
        val normalizedQuery = escapeBytes(unescapeBytes(rawQuery))

        return (cleanHost + normalizedPath + normalizedQuery) to cleanHost
    }

    fun generateForUrl(rawUrl: String): SafeBrowsingExpressionSet? {
        val (canonicalExpr, host) = canonicalUrlExpression(rawUrl) ?: return null
        val pathAndQuery = canonicalExpr.removePrefix(host)
        val queryIdx = pathAndQuery.indexOf('?')
        val path = if (queryIdx >= 0) pathAndQuery.substring(0, queryIdx) else pathAndQuery
        val query = if (queryIdx >= 0) pathAndQuery.substring(queryIdx) else ""

        // Up to 5 host suffixes: full host + up to 4 parent suffixes (min 2 labels)
        val hostCandidates = linkedSetOf(host)
        val parts = host.split('.')
        val maxSuffixLabels = minOf(5, parts.size - 1)
        for (n in maxSuffixLabels downTo 2) {
            hostCandidates += parts.takeLast(n).joinToString(".")
            if (hostCandidates.size >= 5) break
        }

        // Up to 6 path variants: full path+query, full path, and up to 4 directory prefixes
        val pathCandidates = linkedSetOf<String>()
        if (query.isNotEmpty()) {
            pathCandidates += path + query
        }
        pathCandidates += path
        val slashPositions = path.indices.filter { path[it] == '/' }
        for (pos in slashPositions) {
            if (pathCandidates.size >= 6) break
            pathCandidates += path.substring(0, pos + 1)
        }
        if (!pathCandidates.contains("/")) {
            pathCandidates += "/"
        }

        val expressions = linkedSetOf<String>()
        for (h in hostCandidates.take(5)) {
            for (p in pathCandidates.take(6)) {
                expressions += "$h$p"
                if (expressions.size >= 30) break
            }
            if (expressions.size >= 30) break
        }

        val fullDigests = linkedSetOf<String>()
        val prefixes = linkedSetOf<String>()
        for (expr in expressions) {
            val digest = sha256(expr)
            fullDigests += Base64.getEncoder().encodeToString(digest)
            prefixes += Base64.getEncoder().encodeToString(digest.copyOfRange(0, 4))
        }

        return SafeBrowsingExpressionSet(
            canonicalExpression = canonicalExpr,
            expressions = expressions.toList(),
            fullDigests = fullDigests,
            prefixes = prefixes.toList(),
        )
    }

    fun sha256Base64(text: String): String =
        Base64.getEncoder().encodeToString(sha256(text))

    private fun sha256(text: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))

    private fun unescapeBytes(input: String): String {
        var current = input
        while (true) {
            val next = percentHexRegex.replace(current) { match ->
                val code = match.groupValues[1].toInt(16)
                code.toChar().toString()
            }
            if (next == current) return current
            current = next
        }
    }

    private fun escapeBytes(input: String): String {
        val sb = StringBuilder(input.length)
        for (ch in input) {
            val code = ch.code
            if (code <= 0x20 || ch == '#' || ch == '%' || code >= 0x7F) {
                sb.append('%')
                sb.append(code.toString(16).uppercase().padStart(2, '0'))
            } else {
                sb.append(ch)
            }
        }
        return sb.toString()
    }
}
