package com.aegis.android.core.engine

import com.aegis.android.core.model.FindingSeverity
import com.aegis.android.core.model.LocalFinding

/**
 * Explicit Unicode, Punycode, and look-alike brand impersonation analyzer.
 */
object HomographAnalyzer {

    private val protectedBrands = setOf(
        "google",
        "paypal",
        "microsoft",
        "apple",
        "amazon",
        "instagram",
        "facebook",
        "whatsapp",
        "netflix",
        "linkedin",
        "github",
        "cloudflare",
        "chase",
        "hdfc",
        "sbi",
        "icici",
    )

    private val accountKeywords = setOf(
        "login",
        "verify",
        "kyc",
        "signin",
        "secure",
        "update",
        "reset",
        "account",
        "support",
        "wallet",
        "auth",
    )

    /** Common Cyrillic/Greek/Unicode confusables mapped to ASCII Latin equivalents. */
    private val confusableMap: Map<Char, Char> = mapOf(
        // Cyrillic
        '\u0430' to 'a', // а
        '\u0435' to 'e', // е
        '\u0451' to 'e', // ё
        '\u0456' to 'i', // і
        '\u0457' to 'i', // ї
        '\u0458' to 'j', // ј
        '\u043E' to 'o', // о
        '\u0440' to 'p', // р
        '\u0441' to 'c', // с
        '\u0443' to 'y', // у
        '\u0445' to 'x', // х
        '\u0455' to 's', // ѕ
        '\u04BB' to 'h', // һ
        '\u0501' to 'd', // ԁ
        // Greek
        '\u03B1' to 'a', // α
        '\u03B5' to 'e', // ε
        '\u03B9' to 'i', // ι
        '\u03BA' to 'k', // κ
        '\u03BD' to 'v', // ν
        '\u03BF' to 'o', // ο
        '\u03C1' to 'p', // ρ
        '\u03C4' to 't', // τ
        '\u03C5' to 'u', // υ
        '\u03C7' to 'x', // χ
        // Latin lookalikes
        '\u0131' to 'i', // ı (dotless i)
        '\u0261' to 'g', // ɡ
    )

    private val invisibleChars = setOf(
        '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
        '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
        '\u2060', '\uFEFF',
    )

    fun analyze(displayHost: String, asciiHost: String): List<LocalFinding> {
        val findings = mutableListOf<LocalFinding>()

        if (displayHost.any { it in invisibleChars }) {
            findings += LocalFinding(
                code = "INVISIBLE_UNICODE_CHARS",
                severity = FindingSeverity.BLOCK,
                title = "Hidden Unicode control characters",
                detail = "The domain contains zero-width or directional formatting characters used to disguise addresses.",
            )
        }

        val displayLabels = displayHost.split('.')
        val asciiLabels = asciiHost.split('.')

        // 1. Explicit IDNA / Punycode + mixed script check per label
        val hasPunycode = asciiLabels.any { it.startsWith("xn--") }
        for (label in displayLabels) {
            val scripts = labelScripts(label)
            if (scripts.size > 1) {
                findings += LocalFinding(
                    code = "MIXED_SCRIPT_IDN",
                    severity = FindingSeverity.WARN,
                    title = "Mixed-script domain label",
                    detail = "Label '$label' mixes characters from multiple writing scripts (${scripts.joinToString()}), a common homograph phishing technique.",
                )
                break
            }
        }

        // 2. Confusable skeleton brand matching on Unicode labels
        val skeletonLabels = displayLabels.map { confusableSkeleton(it) }
        val registeredSkeleton = skeletonLabels.getOrNull(skeletonLabels.size - 2).orEmpty()
        val rawRegistered = displayLabels.getOrNull(displayLabels.size - 2).orEmpty()
        if (registeredSkeleton != rawRegistered && registeredSkeleton in protectedBrands) {
            findings += LocalFinding(
                code = "UNICODE_HOMOGRAPH_BRAND",
                severity = FindingSeverity.WARN,
                title = "Unicode look-alike domain",
                detail = "Domain '$displayHost' uses non-ASCII characters resembling '$registeredSkeleton' (Punycode: $asciiHost).",
            )
        } else if (hasPunycode && findings.none { it.code == "MIXED_SCRIPT_IDN" }) {
            findings += LocalFinding(
                code = "PUNYCODE_IDN_DOMAIN",
                severity = FindingSeverity.INFO,
                title = "Internationalized domain name",
                detail = "Unicode domain '$displayHost' resolves in DNS as Punycode '$asciiHost'. Verify the intended organization.",
            )
        }

        // 3. Digit / hyphen look-alike brand folding (mirrors and extends backend indicators())
        val registeredAscii = asciiLabels.getOrNull(asciiLabels.size - 2).orEmpty()
        val folded = foldAsciiLookalikes(registeredAscii)
        if (registeredAscii != folded && folded in protectedBrands) {
            findings += LocalFinding(
                code = "POSSIBLE_BRAND_IMPERSONATION",
                severity = FindingSeverity.WARN,
                title = "Look-alike brand spelling",
                detail = "Domain label '$registeredAscii' substitutes digits or hyphens to resemble '$folded'.",
            )
        }

        // 4. Brand + account-action keywords outside the brand's own domain
        val tokens = asciiLabels.flatMap { it.split('-') }.filter { it.isNotEmpty() }
        val matchedBrand = tokens.firstOrNull { it in protectedBrands }
        val matchedKeyword = tokens.firstOrNull { it in accountKeywords }
        if (matchedBrand != null && matchedKeyword != null && registeredAscii != matchedBrand) {
            findings += LocalFinding(
                code = "BRAND_AND_ACCOUNT_TERMS",
                severity = FindingSeverity.WARN,
                title = "Brand and account keywords in third-party domain",
                detail = "Host '$asciiHost' combines '$matchedBrand' and '$matchedKeyword' outside '$matchedBrand's root domain.",
            )
        } else if (asciiLabels.size >= 4) {
            val subdomainBrands = asciiLabels.dropLast(2).flatMap { it.split('-') }.filter { it in protectedBrands }
            if (subdomainBrands.isNotEmpty() && registeredAscii !in protectedBrands) {
                findings += LocalFinding(
                    code = "SUBDOMAIN_BRAND_SPOOFING",
                    severity = FindingSeverity.WARN,
                    title = "Brand name placed in subdomain",
                    detail = "Brand '${subdomainBrands.first()}' appears in a subdomain of unrelated domain '$registeredAscii.${asciiLabels.last()}'.",
                )
            }
        }

        return findings.distinctBy { it.code }
    }

    private fun confusableSkeleton(label: String): String {
        val sb = StringBuilder(label.length)
        for (ch in label.lowercase()) {
            val mapped = confusableMap[ch] ?: ch
            if (mapped != '-') sb.append(mapped)
        }
        return foldAsciiLookalikes(sb.toString())
    }

    private fun foldAsciiLookalikes(label: String): String =
        label.lowercase()
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('5', 's')
            .replace("-", "")

    private fun labelScripts(label: String): Set<String> {
        val scripts = linkedSetOf<String>()
        for (ch in label) {
            if (!ch.isLetter()) continue
            val script = Character.UnicodeScript.of(ch.code)
            if (script != Character.UnicodeScript.COMMON && script != Character.UnicodeScript.INHERITED) {
                scripts += script.name
            }
        }
        return scripts
    }
}
