package com.aegis.android.feature.intake

import android.content.Intent
import com.aegis.android.core.model.LinkIntakeSource

data class IntakePayload(
    val rawText: String,
    val source: LinkIntakeSource,
)

object IntentIntakeParser {
    fun parse(intent: Intent?): IntakePayload? {
        if (intent == null) return null
        return when (intent.action) {
            Intent.ACTION_VIEW -> {
                val url = intent.dataString?.trim()
                if (!url.isNullOrEmpty()) IntakePayload(url, LinkIntakeSource.BROWSER_INTENT) else null
            }
            Intent.ACTION_SEND -> {
                val shared = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
                if (!shared.isNullOrEmpty()) IntakePayload(shared, LinkIntakeSource.SHARE_SHEET) else null
            }
            else -> null
        }
    }
}
