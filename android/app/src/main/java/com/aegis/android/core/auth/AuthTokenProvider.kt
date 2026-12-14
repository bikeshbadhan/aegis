package com.aegis.android.core.auth

interface AuthTokenProvider {
    val modeLabel: String
    suspend fun getBearerToken(): String?
}

class DebugTokenAuthProvider(
    private val tokenSupplier: () -> String,
) : AuthTokenProvider {
    override val modeLabel: String = "Local Debug Token"
    override suspend fun getBearerToken(): String? = tokenSupplier().trim().takeIf { it.isNotEmpty() }
}

/**
 * Placeholder adapter for hosted Clerk Android SDK session JWTs (CLERK_ISSUER).
 * Swap in Clerk.session.getToken() when wiring the hosted mobile sign-in flow.
 */
class ClerkAuthProviderStub(
    private val sessionJwtSupplier: suspend () -> String? = { null },
) : AuthTokenProvider {
    override val modeLabel: String = "Clerk Session JWT"
    override suspend fun getBearerToken(): String? = sessionJwtSupplier()?.trim()?.takeIf { it.isNotEmpty() }
}
