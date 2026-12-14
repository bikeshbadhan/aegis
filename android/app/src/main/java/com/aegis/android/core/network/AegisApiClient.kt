package com.aegis.android.core.network

import android.util.Log
import com.aegis.android.BuildConfig
import com.aegis.android.core.auth.AuthTokenProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit

sealed interface ApiResult<out T> {
    data class Success<T>(val data: T) : ApiResult<T>
    data class RateLimited(val retryAfterSeconds: Int) : ApiResult<Nothing>
    data class PartialThreatDb(val partial: ThreatHashesResponse) : ApiResult<Nothing>
    data class PendingScan(val pending: PublicScanPendingResponse, val retryAfterSeconds: Int) : ApiResult<Nothing>
    data class Failure(val statusCode: Int, val errorCode: String) : ApiResult<Nothing>
}

class AegisApiClient(
    private val baseUrlSupplier: () -> String,
    private val authTokenProvider: AuthTokenProvider,
    private val client: OkHttpClient = defaultClient(),
) {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    suspend fun health(): ApiResult<HealthResponse> = withContext(Dispatchers.IO) {
        val base = cleanBaseUrl() ?: return@withContext ApiResult.Failure(0, "INVALID_BASE_URL")
        val request = Request.Builder()
            .url("$base/health")
            .get()
            .build()
        executeJson(request) { body -> json.decodeFromString<HealthResponse>(body) }
    }

    suspend fun checkDomain(domain: String): ApiResult<CheckResponse> =
        postAuthenticated("/v1/check", json.encodeToString(CheckDomainRequest(domain))) { body ->
            json.decodeFromString<CheckResponse>(body)
        }

    suspend fun expandBitly(bitlyCode: String): ApiResult<CheckResponse> =
        postAuthenticated(
            "/v1/check",
            json.encodeToString(CheckBitlyRequest(bitlyCode = bitlyCode, userInitiated = true)),
        ) { body ->
            json.decodeFromString<CheckResponse>(body)
        }

    suspend fun lookupUrlHashes(prefixes: List<String>): ApiResult<UrlHashesResponse> =
        postAuthenticated("/v1/url-hashes", json.encodeToString(PrefixesRequest(prefixes))) { body ->
            json.decodeFromString<UrlHashesResponse>(body)
        }

    suspend fun lookupThreatHashes(prefixes: List<String>): ApiResult<ThreatHashesResponse> =
        withContext(Dispatchers.IO) {
            val base = cleanBaseUrl() ?: return@withContext ApiResult.Failure(0, "INVALID_BASE_URL")
            val token = authTokenProvider.getBearerToken()
                ?: return@withContext ApiResult.Failure(401, "MISSING_AUTH_TOKEN")
            val request = Request.Builder()
                .url("$base/v1/threat-hashes")
                .header("Authorization", "Bearer $token")
                .post(json.encodeToString(PrefixesRequest(prefixes)).toRequestBody(jsonMediaType))
                .build()
            try {
                client.newCall(request).execute().use { response ->
                    val raw = response.body?.string().orEmpty()
                    if (response.code == 200) {
                        return@withContext ApiResult.Success(json.decodeFromString<ThreatHashesResponse>(raw))
                    }
                    if (response.code == 429) {
                        val retry = response.header("Retry-After")?.toIntOrNull() ?: 60
                        return@withContext ApiResult.RateLimited(retry)
                    }
                    if (response.code == 503) {
                        // README: 503 THREAT_FEEDS_UNAVAILABLE may still include unexpired exact candidates.
                        val partial = runCatching { json.decodeFromString<ThreatHashesResponse>(raw) }.getOrNull()
                        if (partial != null && partial.matches.isNotEmpty()) {
                            return@withContext ApiResult.PartialThreatDb(partial)
                        }
                    }
                    ApiResult.Failure(response.code, parseErrorCode(raw, response.code))
                }
            } catch (e: Exception) {
                networkFailure(e)
            }
        }

    suspend fun checkUrlIntelligence(sanitizedUrl: String): ApiResult<UrlIntelResponse> =
        postAuthenticated(
            "/v1/url-intel",
            json.encodeToString(UrlIntelRequest(url = sanitizedUrl, userInitiated = true, sendFullUrl = true)),
        ) { body ->
            json.decodeFromString<UrlIntelResponse>(body)
        }

    suspend fun submitPublicRootScan(domain: String): ApiResult<PublicScanCompleteResponse> =
        postScan(
            "/v1/public-scan",
            json.encodeToString(PublicRootScanRequest(domain = domain)),
        )

    suspend fun submitPublicUrlScan(sanitizedUrl: String): ApiResult<PublicScanCompleteResponse> =
        postScan(
            "/v1/public-scan",
            json.encodeToString(PublicUrlScanRequest(url = sanitizedUrl)),
        )

    suspend fun pollPublicRootScan(domain: String, ticket: String): ApiResult<PublicScanCompleteResponse> =
        postScan(
            "/v1/public-scan/result",
            json.encodeToString(PublicScanPollDomainRequest(domain = domain, ticket = ticket)),
        )

    suspend fun pollPublicUrlScan(sanitizedUrl: String, ticket: String): ApiResult<PublicScanCompleteResponse> =
        postScan(
            "/v1/public-scan/result",
            json.encodeToString(PublicScanPollUrlRequest(url = sanitizedUrl, ticket = ticket)),
        )

    private suspend fun postScan(path: String, jsonBody: String): ApiResult<PublicScanCompleteResponse> =
        withContext(Dispatchers.IO) {
            val base = cleanBaseUrl() ?: return@withContext ApiResult.Failure(0, "INVALID_BASE_URL")
            val token = authTokenProvider.getBearerToken()
                ?: return@withContext ApiResult.Failure(401, "MISSING_AUTH_TOKEN")
            val request = Request.Builder()
                .url("$base$path")
                .header("Authorization", "Bearer $token")
                .post(jsonBody.toRequestBody(jsonMediaType))
                .build()
            try {
                client.newCall(request).execute().use { response ->
                    val raw = response.body?.string().orEmpty()
                    when (response.code) {
                        200 -> ApiResult.Success(json.decodeFromString<PublicScanCompleteResponse>(raw))
                        202 -> {
                            val retry = response.header("Retry-After")?.toIntOrNull() ?: 20
                            ApiResult.PendingScan(json.decodeFromString<PublicScanPendingResponse>(raw), retry)
                        }
                        429 -> ApiResult.RateLimited(response.header("Retry-After")?.toIntOrNull() ?: 20)
                        else -> ApiResult.Failure(response.code, parseErrorCode(raw, response.code))
                    }
                }
            } catch (e: Exception) {
                networkFailure(e)
            }
        }

    private suspend fun <T> postAuthenticated(
        path: String,
        jsonBody: String,
        decode: (String) -> T,
    ): ApiResult<T> = withContext(Dispatchers.IO) {
        val base = cleanBaseUrl() ?: return@withContext ApiResult.Failure(0, "INVALID_BASE_URL")
        val token = authTokenProvider.getBearerToken()
            ?: return@withContext ApiResult.Failure(401, "MISSING_AUTH_TOKEN")
        val request = Request.Builder()
            .url("$base$path")
            .header("Authorization", "Bearer $token")
            .post(jsonBody.toRequestBody(jsonMediaType))
            .build()
        executeJson(request, decode)
    }

    private fun <T> executeJson(request: Request, decode: (String) -> T): ApiResult<T> {
        return try {
            client.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                if (response.code == 200) {
                    return ApiResult.Success(decode(raw))
                }
                if (response.code == 429) {
                    val retry = response.header("Retry-After")?.toIntOrNull() ?: 60
                    return ApiResult.RateLimited(retry)
                }
                ApiResult.Failure(response.code, parseErrorCode(raw, response.code))
            }
        } catch (e: Exception) {
            networkFailure(e)
        }
    }

    private fun networkFailure(e: Exception): ApiResult.Failure {
        if (BuildConfig.DEBUG) {
            runCatching { Log.w("AegisApiClient", "Request failed: ${e.javaClass.simpleName}: ${e.message}", e) }
            val detail = "${e.javaClass.simpleName}: ${e.message ?: "no detail"}"
            return ApiResult.Failure(0, detail.take(96))
        }
        return ApiResult.Failure(0, "NETWORK_OR_TIMEOUT")
    }

    private fun parseErrorCode(raw: String, statusCode: Int): String =
        runCatching { json.decodeFromString<ApiErrorResponse>(raw).error }.getOrNull()
            ?: "HTTP_$statusCode"

    private fun cleanBaseUrl(): String? {
        val raw = baseUrlSupplier().trim().trimEnd('/')
        return if (raw.startsWith("https://") || raw.startsWith("http://")) raw else null
    }

    companion object {
        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            .callTimeout(15, TimeUnit.SECONDS)
            .build()
    }
}
