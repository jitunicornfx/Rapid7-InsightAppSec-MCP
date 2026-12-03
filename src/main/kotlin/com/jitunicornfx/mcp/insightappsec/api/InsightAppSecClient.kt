package com.jitunicornfx.mcp.insightappsec.api

import com.jitunicornfx.mcp.insightappsec.config.Limits
import com.jitunicornfx.mcp.insightappsec.config.Secret
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.header
import io.ktor.client.request.prepareRequest
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.URLBuilder
import io.ktor.http.appendPathSegments
import io.ktor.http.content.ByteArrayContent
import io.ktor.http.content.TextContent
import io.ktor.utils.io.readBuffer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.io.readByteArray
import java.io.Closeable
import java.io.IOException
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

private val logger = KotlinLogging.logger {}

/** Body of an outgoing request. */
sealed interface RequestBody {
    data class Json(val json: String) : RequestBody

    class Binary(val bytes: ByteArray) : RequestBody
}

data class ApiRequest(
    val verb: HttpVerb,
    /** Raw (unencoded) path segments appended to the base URL. */
    val pathSegments: List<String>,
    val query: List<Pair<String, String>> = emptyList(),
    val body: RequestBody? = null,
    val accept: String = "application/json",
    val idempotent: Boolean = verb == HttpVerb.GET,
)

class ApiResponse(
    val status: Int,
    val contentType: String?,
    val location: String?,
    val contentDisposition: String?,
    val body: ByteArray,
    /** True when the body exceeded the configured maximum and was cut short. */
    val truncated: Boolean,
    /** Value of a numeric `Retry-After` header, if any. */
    val retryAfterSeconds: Long? = null,
) {
    val isSuccess: Boolean get() = status in 200..299
}

class ApiException(message: String, cause: Throwable? = null) : IOException(message, cause)

/**
 * Thin, hardened client for the InsightAppSec REST API.
 *
 * - Uses the OkHttp engine by default with redirects disabled, so the API key is never forwarded elsewhere.
 * - Bounds concurrency with a coroutine [Semaphore] and response size with [Limits.maxResponseBytes].
 * - Retries transient failures with exponential backoff and jitter (only idempotent requests, except 429).
 */
class InsightAppSecClient(
    private val baseUrl: String,
    private val apiKey: Secret,
    private val limits: Limits,
    engine: HttpClientEngine? = null,
    private val sleeper: suspend (Duration) -> Unit = { delay(it) },
) : Closeable {

    private val http: HttpClient = (engine?.let { HttpClient(it) { configure() } } ?: HttpClient(OkHttp) {
        engine {
            config {
                followRedirects(false)
                followSslRedirects(false)
                retryOnConnectionFailure(false)
            }
        }
        configure()
    })

    private val permits = Semaphore(limits.maxConcurrentRequests)

    private fun io.ktor.client.HttpClientConfig<*>.configure() {
        expectSuccess = false
        followRedirects = false
        install(HttpTimeout) {
            connectTimeoutMillis = limits.connectTimeout.inWholeMilliseconds
            requestTimeoutMillis = limits.requestTimeout.inWholeMilliseconds
            socketTimeoutMillis = limits.requestTimeout.inWholeMilliseconds
        }
    }

    fun urlFor(request: ApiRequest): String = URLBuilder(baseUrl).apply {
        // encodeSlash: a '/' inside a value must never create a new path segment.
        appendPathSegments(request.pathSegments, encodeSlash = true)
        request.query.forEach { (k, v) -> parameters.append(k, v) }
    }.buildString()

    suspend fun execute(request: ApiRequest): ApiResponse {
        var attempt = 0
        while (true) {
            val outcome = try {
                Result.success(permits.withPermit { send(request) })
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                Result.failure(e)
            } catch (e: io.ktor.client.plugins.HttpRequestTimeoutException) {
                Result.failure(e)
            }

            val response = outcome.getOrNull()
            val retryable = when {
                response == null -> request.idempotent
                response.status == 429 -> true
                response.status in RETRYABLE_STATUSES -> request.idempotent
                else -> false
            }
            if (!retryable || attempt >= limits.maxRetries) {
                return response ?: throw ApiException(
                    "Request to InsightAppSec failed: ${outcome.exceptionOrNull()?.javaClass?.simpleName}",
                    outcome.exceptionOrNull(),
                )
            }
            val wait = backoff(attempt, response?.retryAfterSeconds?.seconds)
            logger.warn { "Retrying ${request.verb} (attempt ${attempt + 1}) after $wait; status=${response?.status}" }
            sleeper(wait)
            attempt++
        }
    }

    private fun backoff(attempt: Int, retryAfter: Duration?): Duration {
        if (retryAfter != null) return retryAfter.coerceIn(Duration.ZERO, MAX_BACKOFF)
        val base = BASE_BACKOFF * (1 shl attempt)
        val jitter = Random.nextLong(0, base.inWholeMilliseconds / 2 + 1).milliseconds
        return (base + jitter).coerceAtMost(MAX_BACKOFF)
    }

    private suspend fun send(request: ApiRequest): ApiResponse {
        val statement = http.prepareRequest(urlFor(request)) {
            method = HttpMethod.parse(request.verb.name)
            header("X-Api-Key", apiKey.value)
            header(HttpHeaders.Accept, request.accept)
            header(HttpHeaders.UserAgent, USER_AGENT)
            when (val body = request.body) {
                is RequestBody.Json -> setBody(TextContent(body.json, ContentType.Application.Json))
                is RequestBody.Binary -> setBody(ByteArrayContent(body.bytes, ContentType.Application.OctetStream))
                null -> Unit
            }
        }
        return statement.execute { response ->
            val channel = response.bodyAsChannel()
            val packet = channel.readBuffer(limits.maxResponseBytes + 1)
            val bytes = packet.readByteArray()
            val truncated = bytes.size > limits.maxResponseBytes
            ApiResponse(
                status = response.status.value,
                contentType = response.headers[HttpHeaders.ContentType],
                location = response.headers[HttpHeaders.Location],
                contentDisposition = response.headers[HttpHeaders.ContentDisposition],
                body = if (truncated) bytes.copyOf(limits.maxResponseBytes.toInt()) else bytes,
                truncated = truncated,
                retryAfterSeconds = response.headers[HttpHeaders.RetryAfter]?.trim()?.toLongOrNull(),
            )
        }
    }

    override fun close() = http.close()

    companion object {
        val USER_AGENT: String = "insightappsec-mcp/${com.jitunicornfx.mcp.insightappsec.update.BuildInfo.version}"
        private val RETRYABLE_STATUSES = setOf(502, 503, 504)
        private val BASE_BACKOFF = 500.milliseconds
        private val MAX_BACKOFF = 30.seconds
    }
}
