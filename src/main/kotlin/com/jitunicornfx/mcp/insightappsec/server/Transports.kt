package com.jitunicornfx.mcp.insightappsec.server

import com.jitunicornfx.mcp.insightappsec.config.Secret
import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.header
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.StdioServerTransport
import io.modelcontextprotocol.kotlin.sdk.server.mcp
import io.modelcontextprotocol.kotlin.sdk.server.mcpStreamableHttp
import kotlinx.coroutines.CompletableDeferred
import kotlinx.io.asSink
import kotlinx.io.asSource
import kotlinx.io.buffered
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.security.MessageDigest

private val logger = KotlinLogging.logger {}

/** Runs one MCP session over stdin/stdout until the client disconnects. Logs go to stderr only. */
suspend fun runStdio(server: Server, input: InputStream = System.`in`, output: OutputStream = System.out) {
    val transport = StdioServerTransport(input.asSource().buffered(), output.asSink().buffered())
    val closed = CompletableDeferred<Unit>()
    val session = server.createSession(transport)
    session.onClose { closed.complete(Unit) }
    logger.info { "MCP server running on stdio" }
    closed.await()
}

data class HttpSettings(
    val host: String = "127.0.0.1",
    val port: Int = 8765,
    val path: String = "/mcp",
    val authToken: Secret,
    /** Host header values accepted (DNS-rebinding protection). `null` means localhost only. */
    val allowedHosts: List<String>? = null,
    /** Origin header hosts accepted. `null` means localhost only (when [allowedHosts] is also `null`). */
    val allowedOrigins: List<String>? = null,
    val legacySse: Boolean = false,
    val maxRequestBytes: Long = 4L * 1024 * 1024,
) {
    init {
        require(port in 1..65535) { "port must be between 1 and 65535" }
        require(path.startsWith("/") && path.length > 1 && !path.contains("..")) { "path must be an absolute URL path" }
        require(authToken.value.length >= MIN_TOKEN_LENGTH) { "HTTP auth token must be at least $MIN_TOKEN_LENGTH characters" }
    }

    val isLoopback: Boolean
        get() = host == "localhost" || runCatching { InetAddress.getByName(host).isLoopbackAddress }.getOrDefault(false)

    companion object {
        const val MIN_TOKEN_LENGTH = 32
    }
}

/** Constant-time comparison of the presented bearer token against the expected one. */
internal fun tokenMatches(presented: String?, expected: Secret): Boolean {
    if (presented == null) return false
    return MessageDigest.isEqual(presented.toByteArray(), expected.value.toByteArray())
}

private fun ApplicationCall.bearerToken(): String? =
    request.header(HttpHeaders.Authorization)?.takeIf { it.startsWith("Bearer ", ignoreCase = true) }?.substring(7)?.trim()

/**
 * Installs HTTP-level defences and MCP routes. Exposed for tests (Ktor `testApplication`).
 *
 * - Bearer-token authentication on every MCP route (constant-time comparison).
 * - Request body size limit and no-store/nosniff response headers.
 * - DNS-rebinding protection (Host/Origin allow lists) via the MCP SDK.
 */
@Suppress("DEPRECATION")
fun Application.installMcp(server: Server, settings: HttpSettings) {
    val protectedPrefixes = buildList {
        add(settings.path)
        if (settings.legacySse) add(SSE_PATH)
    }

    install(
        createApplicationPlugin("McpHttpSecurity") {
            onCall { call ->
                call.response.header("X-Content-Type-Options", "nosniff")
                call.response.header(HttpHeaders.CacheControl, "no-store")
                call.response.header("Referrer-Policy", "no-referrer")
                val path = call.request.path()
                if (protectedPrefixes.none { path == it || path.startsWith("$it/") }) return@onCall

                if (!tokenMatches(call.bearerToken(), settings.authToken)) {
                    logger.warn { "Rejected unauthenticated ${call.request.httpMethod.value} $path" }
                    call.response.header(HttpHeaders.WWWAuthenticate, "Bearer realm=\"insightappsec-mcp\"")
                    call.respondText("Unauthorized", ContentType.Text.Plain, HttpStatusCode.Unauthorized)
                    return@onCall
                }
                val length = call.request.header(HttpHeaders.ContentLength)?.toLongOrNull()
                if (length != null && length > settings.maxRequestBytes) {
                    call.respondText("Payload too large", ContentType.Text.Plain, HttpStatusCode.PayloadTooLarge)
                }
            }
        },
    )

    routing {
        get("/healthz") { call.respondText("ok", ContentType.Text.Plain) }
    }

    mcpStreamableHttp(
        path = settings.path,
        allowedHosts = settings.allowedHosts,
        allowedOrigins = settings.allowedOrigins,
    ) { server }

    if (settings.legacySse) {
        routing {
            mcp(
                path = SSE_PATH,
                allowedHosts = settings.allowedHosts,
                allowedOrigins = settings.allowedOrigins,
                maxRequestBodySize = settings.maxRequestBytes,
            ) { server }
        }
    }
}

/** Starts the Streamable HTTP server on the CIO engine and blocks until it stops. */
fun runHttp(server: Server, settings: HttpSettings) {
    logger.info { "MCP Streamable HTTP endpoint on http://${settings.host}:${settings.port}${settings.path}" }
    if (settings.legacySse) logger.info { "Legacy SSE endpoint enabled at $SSE_PATH" }
    embeddedServer(CIO, port = settings.port, host = settings.host) {
        installMcp(server, settings)
    }.start(wait = true)
}

const val SSE_PATH = "/sse"
