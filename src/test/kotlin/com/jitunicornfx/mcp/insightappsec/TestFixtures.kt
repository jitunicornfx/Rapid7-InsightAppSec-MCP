package com.jitunicornfx.mcp.insightappsec

import com.jitunicornfx.mcp.insightappsec.api.AccessLevel
import com.jitunicornfx.mcp.insightappsec.api.BodySpec
import com.jitunicornfx.mcp.insightappsec.api.Endpoint
import com.jitunicornfx.mcp.insightappsec.api.InsightAppSecClient
import com.jitunicornfx.mcp.insightappsec.api.ParamType
import com.jitunicornfx.mcp.insightappsec.api.Risk
import com.jitunicornfx.mcp.insightappsec.config.Limits
import com.jitunicornfx.mcp.insightappsec.config.Secret
import com.jitunicornfx.mcp.insightappsec.config.ServerConfig
import com.jitunicornfx.mcp.insightappsec.config.ToolPolicy
import com.jitunicornfx.mcp.insightappsec.security.InputValidator
import com.jitunicornfx.mcp.insightappsec.spec.SpecSchemas
import com.jitunicornfx.mcp.insightappsec.tools.AuditEvent
import com.jitunicornfx.mcp.insightappsec.tools.AuditSink
import com.jitunicornfx.mcp.insightappsec.tools.ToolExecutor
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.file.Path
import java.util.Collections

object TestFixtures {
    const val API_KEY = "test-api-key-0123456789abcdef"
    const val BASE_URL = "https://us.api.insight.rapid7.com/ias/v1"
    const val UUID_A = "11111111-2222-3333-4444-555555555555"
    const val UUID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    val schemas: SpecSchemas by lazy { SpecSchemas.loadBundled() }

    fun config(
        accessLevel: AccessLevel = AccessLevel.FULL,
        allowSecretTools: Boolean = true,
        limits: Limits = Limits(maxRetries = 0),
        downloadDir: Path? = null,
        transform: (ServerConfig) -> ServerConfig = { it },
    ) = transform(
        ServerConfig(
            baseUrl = BASE_URL,
            apiKey = Secret(API_KEY),
            policy = ToolPolicy(accessLevel = accessLevel, allowSecretTools = allowSecretTools),
            limits = limits,
            downloadDir = downloadDir,
        ),
    )

    /** A harness wiring a [ToolExecutor] to a [MockEngine] and recording requests and audit events. */
    class Harness(
        val config: ServerConfig = config(),
        updates: com.jitunicornfx.mcp.insightappsec.update.UpdateStatusSource? = null,
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData = { respondJson("{}") },
    ) {
        val requests: MutableList<HttpRequestData> = Collections.synchronizedList(mutableListOf())
        val audits: MutableList<AuditEvent> = Collections.synchronizedList(mutableListOf())
        val engine = MockEngine { request ->
            requests += request
            handler(request)
        }
        val client = InsightAppSecClient(config.baseUrl, config.apiKey, config.limits, engine, sleeper = {})
        val executor = ToolExecutor(config, client, schemas, AuditSink { audits += it }, updates = updates)

        suspend fun call(tool: String, args: JsonObject? = null): CallToolResult = executor.call(tool, args)
    }

    fun MockRequestHandleScope.respondJson(
        body: String,
        status: HttpStatusCode = HttpStatusCode.OK,
        extraHeaders: Map<String, String> = emptyMap(),
    ): HttpResponseData = respond(
        body,
        status,
        headersOf(
            *(extraHeaders.mapValues { listOf(it.value) } + (HttpHeaders.ContentType to listOf("application/json")))
                .toList().toTypedArray(),
        ),
    )

    /** Builds a minimal valid argument object for [endpoint]. */
    fun validArgs(endpoint: Endpoint): JsonObject = buildJsonObject {
        endpoint.params.filter { it.required }.forEach { param ->
            when (param.type) {
                ParamType.Uuid -> put(param.argName, UUID_A)
                ParamType.SafeId -> put(param.argName, "attack-1")
                else -> error("unexpected required param type ${param.type}")
            }
        }
        when (endpoint.body) {
            is BodySpec.Json -> put(InputValidator.BODY, buildJsonObject { put("name", "example") })
            BodySpec.Binary -> put(InputValidator.CONTENT_TEXT, "openapi: 3.0.0")
            null -> Unit
        }
        if (endpoint.risk == Risk.DESTRUCTIVE) put(InputValidator.CONFIRM, JsonPrimitive(true))
    }

    val CallToolResult.text: String get() = content.filterIsInstance<TextContent>().joinToString("\n") { it.text }
}
