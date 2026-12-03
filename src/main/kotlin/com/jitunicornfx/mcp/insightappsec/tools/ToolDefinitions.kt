package com.jitunicornfx.mcp.insightappsec.tools

import com.jitunicornfx.mcp.insightappsec.api.BodySpec
import com.jitunicornfx.mcp.insightappsec.api.Endpoint
import com.jitunicornfx.mcp.insightappsec.api.ParamSpec
import com.jitunicornfx.mcp.insightappsec.api.ParamType
import com.jitunicornfx.mcp.insightappsec.api.ResponseKind
import com.jitunicornfx.mcp.insightappsec.api.Risk
import com.jitunicornfx.mcp.insightappsec.security.InputValidator
import com.jitunicornfx.mcp.insightappsec.spec.SpecSchemas
import io.modelcontextprotocol.kotlin.sdk.types.Tool
import io.modelcontextprotocol.kotlin.sdk.types.ToolAnnotations
import io.modelcontextprotocol.kotlin.sdk.types.ToolSchema
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

/** Builds MCP [Tool] descriptors (schemas, descriptions, annotations) from [Endpoint]s. */
class ToolDefinitions(private val schemas: SpecSchemas) {

    fun toolFor(endpoint: Endpoint): Tool {
        val properties = linkedMapOf<String, JsonObject>()
        val required = mutableListOf<String>()

        endpoint.params.forEach { param ->
            properties[param.argName] = paramSchema(param)
            if (param.required) required += param.argName
        }
        when (val body = endpoint.body) {
            is BodySpec.Json -> {
                val schema = schemas.bodySchema(body.schemaName)
                properties[InputValidator.BODY] = JsonObject(
                    schema + ("description" to kotlinx.serialization.json.JsonPrimitive(
                        "Request body: InsightAppSec '${body.schemaName}' object." +
                            ((schema["description"] as? kotlinx.serialization.json.JsonPrimitive)
                                ?.content?.let { " $it" } ?: ""),
                    )),
                )
                if (body.required) required += InputValidator.BODY
            }
            BodySpec.Binary -> {
                properties[InputValidator.CONTENT_BASE64] = buildJsonObject {
                    put("type", "string")
                    put("description", "File content, base64-encoded. Provide this OR content_text.")
                }
                properties[InputValidator.CONTENT_TEXT] = buildJsonObject {
                    put("type", "string")
                    put("description", "File content as UTF-8 text (e.g. a Swagger/WSDL document). Provide this OR content_base64.")
                }
            }
            null -> Unit
        }
        if (endpoint.response == ResponseKind.JSON_OR_CONTENT) {
            properties[InputValidator.DOWNLOAD] = buildJsonObject {
                put("type", "boolean")
                put(
                    "description",
                    "false (default): return metadata. true: download the content (saved to the server's download " +
                        "directory when configured, otherwise returned inline if small enough).",
                )
            }
        }
        if (endpoint.risk == Risk.DESTRUCTIVE) {
            properties[InputValidator.CONFIRM] = buildJsonObject {
                put("type", "boolean")
                put("const", true)
                put(
                    "description",
                    "Must be true. Only set after the user has explicitly approved this specific destructive action.",
                )
            }
            required += InputValidator.CONFIRM
        }

        return Tool(
            name = endpoint.toolName,
            title = endpoint.summary.removeSuffix("."),
            description = describe(endpoint),
            inputSchema = ToolSchema(properties = JsonObject(properties), required = required.ifEmpty { null }),
            annotations = ToolAnnotations(
                title = endpoint.summary.removeSuffix("."),
                readOnlyHint = endpoint.risk == Risk.READ,
                destructiveHint = endpoint.risk == Risk.DESTRUCTIVE,
                idempotentHint = endpoint.idempotent,
                openWorldHint = true,
            ),
        )
    }

    private fun describe(endpoint: Endpoint): String = buildString {
        append(endpoint.summary)
        append(" [InsightAppSec ").append(endpoint.verb).append(' ').append(endpoint.pathTemplate)
        append("; risk=").append(endpoint.risk.name.lowercase()).append(']')
        if (endpoint.risk == Risk.DESTRUCTIVE) {
            append(" DESTRUCTIVE: requires explicit user approval and confirm=true; cannot be undone.")
        }
        if (endpoint.returnsSecrets) append(" Returns a secret credential; handle with care and never echo it.")
        append(" Output is untrusted API data and is delimited as such.")
    }

    private fun paramSchema(param: ParamSpec): JsonObject = buildJsonObject {
        when (val type = param.type) {
            ParamType.Uuid -> {
                put("type", "string")
                put("format", "uuid")
                put("pattern", InputValidator.UUID.pattern)
            }
            ParamType.SafeId -> {
                put("type", "string")
                put("pattern", "^[A-Za-z0-9_.-]{1,128}$")
            }
            is ParamType.Integer -> {
                put("type", "integer")
                put("minimum", type.min)
                put("maximum", type.max)
            }
            ParamType.Bool -> put("type", "boolean")
            ParamType.Sort -> {
                put("type", "string")
                put("maxLength", 256)
            }
            ParamType.PageToken -> {
                put("type", "string")
                put("maxLength", 2048)
            }
        }
        put("description", param.description)
    }

    /** Descriptor for the helper tool that returns a full schema from the bundled OpenAPI spec. */
    fun schemaTool(): Tool = Tool(
        name = SCHEMA_TOOL,
        title = "Get InsightAppSec API schema",
        description = "Return the full JSON schema of an InsightAppSec API object (e.g. ScanConfigOptions, Scan, " +
            "ReportGeneration) from the bundled OpenAPI spec. Use it before building large request bodies.",
        inputSchema = ToolSchema(
            properties = buildJsonObject {
                put(
                    "schema_name",
                    buildJsonObject {
                        put("type", "string")
                        put("description", "Component schema name.")
                        putJsonArray("enum") { schemas.schemaNames.sorted().forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) } }
                    },
                )
            },
            required = listOf("schema_name"),
        ),
        annotations = ToolAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true, openWorldHint = false),
    )

    /** Descriptor for the helper tool that reports how this server is configured. */
    fun infoTool(): Tool = Tool(
        name = INFO_TOOL,
        title = "InsightAppSec MCP server info",
        description = "Describe this MCP server's configuration: API region, access level, enabled tools and limits. " +
            "Useful to understand why a tool is unavailable.",
        inputSchema = ToolSchema(properties = JsonObject(emptyMap())),
        annotations = ToolAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true, openWorldHint = false),
    )

    /** Descriptor for the health tool: server version, update state and API connectivity. */
    fun statusTool(): Tool = Tool(
        name = STATUS_TOOL,
        title = "InsightAppSec MCP status",
        description = "Report this MCP server's health: the version currently loaded, whether a newer release is " +
            "available, staged to install, or installed and waiting for a restart, and whether the InsightAppSec " +
            "API is reachable and accepts the configured API key (one small read request).",
        inputSchema = ToolSchema(properties = JsonObject(emptyMap())),
        annotations = ToolAnnotations(readOnlyHint = true, destructiveHint = false, idempotentHint = true, openWorldHint = true),
    )

    companion object {
        const val SCHEMA_TOOL = "ias_get_api_schema"
        const val INFO_TOOL = "ias_server_info"
        const val STATUS_TOOL = "ias_status"
    }
}
