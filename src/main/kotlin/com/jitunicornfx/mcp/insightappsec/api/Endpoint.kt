package com.jitunicornfx.mcp.insightappsec.api

/** HTTP verbs used by the InsightAppSec API. */
enum class HttpVerb { GET, POST, PUT, PATCH, DELETE }

/**
 * How dangerous a tool is. Ordered from least to most privileged: the server only exposes tools whose
 * level is permitted by the configured [AccessLevel].
 */
enum class Risk {
    /** Reads data only. */
    READ,

    /** Creates or modifies resources, or starts activity such as a scan. */
    WRITE,

    /** Deletes resources or performs an irreversible/disruptive change. */
    DESTRUCTIVE,
}

/** The operator-selected ceiling for which tools are exposed. */
enum class AccessLevel(val allows: Set<Risk>) {
    READ_ONLY(setOf(Risk.READ)),
    READ_WRITE(setOf(Risk.READ, Risk.WRITE)),
    FULL(setOf(Risk.READ, Risk.WRITE, Risk.DESTRUCTIVE)),
}

/** The kind of value a parameter carries, which drives both its JSON schema and its validation. */
sealed interface ParamType {
    /** A UUID identifier. Path identifiers are always UUIDs in this API, which also prevents path injection. */
    data object Uuid : ParamType

    /** A non-UUID identifier restricted to a conservative character set (for example attack ids). */
    data object SafeId : ParamType

    data class Integer(val min: Int, val max: Int) : ParamType

    data object Bool : ParamType

    /** Sort expression such as `vulnerability.severity,DESC,vulnerability.status`. */
    data object Sort : ParamType

    /** Opaque page token (base64 / base64url alphabet). */
    data object PageToken : ParamType
}

/** Where a parameter goes in the HTTP request. */
enum class ParamLocation { PATH, QUERY }

data class ParamSpec(
    /** Name used by the API (for example `app-id` or `page-token`). */
    val apiName: String,
    val location: ParamLocation,
    val type: ParamType,
    val required: Boolean,
    val description: String,
) {
    /** Name exposed to MCP clients: snake_case so it is a valid identifier in every client. */
    val argName: String = apiName.replace('-', '_')
}

/** How the request body for an endpoint is supplied. */
sealed interface BodySpec {
    /** A JSON object body described by the named component schema in the bundled OpenAPI spec. */
    data class Json(val schemaName: String, val required: Boolean = true) : BodySpec

    /** Raw bytes sent as `application/octet-stream` (file content upload). */
    data object Binary : BodySpec
}

/** How the response of an endpoint should be requested and interpreted. */
enum class ResponseKind {
    /** JSON (or empty) responses. */
    JSON,

    /** Endpoint can return either JSON metadata or binary content, chosen per call via `download_content`. */
    JSON_OR_CONTENT,
}

/**
 * Description of a single InsightAppSec API operation. Every operation in the OpenAPI spec maps to exactly
 * one [Endpoint], and every [Endpoint] becomes exactly one MCP tool.
 */
data class Endpoint(
    val operationId: String,
    val verb: HttpVerb,
    val pathTemplate: String,
    val group: String,
    val summary: String,
    val risk: Risk,
    val params: List<ParamSpec> = emptyList(),
    val body: BodySpec? = null,
    val response: ResponseKind = ResponseKind.JSON,
    /** Response may contain secrets (for example engine credentials) that must not be shown unless allowed. */
    val returnsSecrets: Boolean = false,
    /** Content types accepted when `download_content` is requested. */
    val contentAccept: String? = null,
) {
    /** MCP tool name, for example `ias_get_apps`. */
    val toolName: String = TOOL_PREFIX + operationId.replace('-', '_')

    val pathParams: List<ParamSpec> get() = params.filter { it.location == ParamLocation.PATH }
    val queryParams: List<ParamSpec> get() = params.filter { it.location == ParamLocation.QUERY }

    /** Whether repeating the call has the same effect as calling it once (safe to retry). */
    val idempotent: Boolean get() = verb == HttpVerb.GET || verb == HttpVerb.PUT || verb == HttpVerb.DELETE

    companion object {
        const val TOOL_PREFIX = "ias_"
    }
}
