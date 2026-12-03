package com.jitunicornfx.mcp.insightappsec.security

import com.jitunicornfx.mcp.insightappsec.api.ApiRequest
import com.jitunicornfx.mcp.insightappsec.api.BodySpec
import com.jitunicornfx.mcp.insightappsec.api.Endpoint
import com.jitunicornfx.mcp.insightappsec.api.ParamSpec
import com.jitunicornfx.mcp.insightappsec.api.ParamType
import com.jitunicornfx.mcp.insightappsec.api.RequestBody
import com.jitunicornfx.mcp.insightappsec.api.ResponseKind
import com.jitunicornfx.mcp.insightappsec.api.Risk
import com.jitunicornfx.mcp.insightappsec.config.Limits
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import java.util.Base64

/** Raised for any invalid tool input. The message is safe to show to the model. */
class ToolInputException(message: String) : IllegalArgumentException(message)

/** A tool call whose arguments have passed validation and been turned into an API request. */
data class ValidatedCall(
    val endpoint: Endpoint,
    val request: ApiRequest,
    val downloadContent: Boolean,
    /** Path identifiers (safe to log) keyed by API parameter name. */
    val identifiers: Map<String, String>,
)

/**
 * Strict, allow-list validation of tool arguments. Unknown arguments are rejected, every identifier must match
 * its expected format before it is placed in a URL, and bodies are bounded in size and depth.
 */
class InputValidator(private val limits: Limits) {

    fun validate(endpoint: Endpoint, arguments: JsonObject?): ValidatedCall {
        val args = arguments ?: JsonObject(emptyMap())
        val allowed = allowedArguments(endpoint)
        val unknown = args.keys - allowed
        if (unknown.isNotEmpty()) {
            throw ToolInputException(
                "Unknown argument(s): ${unknown.sorted().joinToString().take(200)}. " +
                    "Allowed: ${allowed.sorted().joinToString()}",
            )
        }

        if (endpoint.risk == Risk.DESTRUCTIVE) {
            // Must be a real JSON boolean `true`; the string "true" is not accepted as confirmation.
            val confirm = (args[CONFIRM] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
            if (confirm != true) {
                throw ToolInputException(
                    "${endpoint.toolName} is destructive. Ask the user to approve this exact action, then call " +
                        "again with \"$CONFIRM\": true.",
                )
            }
        }

        val pathValues = mutableMapOf<String, String>()
        val query = mutableListOf<Pair<String, String>>()
        for (param in endpoint.params) {
            val value = args[param.argName]
            if (value == null || value is JsonNull) {
                if (param.required) throw ToolInputException("Missing required argument '${param.argName}'.")
                continue
            }
            val text = validateParam(param, value)
            when (param.location) {
                com.jitunicornfx.mcp.insightappsec.api.ParamLocation.PATH -> pathValues[param.apiName] = text
                com.jitunicornfx.mcp.insightappsec.api.ParamLocation.QUERY -> query += param.apiName to text
            }
        }

        val segments = endpoint.pathTemplate.trim('/').split('/').map { segment ->
            if (segment.startsWith("{") && segment.endsWith("}")) {
                pathValues.getValue(segment.substring(1, segment.length - 1))
            } else {
                segment
            }
        }

        val body = when (val spec = endpoint.body) {
            is BodySpec.Json -> validateJsonBody(spec, args[BODY])
            BodySpec.Binary -> validateBinary(args)
            null -> null
        }

        val download = endpoint.response == ResponseKind.JSON_OR_CONTENT &&
            ((args[DOWNLOAD] as? JsonPrimitive)?.let { booleanArg(DOWNLOAD, it) } == true)

        val accept = if (download) endpoint.contentAccept ?: "*/*" else "application/json"
        return ValidatedCall(
            endpoint = endpoint,
            request = ApiRequest(
                verb = endpoint.verb,
                pathSegments = segments,
                query = query,
                body = body,
                accept = accept,
                idempotent = endpoint.idempotent,
            ),
            downloadContent = download,
            identifiers = pathValues,
        )
    }

    private fun validateParam(param: ParamSpec, value: JsonElement): String {
        val primitive = value as? JsonPrimitive
            ?: throw ToolInputException("Argument '${param.argName}' must be a scalar value.")
        return when (val type = param.type) {
            ParamType.Uuid -> {
                val s = stringArg(param.argName, primitive)
                if (!UUID.matches(s)) throw ToolInputException("Argument '${param.argName}' must be a UUID.")
                s.lowercase()
            }
            ParamType.SafeId -> {
                val s = stringArg(param.argName, primitive)
                if (!SAFE_ID.matches(s) || s.all { it == '.' }) {
                    throw ToolInputException("Argument '${param.argName}' has an invalid format.")
                }
                s
            }
            is ParamType.Integer -> {
                val n = primitive.intOrNull ?: primitive.content.trim().toIntOrNull()
                    ?: throw ToolInputException("Argument '${param.argName}' must be an integer.")
                if (n !in type.min..type.max) {
                    throw ToolInputException("Argument '${param.argName}' must be between ${type.min} and ${type.max}.")
                }
                n.toString()
            }
            ParamType.Bool -> booleanArg(param.argName, primitive).toString()
            ParamType.Sort -> {
                val s = stringArg(param.argName, primitive)
                if (s.length > 256 || !SORT.matches(s)) {
                    throw ToolInputException(
                        "Argument '${param.argName}' must look like 'field,DESC,other.field' (letters, digits, _ . ,).",
                    )
                }
                s
            }
            ParamType.PageToken -> {
                val s = stringArg(param.argName, primitive)
                if (!PAGE_TOKEN.matches(s)) throw ToolInputException("Argument '${param.argName}' is not a valid token.")
                s
            }
        }
    }

    private fun stringArg(name: String, primitive: JsonPrimitive): String {
        if (!primitive.isString) throw ToolInputException("Argument '$name' must be a string.")
        return primitive.content.trim()
    }

    private fun booleanArg(name: String, primitive: JsonPrimitive): Boolean =
        primitive.booleanOrNull ?: throw ToolInputException("Argument '$name' must be a boolean.")

    private fun validateJsonBody(spec: BodySpec.Json, value: JsonElement?): RequestBody? {
        if (value == null || value is JsonNull) {
            if (spec.required) throw ToolInputException("Missing required argument '$BODY' (a ${spec.schemaName} object).")
            return null
        }
        if (value !is JsonObject) throw ToolInputException("Argument '$BODY' must be a JSON object.")
        checkBodyContent(value, 0)
        val encoded = value.toString()
        if (encoded.toByteArray().size > limits.maxRequestBodyBytes) {
            throw ToolInputException("Argument '$BODY' exceeds the ${limits.maxRequestBodyBytes}-byte limit.")
        }
        return RequestBody.Json(encoded)
    }

    private fun checkBodyContent(element: JsonElement, depth: Int) {
        if (depth > MAX_BODY_DEPTH) throw ToolInputException("Argument '$BODY' is nested too deeply.")
        when (element) {
            is JsonObject -> element.forEach { (k, v) ->
                checkString(k)
                checkBodyContent(v, depth + 1)
            }
            is JsonArray -> element.forEach { checkBodyContent(it, depth + 1) }
            is JsonPrimitive -> if (element.isString) checkString(element.content)
            JsonNull -> Unit
        }
    }

    private fun checkString(value: String) {
        if (value.contains(SecretRedactor.PLACEHOLDER)) {
            throw ToolInputException(
                "The body contains the redaction placeholder ${SecretRedactor.PLACEHOLDER}. Omit redacted fields " +
                    "(or use a PATCH tool) instead of writing the placeholder back.",
            )
        }
        val hidden = value.codePoints().anyMatch {
            TextSanitizer.isStripped(it) && it != '\r'.code
        }
        if (hidden) {
            throw ToolInputException(
                "The body contains invisible or control characters (e.g. zero-width, bidi or Unicode tag " +
                    "characters), which are not allowed.",
            )
        }
    }

    private fun validateBinary(args: JsonObject): RequestBody {
        val b64 = args[CONTENT_BASE64] as? JsonPrimitive
        val text = args[CONTENT_TEXT] as? JsonPrimitive
        if ((b64 == null) == (text == null)) {
            throw ToolInputException("Provide exactly one of '$CONTENT_BASE64' or '$CONTENT_TEXT'.")
        }
        val bytes = if (b64 != null) {
            try {
                // Strict decoder (after removing line breaks): invalid characters are an error, not skipped.
                Base64.getDecoder().decode(stringArg(CONTENT_BASE64, b64).filterNot(Char::isWhitespace))
            } catch (_: IllegalArgumentException) {
                throw ToolInputException("'$CONTENT_BASE64' is not valid base64.")
            }
        } else {
            stringArg(CONTENT_TEXT, text!!).toByteArray()
        }
        if (bytes.isEmpty()) throw ToolInputException("File content must not be empty.")
        if (bytes.size > limits.maxUploadBytes) {
            throw ToolInputException("File content exceeds the ${limits.maxUploadBytes}-byte upload limit.")
        }
        return RequestBody.Binary(bytes)
    }

    companion object {
        const val BODY = "body"
        const val CONFIRM = "confirm"
        const val DOWNLOAD = "download_content"
        const val CONTENT_BASE64 = "content_base64"
        const val CONTENT_TEXT = "content_text"
        private const val MAX_BODY_DEPTH = 32

        val UUID = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        private val SAFE_ID = Regex("^[A-Za-z0-9_.-]{1,128}$")
        private val SORT = Regex("^[A-Za-z0-9_.]+(,[A-Za-z0-9_.]+)*$")
        private val PAGE_TOKEN = Regex("^[A-Za-z0-9+/=_-]{1,2048}$")

        fun allowedArguments(endpoint: Endpoint): Set<String> = buildSet {
            endpoint.params.forEach { add(it.argName) }
            when (endpoint.body) {
                is BodySpec.Json -> add(BODY)
                BodySpec.Binary -> {
                    add(CONTENT_BASE64)
                    add(CONTENT_TEXT)
                }
                null -> Unit
            }
            if (endpoint.response == ResponseKind.JSON_OR_CONTENT) add(DOWNLOAD)
            if (endpoint.risk == Risk.DESTRUCTIVE) add(CONFIRM)
        }
    }
}
