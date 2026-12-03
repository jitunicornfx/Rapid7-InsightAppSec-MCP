package com.jitunicornfx.mcp.insightappsec.spec

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

/**
 * Access to the InsightAppSec OpenAPI document bundled with the server. Used to give tools accurate request
 * body schemas and to back the `ias_get_api_schema` tool.
 */
class SpecSchemas(private val spec: JsonObject) {

    val components: JsonObject = spec["components"]!!.jsonObject["schemas"]!!.jsonObject

    val schemaNames: Set<String> get() = components.keys

    /** All (verb, path) operations declared in the spec, e.g. `GET /apps`. */
    fun operations(): Set<Pair<String, String>> = spec["paths"]!!.jsonObject.flatMap { (path, ops) ->
        ops.jsonObject.keys.filter { it in HTTP_METHODS }.map { it.uppercase() to path }
    }.toSet()

    fun operationId(verb: String, path: String): String? =
        (spec["paths"]?.jsonObject?.get(path)?.jsonObject?.get(verb.lowercase()) as? JsonObject)
            ?.get("operationId")?.let { (it as JsonPrimitive).contentOrNull }

    /**
     * Fully resolves component [name] (inlining `$ref`s up to [maxDepth] levels).
     * When [forRequest] is true, read-only properties are removed because the API ignores or rejects them.
     */
    fun resolve(name: String, forRequest: Boolean = false, maxDepth: Int = 12): JsonObject? {
        val schema = components[name] as? JsonObject ?: return null
        return resolveElement(schema, setOf(name), 0, maxDepth, forRequest) as JsonObject
    }

    /**
     * Schema used for a tool's `body` argument. Large schemas are summarised to their top-level properties so the
     * tool list stays small; the full schema is available through `ias_get_api_schema`.
     */
    fun bodySchema(name: String, maxChars: Int = INLINE_SCHEMA_LIMIT): JsonObject {
        val full = resolve(name, forRequest = true) ?: error("Unknown schema '$name' in bundled spec")
        if (full.toString().length <= maxChars) return full
        val properties = (full["properties"] as? JsonObject).orEmpty()
        return buildJsonObject {
            put("type", "object")
            put(
                "description",
                "InsightAppSec '$name' object. This schema is large; call ias_get_api_schema with " +
                    "schema_name='$name' for the full definition of each property.",
            )
            put(
                "properties",
                JsonObject(
                    properties.mapValues { (_, v) ->
                        val obj = v as? JsonObject
                        buildJsonObject {
                            obj?.get("type")?.let { put("type", it) }
                            obj?.get("description")?.let { put("description", it) }
                        }
                    },
                ),
            )
        }
    }

    private fun resolveElement(
        element: JsonElement,
        seen: Set<String>,
        depth: Int,
        maxDepth: Int,
        forRequest: Boolean,
    ): JsonElement = when (element) {
        is JsonObject -> {
            val ref = (element["\$ref"] as? JsonPrimitive)?.contentOrNull
            if (ref != null) {
                val refName = ref.substringAfterLast('/')
                val target = components[refName] as? JsonObject
                if (target == null || refName in seen || depth >= maxDepth) {
                    buildJsonObject {
                        put("type", "object")
                        put("description", "See schema '$refName' (ias_get_api_schema).")
                    }
                } else {
                    resolveElement(target, seen + refName, depth + 1, maxDepth, forRequest)
                }
            } else {
                resolveObject(element, seen, depth, maxDepth, forRequest)
            }
        }
        is JsonArray -> JsonArray(element.map { resolveElement(it, seen, depth, maxDepth, forRequest) })
        else -> element
    }

    private fun resolveObject(
        element: JsonObject,
        seen: Set<String>,
        depth: Int,
        maxDepth: Int,
        forRequest: Boolean,
    ): JsonObject {
        val readOnly = mutableSetOf<String>()
        val entries = element.entries.mapNotNull { (key, value) ->
            when {
                key in DROPPED_KEYS -> null
                key == "properties" && value is JsonObject -> {
                    val props = value.entries.mapNotNull { (prop, propSchema) ->
                        val resolved = resolveElement(propSchema, seen, depth, maxDepth, forRequest)
                        val isReadOnly = (propSchema as? JsonObject)?.get("readOnly")?.let {
                            (it as? JsonPrimitive)?.booleanOrNull
                        } == true
                        if (forRequest && isReadOnly) {
                            readOnly += prop
                            null
                        } else {
                            prop to resolved
                        }
                    }
                    key to JsonObject(props.toMap())
                }
                else -> key to resolveElement(value, seen, depth, maxDepth, forRequest)
            }
        }.toMap().toMutableMap()

        if (forRequest) entries.remove("readOnly")
        if (readOnly.isNotEmpty()) {
            (entries["required"] as? JsonArray)?.let { required ->
                val kept = required.filter { (it as? JsonPrimitive)?.contentOrNull !in readOnly }
                if (kept.isEmpty()) entries.remove("required") else entries["required"] = JsonArray(kept)
            }
        }
        return JsonObject(entries)
    }

    companion object {
        const val RESOURCE = "/openapi/insightappsec-api-v1.json"
        const val INLINE_SCHEMA_LIMIT = 8_000
        private val HTTP_METHODS = setOf("get", "post", "put", "patch", "delete")
        private val DROPPED_KEYS = setOf("example", "examples", "title")

        private val json = Json { ignoreUnknownKeys = true }

        /** Loads the spec bundled in the server's resources. */
        fun loadBundled(): SpecSchemas {
            val text = SpecSchemas::class.java.getResourceAsStream(RESOURCE)
                ?.use { it.readBytes().decodeToString() }
                ?: error("Bundled OpenAPI spec $RESOURCE is missing")
            return SpecSchemas(json.parseToJsonElement(text).jsonObject)
        }
    }
}
