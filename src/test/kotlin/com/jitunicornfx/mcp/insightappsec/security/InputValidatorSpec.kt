package com.jitunicornfx.mcp.insightappsec.security

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.TestFixtures.UUID_A
import com.jitunicornfx.mcp.insightappsec.api.EndpointCatalog
import com.jitunicornfx.mcp.insightappsec.api.HttpVerb
import com.jitunicornfx.mcp.insightappsec.api.RequestBody
import com.jitunicornfx.mcp.insightappsec.config.Limits
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Base64

class InputValidatorSpec : FunSpec({

    val validator = InputValidator(Limits(maxRequestBodyBytes = 2_000, maxUploadBytes = 16))
    fun ep(name: String) = EndpointCatalog.byTool(name)!!
    fun args(vararg pairs: Pair<String, Any?>) = JsonObject(
        pairs.associate { (k, v) ->
            k to when (v) {
                null -> kotlinx.serialization.json.JsonNull
                is String -> JsonPrimitive(v)
                is Number -> JsonPrimitive(v)
                is Boolean -> JsonPrimitive(v)
                is kotlinx.serialization.json.JsonElement -> v
                else -> error("unsupported")
            }
        },
    )

    test("every catalog endpoint accepts its minimal valid arguments") {
        EndpointCatalog.endpoints.forEach { endpoint ->
            val call = validator.validate(endpoint, TestFixtures.validArgs(endpoint))
            call.request.verb shouldBe endpoint.verb
            call.request.pathSegments.joinToString("/", prefix = "/") shouldBe
                endpoint.pathTemplate.replace(Regex("\\{attack-id}"), "attack-1").replace(Regex("\\{[^}]+}"), UUID_A)
        }
    }

    test("path identifiers must be UUIDs - blocks path traversal and URL injection") {
        val endpoint = ep("ias_get_app")
        listOf("../../admin", "x/../y", "abc", "$UUID_A/../x", "$UUID_A?x=1", "%2e%2e", " ").forEach { bad ->
            shouldThrow<ToolInputException> { validator.validate(endpoint, args("app_id" to bad)) }.message shouldContain "UUID"
        }
        validator.validate(endpoint, args("app_id" to UUID_A.uppercase())).identifiers["app-id"] shouldBe UUID_A
    }

    test("safe ids reject traversal") {
        val endpoint = ep("ias_get_attack")
        listOf("..", "a/b", "a b", "x".repeat(129)).forEach { bad ->
            shouldThrow<ToolInputException> { validator.validate(endpoint, args("module_id" to UUID_A, "attack_id" to bad)) }
        }
    }

    test("unknown and missing arguments are rejected") {
        shouldThrow<ToolInputException> { validator.validate(ep("ias_get_apps"), args("evil" to 1)) }.message shouldContain "Unknown"
        shouldThrow<ToolInputException> { validator.validate(ep("ias_get_app"), null) }.message shouldContain "Missing"
        shouldThrow<ToolInputException> { validator.validate(ep("ias_get_app"), args("app_id" to null)) }
        shouldThrow<ToolInputException> { validator.validate(ep("ias_get_app"), args("app_id" to buildJsonArray {})) }
        shouldThrow<ToolInputException> { validator.validate(ep("ias_get_app"), args("app_id" to 5)) }
    }

    test("pagination arguments are typed and bounded") {
        val endpoint = ep("ias_get_scans")
        val call = validator.validate(endpoint, args("index" to 2, "size" to "25", "sort" to "scan.submit_time,DESC", "page_token" to "NDM0NTk="))
        call.request.query shouldContainExactly listOf(
            "index" to "2", "size" to "25", "sort" to "scan.submit_time,DESC", "page-token" to "NDM0NTk=",
        )
        call.request.verb shouldBe HttpVerb.GET
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("size" to 0)) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("size" to 1001)) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("size" to "ten")) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("sort" to "name;DROP")) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("sort" to "a".repeat(300))) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("page_token" to "a&b=c")) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("sort" to 1)) }
    }

    test("booleans") {
        validator.validate(ep("ias_get_tags"), args("root" to true)).request.query shouldContainExactly listOf("root" to "true")
        shouldThrow<ToolInputException> { validator.validate(ep("ias_get_tags"), args("root" to "maybe")) }
    }

    test("destructive tools require confirm=true") {
        val endpoint = ep("ias_delete_app")
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("app_id" to UUID_A)) }.message shouldContain "confirm"
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("app_id" to UUID_A, "confirm" to false)) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("app_id" to UUID_A, "confirm" to "true")) }
        validator.validate(endpoint, args("app_id" to UUID_A, "confirm" to true)).request.verb shouldBe HttpVerb.DELETE
    }

    test("JSON bodies are bounded and screened") {
        val endpoint = ep("ias_create_app")
        shouldThrow<ToolInputException> { validator.validate(endpoint, args()) }.message shouldContain "body"
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("body" to "not-an-object")) }
        shouldThrow<ToolInputException> {
            validator.validate(endpoint, args("body" to buildJsonObject { put("name", "x".repeat(3000)) }))
        }.message shouldContain "limit"
        shouldThrow<ToolInputException> {
            validator.validate(endpoint, args("body" to buildJsonObject { put("password", SecretRedactor.PLACEHOLDER) }))
        }.message shouldContain "placeholder"
        shouldThrow<ToolInputException> {
            validator.validate(endpoint, args("body" to buildJsonObject { put("name", "hi​there") }))
        }.message shouldContain "invisible"
        shouldThrow<ToolInputException> {
            validator.validate(endpoint, args("body" to buildJsonObject { put("na‮me", "x") }))
        }
        var deep: kotlinx.serialization.json.JsonElement = JsonPrimitive(1)
        repeat(40) { deep = buildJsonArray { add(deep) } }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("body" to buildJsonObject { put("a", deep) })) }
            .message shouldContain "deeply"

        val ok = validator.validate(
            endpoint,
            args("body" to buildJsonObject { put("name", "App\r\nline"); put("n", kotlinx.serialization.json.JsonNull) }),
        )
        (ok.request.body as RequestBody.Json).json shouldContain "App"
    }

    test("optional bodies may be omitted") {
        val optional = com.jitunicornfx.mcp.insightappsec.api.Endpoint(
            "x-op", HttpVerb.POST, "/x", "X", "x", com.jitunicornfx.mcp.insightappsec.api.Risk.WRITE,
            body = com.jitunicornfx.mcp.insightappsec.api.BodySpec.Json("App", required = false),
        )
        validator.validate(optional, args()).request.body shouldBe null
        validator.validate(optional, TestFixtures.validArgs(optional) - "body").request.body shouldBe null
    }

    test("binary upload requires exactly one bounded, valid content argument") {
        val endpoint = ep("ias_upload_file")
        val ids = arrayOf<Pair<String, Any?>>("app_id" to UUID_A, "file_id" to UUID_A)
        shouldThrow<ToolInputException> { validator.validate(endpoint, args(*ids)) }
        shouldThrow<ToolInputException> {
            validator.validate(endpoint, args(*ids, "content_text" to "a", "content_base64" to "YQ=="))
        }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args(*ids, "content_base64" to "!!notb64")) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args(*ids, "content_text" to "")) }
        shouldThrow<ToolInputException> { validator.validate(endpoint, args(*ids, "content_text" to "x".repeat(17))) }
            .message shouldContain "upload limit"
        val b64 = validator.validate(endpoint, args(*ids, "content_base64" to Base64.getEncoder().encodeToString(byteArrayOf(1, 2, 3))))
        (b64.request.body as RequestBody.Binary).bytes.toList() shouldBe listOf<Byte>(1, 2, 3)
        validator.validate(endpoint, args(*ids, "content_text" to "hello")).request.body.shouldBeInstanceOf<RequestBody.Binary>()
    }

    test("download flag switches the Accept header for content endpoints") {
        val endpoint = ep("ias_get_report")
        validator.validate(endpoint, args("report_id" to UUID_A)).request.accept shouldBe "application/json"
        val dl = validator.validate(endpoint, args("report_id" to UUID_A, "download_content" to true))
        dl.downloadContent shouldBe true
        dl.request.accept shouldContain "application/pdf"
        shouldThrow<ToolInputException> { validator.validate(endpoint, args("report_id" to UUID_A, "download_content" to "yes")) }
    }

    test("allowedArguments lists every accepted argument") {
        InputValidator.allowedArguments(ep("ias_delete_tag")) shouldBe setOf("tag_id", "cascade", "confirm")
        InputValidator.allowedArguments(ep("ias_upload_file")) shouldBe setOf("app_id", "file_id", "content_base64", "content_text")
        InputValidator.allowedArguments(ep("ias_get_file")) shouldBe setOf("app_id", "file_id", "download_content")
    }
})

private operator fun JsonObject.minus(key: String) = JsonObject(this.filterKeys { it != key })
