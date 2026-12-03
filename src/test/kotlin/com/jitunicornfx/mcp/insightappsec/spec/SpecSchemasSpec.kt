package com.jitunicornfx.mcp.insightappsec.spec

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

class SpecSchemasSpec : FunSpec({
    val schemas = TestFixtures.schemas

    test("loads all component schemas and operations") {
        schemas.schemaNames.size shouldBe 167
        schemas.operations().size shouldBe 102
        schemas.operationId("GET", "/apps") shouldBe "get-apps"
        schemas.operationId("GET", "/nope") shouldBe null
    }

    test("request schemas drop read-only properties and their required entries") {
        val file = schemas.resolve("File", forRequest = true)!!
        val props = file["properties"]!!.jsonObject
        props.containsKey("id") shouldBe false
        props.containsKey("content_available") shouldBe false
        props.containsKey("name") shouldBe true
        file.toString() shouldNotContain "\$ref"
        file.toString() shouldNotContain "\"example\""

        val full = schemas.resolve("File")!!
        full["properties"]!!.jsonObject.containsKey("id") shouldBe true
    }

    test("required list is removed when all required properties are read-only") {
        // ReferenceResource is readOnly with required id.
        val ref = schemas.resolve("ReferenceResource", forRequest = true)!!
        ref.containsKey("readOnly") shouldBe false
        val custom = SpecSchemas(
            Json.parseToJsonElement(
                """{"paths":{},"components":{"schemas":{"A":{"properties":{"id":{"type":"string","readOnly":true},"n":{"type":"string"}},"required":["id"]},
                   "B":{"properties":{"id":{"type":"string","readOnly":true},"n":{"type":"string"}},"required":["id","n"]},
                   "Loop":{"properties":{"self":{"${'$'}ref":"#/components/schemas/Loop"},"missing":{"${'$'}ref":"#/components/schemas/Nope"}}}}}}""",
            ).jsonObject,
        )
        custom.resolve("A", forRequest = true)!!.containsKey("required") shouldBe false
        (custom.resolve("B", forRequest = true)!!["required"] as JsonArray).size shouldBe 1
        val loop = custom.resolve("Loop")!!.toString()
        loop shouldContain "See schema 'Loop'"
        loop shouldContain "See schema 'Nope'"
        custom.resolve("Missing") shouldBe null
    }

    test("small body schemas are inlined; large ones are summarised with a pointer") {
        schemas.bodySchema("App")["properties"]!!.jsonObject.containsKey("name") shouldBe true
        val options = schemas.bodySchema("ScanConfigOptions")
        options["description"].toString() shouldContain "ias_get_api_schema"
        (options["properties"] as JsonObject).containsKey("crawl_config") shouldBe true
        options.toString().length shouldNotBe 0
        (options.toString().length < SpecSchemas.INLINE_SCHEMA_LIMIT * 2) shouldBe true
    }

    test("depth limit stops expansion") {
        schemas.resolve("ScanConfigOptions", maxDepth = 1)!!.toString() shouldContain "See schema"
    }
})
