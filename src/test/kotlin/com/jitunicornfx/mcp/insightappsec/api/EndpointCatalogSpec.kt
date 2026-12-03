package com.jitunicornfx.mcp.insightappsec.api

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldStartWith

class EndpointCatalogSpec : FunSpec({

    val catalog = EndpointCatalog.endpoints
    val spec = TestFixtures.schemas

    test("implements every operation in the bundled OpenAPI spec, and nothing else") {
        val implemented = catalog.map { it.verb.name to it.pathTemplate }
        implemented shouldContainExactlyInAnyOrder spec.operations()
        catalog.size shouldBe 102
    }

    test("operation ids match the spec") {
        catalog.filter { spec.operationId(it.verb.name, it.pathTemplate) != it.operationId }.shouldBeEmpty()
    }

    test("tool names are unique, prefixed and valid MCP identifiers") {
        catalog.map { it.toolName }.toSet().size shouldBe catalog.size
        catalog.forEach {
            it.toolName shouldStartWith Endpoint.TOOL_PREFIX
            Regex("^[a-z0-9_]{1,64}$").matches(it.toolName) shouldBe true
        }
    }

    test("path parameters exactly match the placeholders in each path template") {
        catalog.forEach { endpoint ->
            val placeholders = Regex("\\{([^}]+)}").findAll(endpoint.pathTemplate).map { it.groupValues[1] }.toList()
            endpoint.pathParams.map { it.apiName } shouldContainExactlyInAnyOrder placeholders
            endpoint.pathParams.all { it.required } shouldBe true
        }
    }

    test("risk classification follows the HTTP semantics") {
        catalog.filter { it.verb == HttpVerb.DELETE }.forEach { it.risk shouldBe Risk.DESTRUCTIVE }
        catalog.filter { it.verb == HttpVerb.GET }.forEach { it.risk shouldBe Risk.READ }
        catalog.filter { it.verb == HttpVerb.PATCH }.forEach { it.risk shouldBe Risk.WRITE }
        // POSTs that only read data:
        EndpointCatalog.byTool("ias_perform_search")!!.risk shouldBe Risk.READ
        EndpointCatalog.byTool("ias_get_documentation_by_variances")!!.risk shouldBe Risk.READ
        // Credential regeneration invalidates the old credential:
        EndpointCatalog.byTool("ias_regenerate_engine_credential")!!.risk shouldBe Risk.DESTRUCTIVE
    }

    test("every JSON body references a schema that exists in the spec") {
        catalog.mapNotNull { it.body as? BodySpec.Json }.forEach { body ->
            (body.schemaName in spec.schemaNames) shouldBe true
        }
    }

    test("byTool returns null for unknown names") {
        EndpointCatalog.byTool("ias_nope") shouldBe null
        EndpointCatalog.byTool("ias_get_apps") shouldNotBe null
    }

    test("access levels are cumulative") {
        AccessLevel.READ_ONLY.allows shouldBe setOf(Risk.READ)
        AccessLevel.READ_WRITE.allows shouldBe setOf(Risk.READ, Risk.WRITE)
        AccessLevel.FULL.allows shouldBe Risk.entries.toSet()
    }

    test("endpoint helpers") {
        val e = EndpointCatalog.byTool("ias_get_files")!!
        e.queryParams.map { it.argName } shouldContainExactlyInAnyOrder listOf("index", "size", "sort", "page_token")
        e.idempotent shouldBe true
        EndpointCatalog.byTool("ias_create_app")!!.idempotent shouldBe false
    }
})
