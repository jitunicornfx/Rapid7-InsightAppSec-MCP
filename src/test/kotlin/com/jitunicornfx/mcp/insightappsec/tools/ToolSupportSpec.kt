package com.jitunicornfx.mcp.insightappsec.tools

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.api.EndpointCatalog
import com.jitunicornfx.mcp.insightappsec.api.Risk
import io.kotest.core.spec.style.FunSpec
import io.kotest.engine.spec.tempdir
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldContainAll
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldEndWith
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

class ToolSupportSpec : FunSpec({

    context("ToolDefinitions") {
        val defs = ToolDefinitions(TestFixtures.schemas)

        test("every endpoint gets a schema, annotations and a security-aware description") {
            EndpointCatalog.endpoints.forEach { endpoint ->
                val tool = defs.toolFor(endpoint)
                tool.name shouldBe endpoint.toolName
                tool.annotations!!.readOnlyHint shouldBe (endpoint.risk == Risk.READ)
                tool.annotations!!.destructiveHint shouldBe (endpoint.risk == Risk.DESTRUCTIVE)
                tool.description!! shouldContain "untrusted API data"
                val props = tool.inputSchema.properties ?: JsonObject(emptyMap())
                endpoint.params.forEach { props.keys shouldContain it.argName }
                val required = tool.inputSchema.required.orEmpty()
                endpoint.params.filter { it.required }.forEach { required shouldContain it.argName }
                if (endpoint.risk == Risk.DESTRUCTIVE) {
                    required shouldContain "confirm"
                    tool.description!! shouldContain "DESTRUCTIVE"
                } else {
                    props.keys shouldNotContain "confirm"
                }
            }
        }

        test("uuid params carry a pattern and paging params carry bounds") {
            val tool = defs.toolFor(EndpointCatalog.byTool("ias_get_files")!!)
            val props = tool.inputSchema.properties!!
            props["app_id"]!!.jsonObject["format"]!!.jsonPrimitive.content shouldBe "uuid"
            props["size"]!!.jsonObject["maximum"]!!.jsonPrimitive.content shouldBe "1000"
            props["sort"]!!.jsonObject["maxLength"]!!.jsonPrimitive.content shouldBe "256"
            props["page_token"]!!.jsonObject["type"]!!.jsonPrimitive.content shouldBe "string"
            defs.toolFor(EndpointCatalog.byTool("ias_get_attack")!!).inputSchema.properties!!["attack_id"]!!
                .jsonObject["pattern"]!!.jsonPrimitive.content shouldContain "A-Za-z0-9"
            defs.toolFor(EndpointCatalog.byTool("ias_get_tags")!!).inputSchema.properties!!["root"]!!
                .jsonObject["type"]!!.jsonPrimitive.content shouldBe "boolean"
        }

        test("bodies, uploads and downloads are described") {
            val create = defs.toolFor(EndpointCatalog.byTool("ias_create_app")!!).inputSchema
            create.required!! shouldContain "body"
            create.properties!!["body"]!!.jsonObject["description"]!!.jsonPrimitive.content shouldContain "'App'"
            create.properties!!["body"]!!.jsonObject["properties"]!!.jsonObject.keys shouldNotContain "id"

            val options = defs.toolFor(EndpointCatalog.byTool("ias_patch_scan_config_options")!!).inputSchema
            options.properties!!["body"]!!.jsonObject["description"]!!.jsonPrimitive.content shouldContain "ias_get_api_schema"

            defs.toolFor(EndpointCatalog.byTool("ias_upload_file")!!).inputSchema.properties!!.keys shouldContainAll
                listOf("content_base64", "content_text")
            defs.toolFor(EndpointCatalog.byTool("ias_get_report")!!).inputSchema.properties!!.keys shouldContain "download_content"
            defs.toolFor(EndpointCatalog.byTool("ias_get_engine_credential")!!).description!! shouldContain "secret"
            defs.toolFor(EndpointCatalog.byTool("ias_get_modules")!!).inputSchema.required shouldBe null
        }

        test("helper tools") {
            val schema = defs.schemaTool()
            schema.name shouldBe ToolDefinitions.SCHEMA_TOOL
            schema.inputSchema.properties!!["schema_name"]!!.jsonObject["enum"]!!.jsonArray.size shouldBe 167
            defs.infoTool().annotations!!.readOnlyHint shouldBe true
        }
    }

    context("DownloadStore") {
        val clock = Clock.fixed(Instant.parse("2026-12-03T10:00:00Z"), ZoneOffset.UTC)

        test("writes new files with server-chosen names, never overwriting") {
            val dir = tempdir().toPath()
            val store = DownloadStore(dir, clock)
            val a = store.save("../../etc/passwd", "application/pdf; charset=binary", byteArrayOf(1, 2))
            val b = store.save("../../etc/passwd", "application/pdf", byteArrayOf(3))
            a.path.parent shouldBe store.directory
            a.path.fileName.toString() shouldBe "etcpasswd-20261203T100000000Z.pdf"
            b.path.fileName.toString() shouldEndWith "-1.pdf"
            Files.readAllBytes(a.path).toList() shouldBe listOf<Byte>(1, 2)
            a.bytes shouldBe 2
            a.sha256 shouldBe DownloadStore.sha256(byteArrayOf(1, 2))
            store.save("", null, byteArrayOf(0)).path.fileName.toString() shouldContain "content-"
        }

        test("creates the directory and maps content types to safe extensions") {
            val dir = tempdir().toPath().resolve("nested/out")
            DownloadStore(dir).save("x", "text/csv", byteArrayOf(1)).path.fileName.toString() shouldEndWith ".csv"
            DownloadStore.extensionFor("application/zip") shouldBe "zip"
            DownloadStore.extensionFor("text/html") shouldBe "html"
            DownloadStore.extensionFor("application/x-msdownload") shouldBe "bin"
            DownloadStore.extensionFor(null) shouldBe "bin"
        }
    }

    context("audit") {
        test("logging sink renders events without throwing and omits empty fields") {
            LoggingAuditSink.record(AuditEvent("t", "READ", "ok", 200, 5, mapOf("app-id" to "x"), 1, 2))
            LoggingAuditSink.record(AuditEvent("t", "READ", "error", durationMs = 1))
            AuditEvent("t", "READ", "ok", durationMs = 1).identifiers shouldBe emptyMap()
        }
    }
})
