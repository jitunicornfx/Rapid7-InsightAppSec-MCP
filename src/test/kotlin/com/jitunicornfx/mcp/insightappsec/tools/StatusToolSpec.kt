package com.jitunicornfx.mcp.insightappsec.tools

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.TestFixtures.Harness
import com.jitunicornfx.mcp.insightappsec.TestFixtures.respondJson
import com.jitunicornfx.mcp.insightappsec.config.Limits
import com.jitunicornfx.mcp.insightappsec.update.SemVer
import com.jitunicornfx.mcp.insightappsec.update.UpdateStatus
import com.jitunicornfx.mcp.insightappsec.update.UpdateStatusSource
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.delay
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import kotlin.time.Duration.Companion.milliseconds

class StatusToolSpec : FunSpec({

    fun CallToolResult.json(): JsonObject = Json.parseToJsonElement((content.single() as TextContent).text).jsonObject
    fun JsonObject.obj(key: String) = getValue(key).jsonObject
    fun JsonObject.str(key: String) = get(key)?.jsonPrimitive?.content

    fun status(
        latest: SemVer? = null,
        staged: SemVer? = null,
        installed: SemVer? = null,
        error: String? = null,
        last: String? = null,
    ) = UpdateStatusSource { UpdateStatus("1.0.0", true, true, latest, error, staged, installed, last) }

    suspend fun Harness.status() = call(ToolDefinitions.STATUS_TOOL).json()

    test("reports version and a healthy connection without returning API data") {
        val h = Harness(handler = { respondJson("""{"data":[{"name":"SECRET-APP-NAME"}]}""") })
        val result = h.call(ToolDefinitions.STATUS_TOOL)
        (result.isError ?: false) shouldBe false
        val report = result.json()
        report.toString() shouldNotContain "SECRET-APP-NAME"
        report.obj("server").str("version") shouldBe "1.0.0"
        report.obj("server").str("name") shouldBe "insightappsec-mcp"
        val api = report.obj("insightappsec")
        api.str("base_url") shouldBe TestFixtures.BASE_URL
        api.str("reachable") shouldBe "true"
        api.str("authenticated") shouldBe "true"
        api.str("http_status") shouldBe "200"
        api.str("detail") shouldContain "API key is accepted"
        report.obj("updates").str("state") shouldBe "disabled"
        report.obj("updates").str("checks_enabled") shouldBe "false"

        val req = h.requests.single()
        req.method shouldBe HttpMethod.Get
        req.url.encodedPath shouldBe "/ias/v1/apps"
        req.url.parameters["size"] shouldBe "1"
        h.audits.single().tool shouldBe ToolDefinitions.STATUS_TOOL
        h.audits.single().outcome shouldBe "ok"
    }

    test("explains API failures") {
        val cases = mapOf(
            HttpStatusCode.Unauthorized to "rejected the key",
            HttpStatusCode.Forbidden to "lacks permission",
            HttpStatusCode.TooManyRequests to "rate limited",
            HttpStatusCode.InternalServerError to "HTTP 500",
        )
        cases.forEach { (code, detail) ->
            val h = Harness(handler = { respondJson("{}", code) })
            val api = h.status().obj("insightappsec")
            api.str("reachable") shouldBe "true"
            api.str("detail")!! shouldContain detail
            val auth = api["authenticated"]!!.jsonPrimitive
            auth.booleanOrNull shouldBe if (code.value in 401..403) false else null
            h.audits.single().outcome shouldBe "degraded"
        }
    }

    test("reports an unreachable API and a timeout") {
        val down = Harness(handler = { throw IOException("connection refused") })
        down.status().obj("insightappsec").let {
            it.str("reachable") shouldBe "false"
            it["authenticated"] shouldBe JsonPrimitive(null as Boolean?)
            it.str("detail")!! shouldContain "Could not reach the API"
        }
        val slow = Harness(
            config = TestFixtures.config(limits = Limits(maxRetries = 0, toolTimeout = 100.milliseconds)),
            handler = { delay(5_000); respondJson("{}") },
        )
        slow.status().obj("insightappsec").str("detail")!! shouldContain "timed out"
    }

    test("counts against the call rate limit") {
        val h = Harness(config = TestFixtures.config(limits = Limits(maxRetries = 0, callsPerMinute = 1)), handler = { respondJson("{}") })
        (h.call(ToolDefinitions.STATUS_TOOL).isError ?: false) shouldBe false
        val limited = h.call(ToolDefinitions.STATUS_TOOL)
        limited.isError shouldBe true
        (limited.content.single() as TextContent).text shouldContain "Rate limit"
    }

    test("reports each update state") {
        suspend fun updates(source: UpdateStatusSource) =
            Harness(handler = { respondJson("{}") }, updates = source).status().obj("updates")

        updates(status(latest = SemVer(1, 0, 0))).let {
            it.str("state") shouldBe "up_to_date"
            it.str("update_available") shouldBe "false"
            it.str("auto_update") shouldBe "true"
            it.str("self_updating_jar") shouldBe "true"
            it.str("latest_version") shouldBe "1.0.0"
        }
        updates(status(latest = SemVer(1, 2, 0), last = "insightappsec-mcp 1.2.0 is available")).let {
            it.str("state") shouldBe "update_available"
            it.str("update_available") shouldBe "true"
            it.str("last_result")!! shouldContain "1.2.0 is available"
        }
        updates(status(latest = SemVer(1, 2, 0), staged = SemVer(1, 2, 0))).let {
            it.str("state") shouldBe "staged_for_install"
            it.str("staged_version") shouldBe "1.2.0"
        }
        updates(status(latest = SemVer(1, 2, 0), installed = SemVer(1, 2, 0))).let {
            it.str("state") shouldBe "installed_restart_required"
            it.str("installed_version") shouldBe "1.2.0"
        }
        updates(status(error = "GitHub rate limit\u001b[31m")).let {
            it.str("state") shouldBe "unknown"
            it.str("error") shouldBe "GitHub rate limit[31m"
        }
        updates(UpdateStatusSource { error("status exploded") }).let {
            it.str("state") shouldBe "unknown"
            it.str("error") shouldBe "status exploded"
        }
    }

    test("a development build is never reported as updatable") {
        UpdateStatus("0.0.0-dev", true, false, SemVer(9, 0, 0), null, null, null, null).updateAvailable shouldBe false
    }
})
