package com.jitunicornfx.mcp.insightappsec.api

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.config.Limits
import com.jitunicornfx.mcp.insightappsec.config.Secret
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.toByteArray
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.header
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

class InsightAppSecClientSpec : FunSpec({

    fun client(
        limits: Limits = Limits(maxRetries = 3),
        sleeps: MutableList<Duration> = mutableListOf(),
        handler: suspend io.ktor.client.engine.mock.MockRequestHandleScope.(io.ktor.client.request.HttpRequestData) ->
        io.ktor.client.request.HttpResponseData,
    ) = InsightAppSecClient(TestFixtures.BASE_URL, Secret(TestFixtures.API_KEY), limits, MockEngine(handler)) {
        sleeps += it
    }

    test("sends API key, accept, user agent and encodes path segments and query") {
        var seen: io.ktor.client.request.HttpRequestData? = null
        val c = client { req ->
            seen = req
            respond("{\"ok\":true}", HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
        }
        val resp = c.execute(
            ApiRequest(HttpVerb.GET, listOf("apps", "a b/c"), listOf("sort" to "name,ASC", "page-token" to "x+y=")),
        )
        resp.isSuccess shouldBe true
        resp.body.decodeToString() shouldBe "{\"ok\":true}"
        resp.contentType shouldBe "application/json"
        val req = seen!!
        req.headers["X-Api-Key"] shouldBe TestFixtures.API_KEY
        req.headers[HttpHeaders.Accept] shouldBe "application/json"
        req.headers[HttpHeaders.UserAgent] shouldBe InsightAppSecClient.USER_AGENT
        req.url.encodedPath shouldBe "/ias/v1/apps/a%20b%2Fc"
        req.url.parameters["page-token"] shouldBe "x+y="
        c.urlFor(ApiRequest(HttpVerb.GET, listOf("scans"))) shouldBe "${TestFixtures.BASE_URL}/scans"
        c.close()
    }

    test("sends JSON and binary bodies with correct content types") {
        val types = mutableListOf<String?>()
        val bodies = mutableListOf<String>()
        val c = client { req ->
            types += req.body.contentType?.toString()
            bodies += req.body.toByteArray().decodeToString()
            respond("", HttpStatusCode.Created, headersOf(HttpHeaders.Location, "${TestFixtures.BASE_URL}/apps/x"))
        }
        c.execute(ApiRequest(HttpVerb.POST, listOf("apps"), body = RequestBody.Json("{\"name\":\"a\"}"))).location shouldContain "/apps/x"
        c.execute(ApiRequest(HttpVerb.POST, listOf("f"), body = RequestBody.Binary("raw".toByteArray())))
        types[0] shouldContain "application/json"
        types[1] shouldBe "application/octet-stream"
        bodies shouldBe listOf("{\"name\":\"a\"}", "raw")
    }

    test("retries 429 honouring Retry-After (capped) even for POST") {
        val calls = AtomicInteger()
        val sleeps = mutableListOf<Duration>()
        val c = client(sleeps = sleeps) {
            if (calls.incrementAndGet() < 3) {
                respond("", HttpStatusCode.TooManyRequests, headersOf(HttpHeaders.RetryAfter, if (calls.get() == 1) "2" else "999"))
            } else {
                respond("{}", HttpStatusCode.OK)
            }
        }
        c.execute(ApiRequest(HttpVerb.POST, listOf("search"), idempotent = false)).status shouldBe 200
        calls.get() shouldBe 3
        sleeps shouldBe listOf(2.seconds, 30.seconds)
    }

    test("retries 503 only for idempotent requests, with exponential backoff") {
        val calls = AtomicInteger()
        val sleeps = mutableListOf<Duration>()
        val c = client(sleeps = sleeps) { calls.incrementAndGet(); respond("busy", HttpStatusCode.ServiceUnavailable) }
        c.execute(ApiRequest(HttpVerb.GET, listOf("apps"))).status shouldBe 503
        calls.get() shouldBe 4
        sleeps.size shouldBe 3
        (sleeps[2] >= sleeps[0]) shouldBe true

        calls.set(0)
        c.execute(ApiRequest(HttpVerb.POST, listOf("apps"), idempotent = false)).status shouldBe 503
        calls.get() shouldBe 1
    }

    test("transport errors are retried for idempotent requests and then surfaced as ApiException") {
        val calls = AtomicInteger()
        val c = client(limits = Limits(maxRetries = 2)) { calls.incrementAndGet(); throw IOException("connection reset") }
        shouldThrow<ApiException> { c.execute(ApiRequest(HttpVerb.GET, listOf("apps"))) }.message shouldContain "IOException"
        calls.get() shouldBe 3
        calls.set(0)
        shouldThrow<ApiException> { c.execute(ApiRequest(HttpVerb.POST, listOf("apps"), idempotent = false)) }
        calls.get() shouldBe 1
    }

    test("response bodies larger than the limit are truncated and flagged") {
        val c = client(limits = Limits(maxResponseBytes = 10, maxRetries = 0)) { respond("x".repeat(100), HttpStatusCode.OK) }
        val resp = c.execute(ApiRequest(HttpVerb.GET, listOf("apps")))
        resp.truncated shouldBe true
        resp.body.size shouldBe 10
    }

    test("OkHttp engine does not follow redirects (API key never leaves the configured host)") {
        val leaked = AtomicInteger()
        val server = embeddedServer(CIO, port = 0, host = "127.0.0.1") {
            routing {
                get("/ias/v1/apps") { call.respondRedirect("/stolen") }
                get("/stolen") {
                    if (call.request.header("X-Api-Key") != null) leaked.incrementAndGet()
                    call.respondText("gotcha")
                }
            }
        }.start(wait = false)
        try {
            val port = server.engine.resolvedConnectors().first().port
            val c = InsightAppSecClient("http://127.0.0.1:$port/ias/v1", Secret(TestFixtures.API_KEY), Limits(maxRetries = 0))
            val resp = c.execute(ApiRequest(HttpVerb.GET, listOf("apps")))
            resp.status shouldBe 302
            leaked.get() shouldBe 0
            c.close()
        } finally {
            server.stop(0, 0)
        }
    }
})
