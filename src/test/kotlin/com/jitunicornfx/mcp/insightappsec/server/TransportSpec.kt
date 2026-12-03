package com.jitunicornfx.mcp.insightappsec.server

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.api.AccessLevel
import com.jitunicornfx.mcp.insightappsec.config.Secret
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.ints.shouldBeGreaterThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PipedInputStream
import java.io.PipedOutputStream
import kotlin.time.Duration.Companion.seconds

class TransportSpec : FunSpec({

    val token = "t".repeat(40)
    val initialize =
        """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"""

    fun factory(level: AccessLevel = AccessLevel.READ_ONLY): McpServerFactory {
        val h = TestFixtures.Harness(TestFixtures.config(accessLevel = level, allowSecretTools = false))
        return McpServerFactory(h.config, h.executor, TestFixtures.schemas)
    }

    test("factory exposes enabled tools plus helpers, and security instructions") {
        val f = factory()
        f.tools.size shouldBe 52
        f.tools.map { it.name } shouldContain "ias_get_api_schema"
        f.tools.map { it.name } shouldNotContain "ias_delete_app"
        f.instructions shouldContain "UNTRUSTED DATA"
        f.instructions shouldContain "READ_ONLY"
        factory(AccessLevel.FULL).tools.size shouldBe 103
        f.create().tools.size shouldBe 52
    }

    test("HTTP settings validation") {
        shouldThrow<IllegalArgumentException> { HttpSettings(authToken = Secret("short")) }
        shouldThrow<IllegalArgumentException> { HttpSettings(port = 0, authToken = Secret(token)) }
        shouldThrow<IllegalArgumentException> { HttpSettings(path = "mcp", authToken = Secret(token)) }
        shouldThrow<IllegalArgumentException> { HttpSettings(path = "/a/../b", authToken = Secret(token)) }
        HttpSettings(authToken = Secret(token)).isLoopback shouldBe true
        HttpSettings(host = "localhost", authToken = Secret(token)).isLoopback shouldBe true
        HttpSettings(host = "0.0.0.0", authToken = Secret(token)).isLoopback shouldBe false
        HttpSettings(host = "no-such-host.invalid", authToken = Secret(token)).isLoopback shouldBe false
    }

    test("token comparison") {
        tokenMatches(null, Secret(token)) shouldBe false
        tokenMatches("wrong", Secret(token)) shouldBe false
        tokenMatches(token, Secret(token)) shouldBe true
    }

    test("Streamable HTTP: authentication, MCP handshake, tool listing and tool calls") {
        testApplication {
            val server = factory().create()
            application { installMcp(server, HttpSettings(authToken = Secret(token), legacySse = true)) }

            client.get("/healthz").bodyAsText() shouldBe "ok"

            val anon = client.post("/mcp") {
                contentType(ContentType.Application.Json)
                setBody(initialize)
            }
            anon.status shouldBe HttpStatusCode.Unauthorized
            anon.headers[HttpHeaders.WWWAuthenticate]!! shouldContain "Bearer"
            anon.headers["X-Content-Type-Options"] shouldBe "nosniff"

            client.post("/mcp") {
                header(HttpHeaders.Authorization, "Bearer wrong-token")
                contentType(ContentType.Application.Json)
                setBody(initialize)
            }.status shouldBe HttpStatusCode.Unauthorized

            client.get("/sse").status shouldBe HttpStatusCode.Unauthorized

            val tooBig = client.post("/mcp") {
                header(HttpHeaders.Authorization, "Bearer $token")
                contentType(ContentType.Application.Json)
                setBody("x".repeat(5 * 1024 * 1024))
            }
            tooBig.status shouldBe HttpStatusCode.PayloadTooLarge

            val rebinding = client.post("/mcp") {
                header(HttpHeaders.Authorization, "Bearer $token")
                header(HttpHeaders.Host, "attacker.example")
                contentType(ContentType.Application.Json)
                setBody(initialize)
            }
            rebinding.status.value shouldBeGreaterThanOrEqual 400

            val init = client.post("/mcp") {
                header(HttpHeaders.Host, "localhost")
                header(HttpHeaders.Authorization, "Bearer $token")
                header(HttpHeaders.Accept, "application/json, text/event-stream")
                contentType(ContentType.Application.Json)
                setBody(initialize)
            }
            init.status shouldBe HttpStatusCode.OK
            val session = init.headers["Mcp-Session-Id"]
            session shouldNotBe null
            val initJson = Json.parseToJsonElement(init.bodyAsText()).jsonObject
            initJson["result"]!!.jsonObject["serverInfo"]!!.jsonObject["name"]!!.jsonPrimitive.content shouldBe "insightappsec-mcp"
            initJson["result"]!!.jsonObject["instructions"]!!.jsonPrimitive.content shouldContain "UNTRUSTED"

            suspend fun rpc(body: String) = client.post("/mcp") {
                header(HttpHeaders.Host, "localhost")
                header(HttpHeaders.Authorization, "Bearer $token")
                header(HttpHeaders.Accept, "application/json, text/event-stream")
                header("Mcp-Session-Id", session)
                header("Mcp-Protocol-Version", "2025-06-18")
                contentType(ContentType.Application.Json)
                setBody(body)
            }

            rpc("""{"jsonrpc":"2.0","method":"notifications/initialized"}""").status.value shouldBeGreaterThanOrEqual 200

            val list = Json.parseToJsonElement(rpc("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""").bodyAsText()).jsonObject
            list["result"]!!.jsonObject["tools"]!!.jsonArray.size shouldBe 52

            val call = rpc(
                """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ias_server_info","arguments":{}}}""",
            ).bodyAsText()
            call shouldContain "READ_ONLY"

            val blocked = rpc(
                """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ias_get_app","arguments":{"app_id":"../x"}}}""",
            ).bodyAsText()
            blocked shouldContain "Invalid arguments"
        }
    }

    test("stdio transport answers initialize and tools/list over newline-delimited JSON-RPC") {
        val server = factory().create()
        val clientOut = PipedOutputStream()
        val serverIn = PipedInputStream(clientOut, 1 shl 20)
        val serverOut = PipedOutputStream()
        val clientIn = PipedInputStream(serverOut, 1 shl 20)
        val reader = BufferedReader(InputStreamReader(clientIn))

        runBlocking {
            val job = launch(Dispatchers.IO) { runStdio(server, serverIn, serverOut) }
            withTimeout(20.seconds) {
                withContext(Dispatchers.IO) {
                    clientOut.write((initialize + "\n").toByteArray())
                    clientOut.flush()
                    reader.readLine() shouldContain "insightappsec-mcp"
                    clientOut.write("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n".toByteArray())
                    clientOut.write("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n".toByteArray())
                    clientOut.flush()
                    reader.readLine() shouldContain "ias_get_apps"
                    clientOut.close()
                }
                job.join()
            }
        }
    }
})
