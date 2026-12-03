package com.jitunicornfx.mcp.insightappsec.update

import com.jitunicornfx.mcp.insightappsec.config.Secret
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

class GitHubReleasesSpec : FunSpec({

    val hash = "ab".repeat(32)

    fun asset(id: Long, name: String, digest: String? = "sha256:$hash", state: String? = "uploaded") = buildJsonObject {
        put("id", id)
        put("name", name)
        put("size", 10)
        put("url", "https://api.github.com/repos/o/r/releases/assets/$id")
        digest?.let { put("digest", it) }
        state?.let { put("state", it) }
    }

    fun releaseJson(
        tag: String = "v1.2.0",
        draft: Boolean = false,
        prerelease: Boolean = false,
        html: String = "https://github.com/o/r/releases/tag/v1.2.0",
        assets: JsonArray = buildJsonArray {
            add(asset(1, GitHubReleases.JAR_ASSET))
            add(asset(2, GitHubReleases.CHECKSUM_ASSET, digest = null))
        },
    ) = buildJsonObject {
        put("tag_name", tag)
        put("draft", draft)
        put("prerelease", prerelease)
        put("html_url", html)
        put("assets", assets)
        put("unknown_field", JsonPrimitive(true))
    }.toString()

    val seen = mutableListOf<HttpRequestData>()

    fun client(token: String? = "t".repeat(40), handler: suspend MockRequestHandleScope.(HttpRequestData) -> io.ktor.client.request.HttpResponseData) =
        GitHubReleases("o/r", token?.let(::Secret), MockEngine { req -> seen += req; handler(req) })

    beforeTest { seen.clear() }

    context("latest release") {
        test("parses the release, prefers GitHub's digest, and sends the API headers") {
            val release = client { respond(releaseJson(), HttpStatusCode.OK) }.use { it.latest()!! }
            release.version shouldBe SemVer(1, 2, 0)
            release.jar.sha256 shouldBe hash
            release.jar.apiUrl shouldBe "https://api.github.com/repos/o/r/releases/assets/1"
            release.checksum!!.sha256 shouldBe null
            release.pageUrl shouldBe "https://github.com/o/r/releases/tag/v1.2.0"
            val req = seen.single()
            req.url.toString() shouldBe "https://api.github.com/repos/o/r/releases/latest"
            req.headers[HttpHeaders.Authorization] shouldBe "Bearer ${"t".repeat(40)}"
            req.headers[HttpHeaders.UserAgent] shouldBe "insightappsec-mcp/1.0.0"
            req.headers["X-GitHub-Api-Version"] shouldBe "2022-11-28"
        }

        test("no releases, drafts and prereleases mean nothing to install") {
            client(token = null) { respond("", HttpStatusCode.NotFound) }.use { it.latest() shouldBe null }
            seen.single().headers[HttpHeaders.Authorization] shouldBe null
            client { respond(releaseJson(draft = true), HttpStatusCode.OK) }.use { it.latest() shouldBe null }
            client { respond(releaseJson(prerelease = true), HttpStatusCode.OK) }.use { it.latest() shouldBe null }
        }

        test("HTTP errors are reported") {
            client { respond("", HttpStatusCode.Forbidden) }.use { shouldThrow<UpdateException> { it.latest() }.message shouldContain "rate limit" }
            client { respond("", HttpStatusCode.TooManyRequests) }.use { shouldThrow<UpdateException> { it.latest() } }
            client { respond("", HttpStatusCode.BadGateway) }.use { shouldThrow<UpdateException> { it.latest() }.message shouldContain "HTTP 502" }
        }

        test("malformed or hostile release data is rejected") {
            client { respond("{not json", HttpStatusCode.OK) }.use { shouldThrow<UpdateException> { it.latest() }.message shouldContain "Unexpected" }
            client { respond(releaseJson(tag = "v2.0.0-beta\u001b[31m"), HttpStatusCode.OK) }.use {
                shouldThrow<UpdateException> { it.latest() }.message shouldContain "'v2.0.0-beta31m'"
            }
            client { respond(releaseJson(assets = buildJsonArray { add(asset(1, "other.jar")) }), HttpStatusCode.OK) }.use {
                shouldThrow<UpdateException> { it.latest() }.message shouldContain "has no insightappsec-mcp-all.jar"
            }
            client { respond(releaseJson(assets = buildJsonArray { add(asset(1, GitHubReleases.JAR_ASSET, state = "starter")) }), HttpStatusCode.OK) }.use {
                shouldThrow<UpdateException> { it.latest() }
            }
            client { respond("x".repeat(3 * 1024 * 1024), HttpStatusCode.OK) }.use {
                shouldThrow<UpdateException> { it.latest() }.message shouldContain "limit"
            }
        }

        test("odd digests and page URLs are dropped rather than trusted") {
            val assets = buildJsonArray { add(asset(1, GitHubReleases.JAR_ASSET, digest = "md5:abc", state = null)) }
            val release = client { respond(releaseJson(html = "https://evil.example/x", assets = assets), HttpStatusCode.OK) }.use { it.latest()!! }
            release.jar.sha256 shouldBe null
            release.pageUrl shouldBe null
            release.checksum shouldBe null
            GitHubReleases.parseDigest("SHA256:${hash.uppercase()}") shouldBe hash
            GitHubReleases.parseChecksumFile("$hash *file.jar") shouldBe hash
            GitHubReleases.parseChecksumFile("") shouldBe null
        }

        test("the repository name is validated") {
            shouldThrow<IllegalArgumentException> { GitHubReleases("../etc") }
            shouldThrow<IllegalArgumentException> { GitHubReleases("o/r/extra") }
            GitHubReleases("jitunicornfx/Rapid7-InsightAppSec-MCP").close()
        }
    }

    context("downloads") {
        val asset = ReleaseAsset(1, GitHubReleases.JAR_ASSET, 5, "https://api.github.com/repos/o/r/releases/assets/1", hash)
        val payload = "hello".toByteArray()

        test("follows a redirect to GitHub storage without forwarding the token, and hashes the bytes") {
            val out = java.io.ByteArrayOutputStream()
            val sha = client { req ->
                if (req.url.host == "api.github.com") {
                    respond("", HttpStatusCode.Found, headersOf(HttpHeaders.Location, "https://release-assets.githubusercontent.com/x?sig=1"))
                } else {
                    respond(payload, HttpStatusCode.OK, headersOf(HttpHeaders.ContentLength, "5"))
                }
            }.use { it.download(asset, 100) { b, n -> out.write(b, 0, n) } }
            out.toByteArray().decodeToString() shouldBe "hello"
            sha shouldBe UpdateFixtures.sha256(payload)
            seen[0].headers[HttpHeaders.Authorization] shouldBe "Bearer ${"t".repeat(40)}"
            seen[0].headers[HttpHeaders.Accept] shouldBe "application/octet-stream"
            seen[1].headers[HttpHeaders.Authorization] shouldBe null
        }

        test("refuses redirects to untrusted hosts or plain http") {
            for (location in listOf("https://evil.example/jar", "http://objects.githubusercontent.com/jar")) {
                client { respond("", HttpStatusCode.Found, headersOf(HttpHeaders.Location, location)) }.use {
                    shouldThrow<UpdateException> { it.download(asset, 100) { _, _ -> } }.message shouldContain "untrusted location"
                }
            }
            client { respond("") }.use {
                shouldThrow<UpdateException> { it.download(asset.copy(apiUrl = "https://evil.example/a"), 100) { _, _ -> } }
            }
        }

        test("redirect loops, missing locations and errors fail") {
            client { respond("", HttpStatusCode.Found, headersOf(HttpHeaders.Location, "https://github.com/loop")) }.use {
                shouldThrow<UpdateException> { it.download(asset, 100) { _, _ -> } }.message shouldContain "Too many redirects"
            }
            client { respond("", HttpStatusCode.Found) }.use {
                shouldThrow<UpdateException> { it.download(asset, 100) { _, _ -> } }.message shouldContain "without a Location"
            }
            client { respond("", HttpStatusCode.NotFound) }.use {
                shouldThrow<UpdateException> { it.download(asset, 100) { _, _ -> } }.message shouldContain "HTTP 404"
            }
        }

        test("size limits apply to the declared and the actual length") {
            client { respond(payload, HttpStatusCode.OK, headersOf(HttpHeaders.ContentLength, "999")) }.use {
                shouldThrow<UpdateException> { it.download(asset, 10) { _, _ -> } }.message shouldContain "larger than"
            }
            client { respond(ByteArray(50), HttpStatusCode.OK) }.use {
                shouldThrow<UpdateException> { it.download(asset, 10) { _, _ -> } }.message shouldContain "exceeded"
            }
        }
    }
})
