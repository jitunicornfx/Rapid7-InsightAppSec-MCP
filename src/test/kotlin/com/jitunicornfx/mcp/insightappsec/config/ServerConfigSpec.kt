package com.jitunicornfx.mcp.insightappsec.config

import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.api.AccessLevel
import com.jitunicornfx.mcp.insightappsec.api.EndpointCatalog
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain

class ServerConfigSpec : FunSpec({

    test("region resolves to the regional API base URL") {
        ServerConfig.regionBaseUrl("eu") shouldBe "https://eu.api.insight.rapid7.com/ias/v1"
        ServerConfig.regionBaseUrl(" US2 ") shouldBe "https://us2.api.insight.rapid7.com/ias/v1"
    }

    test("malformed regions are rejected (no host injection)") {
        listOf("evil.com/", "us.attacker", "", "u", "us@x").forEach {
            shouldThrow<ConfigException> { ServerConfig.regionBaseUrl(it) }
        }
    }

    test("base URL must be https on the Rapid7 domain by default") {
        ServerConfig.validateBaseUrl("https://ca.api.insight.rapid7.com/ias/v1/", false, false) shouldBe
            "https://ca.api.insight.rapid7.com/ias/v1"
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("http://us.api.insight.rapid7.com/ias/v1", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("https://attacker.example/ias/v1", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("https://us.api.insight.rapid7.com.evil.io/x", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("https://user:pw@us.api.insight.rapid7.com/ias/v1", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("https://us.api.insight.rapid7.com/ias/v1?x=1", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("https:///nohost", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("ht tp://bad url", false, false) }
        shouldThrow<ConfigException> { ServerConfig.validateBaseUrl("ftp://us.api.insight.rapid7.com/", false, false) }
    }

    test("custom hosts and http require explicit opt-in") {
        ServerConfig.validateBaseUrl("https://proxy.internal/ias/v1", allowCustomHost = true, allowInsecureHttp = false) shouldBe
            "https://proxy.internal/ias/v1"
        ServerConfig.validateBaseUrl("http://localhost:8080/ias/v1", allowCustomHost = true, allowInsecureHttp = true) shouldBe
            "http://localhost:8080/ias/v1"
    }

    test("API key format is validated, which also blocks header injection") {
        shouldThrow<ConfigException> { ServerConfig.validateApiKey("short") }
        shouldThrow<ConfigException> { ServerConfig.validateApiKey("abcdefghijklmnop\r\nX-Evil: 1") }
        shouldThrow<ConfigException> { ServerConfig.validateApiKey("abcdefghijklmnop qrs") }
        ServerConfig.validateApiKey(TestFixtures.API_KEY)
        shouldThrow<ConfigException> { TestFixtures.config { it.copy(apiKey = Secret("bad key")) } }
    }

    test("Secret never renders its value") {
        val s = Secret("super-secret-value-123")
        s.toString() shouldNotContain "super"
        TestFixtures.config().toString() shouldNotContain TestFixtures.API_KEY
        (s == Secret("super-secret-value-123")) shouldBe true
        (s == Secret("other")) shouldBe false
        s.hashCode() shouldBe "super-secret-value-123".hashCode()
        (s.equals("x")) shouldBe false
    }

    test("limits reject nonsensical values") {
        shouldThrow<IllegalArgumentException> { Limits(maxResponseBytes = 0) }
        shouldThrow<IllegalArgumentException> { Limits(maxOutputChars = 10) }
        shouldThrow<IllegalArgumentException> { Limits(maxStringChars = 0) }
        shouldThrow<IllegalArgumentException> { Limits(maxRequestBodyBytes = 0) }
        shouldThrow<IllegalArgumentException> { Limits(maxUploadBytes = 0) }
        shouldThrow<IllegalArgumentException> { Limits(maxInlineBinaryBytes = -1) }
        shouldThrow<IllegalArgumentException> { Limits(callsPerMinute = 0) }
        shouldThrow<IllegalArgumentException> { Limits(mutationsPerMinute = 0) }
        shouldThrow<IllegalArgumentException> { Limits(maxConcurrentRequests = 0) }
        shouldThrow<IllegalArgumentException> { Limits(maxRetries = 11) }
        Limits() shouldNotBe null
    }

    test("tool policy: access level, secrets, include and exclude") {
        val all = EndpointCatalog.endpoints
        val readOnly = ToolPolicy()
        all.count { readOnly.isEnabled(it) } shouldBe 49
        all.count { ToolPolicy(AccessLevel.READ_WRITE).isEnabled(it) } shouldBe 83
        all.count { ToolPolicy(AccessLevel.FULL).isEnabled(it) } shouldBe 100
        all.count { ToolPolicy(AccessLevel.FULL, allowSecretTools = true).isEnabled(it) } shouldBe 102

        val onlyScans = ToolPolicy(AccessLevel.FULL, include = setOf("scans"))
        all.filter { onlyScans.isEnabled(it) }.all { it.group == "Scans" } shouldBe true

        val byName = ToolPolicy(include = setOf("ias_get_apps", "get-scan"))
        all.filter { byName.isEnabled(it) }.map { it.toolName }.toSet() shouldBe setOf("ias_get_apps", "ias_get_scan")

        val excluded = ToolPolicy(exclude = setOf("Vulnerabilities"))
        all.filter { excluded.isEnabled(it) }.none { it.group == "Vulnerabilities" } shouldBe true
    }

    test("ConfigException message") {
        ConfigException("boom").message shouldContain "boom"
    }
})
