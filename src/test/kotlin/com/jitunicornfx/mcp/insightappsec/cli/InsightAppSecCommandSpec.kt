package com.jitunicornfx.mcp.insightappsec.cli

import com.github.ajalt.clikt.command.test
import com.jitunicornfx.mcp.insightappsec.TestFixtures
import com.jitunicornfx.mcp.insightappsec.api.AccessLevel
import com.jitunicornfx.mcp.insightappsec.security.InjectionMode
import com.jitunicornfx.mcp.insightappsec.server.HttpSettings
import com.jitunicornfx.mcp.insightappsec.update.Release
import com.jitunicornfx.mcp.insightappsec.update.SemVer
import com.jitunicornfx.mcp.insightappsec.update.UpdateFixtures
import com.jitunicornfx.mcp.insightappsec.update.UpdateOutcome
import com.jitunicornfx.mcp.insightappsec.update.UpdateService
import com.jitunicornfx.mcp.insightappsec.update.UpdateStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import io.kotest.core.spec.style.FunSpec
import io.kotest.engine.spec.tempdir
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.modelcontextprotocol.kotlin.sdk.server.Server
import java.io.File

class InsightAppSecCommandSpec : FunSpec({

    class FakeUpdates(
        var outcome: UpdateOutcome = UpdateOutcome.UpToDate("1.0.0"),
        var pending: SemVer? = null,
        var error: Exception? = null,
    ) : UpdateService {
        val calls = mutableListOf<String>()
        val done = CompletableDeferred<Unit>()
        var closed = false
        override suspend fun check(force: Boolean): UpdateOutcome = record("check:$force")
        override suspend fun update(force: Boolean): UpdateOutcome = record("update:$force")
        override suspend fun resumePending(): SemVer? {
            calls += "resume"
            return pending
        }
        override suspend fun status() = UpdateStatus("1.0.0", true, false, null, null, null, null, null)
        private fun record(call: String): UpdateOutcome {
            calls += call
            try {
                error?.let { throw it }
                return outcome
            } finally {
                done.complete(Unit)
            }
        }
        override fun close() {
            closed = true
        }
    }

    class RecordingLauncher(private val hold: suspend () -> Unit = {}) : Launcher {
        var stdioServer: Server? = null
        var httpSettings: HttpSettings? = null
        override suspend fun stdio(server: Server) {
            stdioServer = server
            hold()
        }
        override suspend fun http(server: Server, settings: HttpSettings) {
            httpSettings = settings
            hold()
        }
    }

    val env = mapOf("INSIGHTAPPSEC_API_KEY" to TestFixtures.API_KEY)

    fun command(
        launcher: Launcher = RecordingLauncher(),
        messages: MutableList<String> = mutableListOf(),
        updates: FakeUpdates = FakeUpdates(),
    ) = InsightAppSecCommand(launcher, { messages += it }, { updates })

    val newer: Release = UpdateFixtures.release("1.2.0", byteArrayOf(1))

    /** Runs the stdio server until the background update work has finished. */
    suspend fun runWithBackground(args: List<String>, updates: FakeUpdates, extraEnv: Map<String, String> = emptyMap()): List<String> {
        val messages = mutableListOf<String>()
        val launcher = RecordingLauncher {
            withTimeout(10_000) { updates.done.await() }
            delay(300) // let the background job print its result
        }
        command(launcher, messages, updates).test(args, envvars = env + extraEnv).statusCode shouldBe 0
        updates.closed shouldBe true
        return messages
    }

    test("defaults: stdio transport, read-only, US region") {
        val launcher = RecordingLauncher()
        val messages = mutableListOf<String>()
        val result = command(launcher, messages).test(emptyList(), envvars = env)
        result.statusCode shouldBe 0
        launcher.stdioServer!!.tools.size shouldBe 52
        messages.single() shouldContain "52 tools enabled"
        messages.single() shouldNotContain TestFixtures.API_KEY
    }

    test("--list-tools prints the exposed tools and exits") {
        val launcher = RecordingLauncher()
        val result = command(launcher).test(listOf("--list-tools", "--access-level", "full", "--allow-secret-tools"), envvars = env)
        result.stdout.lines().filter { it.isNotBlank() }.size shouldBe 105
        result.stdout shouldContain "ias_delete_app"
        launcher.stdioServer shouldBe null
    }

    test("include and exclude filters") {
        val out = command().test(
            listOf("--list-tools", "--access-level", "read-write", "--include-tools", "Scans, ias_get_apps", "--exclude-tools", "ias_submit_scan"),
            envvars = env,
        ).stdout
        out shouldContain "ias_get_scans"
        out shouldContain "ias_get_apps"
        val names = out.lines().map { it.trim().split(Regex("\\s+")).first() }
        names.contains("ias_submit_scan") shouldBe false
        names.contains("ias_submit_scan_action") shouldBe true
        out shouldNotContain "ias_get_targets"
    }

    test("missing or malformed API key is a usage error") {
        command().test(emptyList()).statusCode shouldBe 1
        command().test(emptyList()).stderr shouldContain "No API key"
        command().test(emptyList(), envvars = mapOf("INSIGHTAPPSEC_API_KEY" to "bad key")).stderr shouldContain "malformed"
    }

    test("API key can be read from a file") {
        val file = File(tempdir(), "key.txt").apply { writeText("  ${TestFixtures.API_KEY}\n") }
        command().test(listOf("--api-key-file", file.path, "--list-tools")).statusCode shouldBe 0
        val big = File(tempdir(), "big.txt").apply { writeText("x".repeat(5000)) }
        command().test(listOf("--api-key-file", big.path)).stderr shouldContain "unexpectedly large"
    }

    test("buildConfig maps every option") {
        val cmd = command()
        val dir = tempdir()
        cmd.test(
            listOf(
                "--list-tools", "--region", "eu", "--access-level", "read-write", "--injection-mode", "redact",
                "--no-redact-secrets", "--download-dir", dir.path, "--calls-per-minute", "10",
                "--mutations-per-minute", "2", "--max-output-chars", "5000", "--request-timeout", "9",
            ),
            envvars = env,
        ).statusCode shouldBe 0
        val config = cmd.buildConfig()
        config.baseUrl shouldBe "https://eu.api.insight.rapid7.com/ias/v1"
        config.policy.accessLevel shouldBe AccessLevel.READ_WRITE
        config.injectionMode shouldBe InjectionMode.REDACT
        config.redactSecrets shouldBe false
        config.downloadDir shouldNotBe null
        config.limits.callsPerMinute shouldBe 10
        config.limits.mutationsPerMinute shouldBe 2
        config.limits.maxOutputChars shouldBe 5000
        config.limits.requestTimeout.inWholeSeconds shouldBe 9
    }

    test("base URL override is validated") {
        command().test(listOf("--base-url", "https://evil.example/ias/v1", "--list-tools"), envvars = env).stderr shouldContain
            "not a Rapid7 Insight API host"
        command().test(
            listOf("--base-url", "http://127.0.0.1:9/ias/v1", "--allow-custom-host", "--allow-insecure-http", "--list-tools"),
            envvars = env,
        ).statusCode shouldBe 0
        command().test(listOf("--region", "bad/region"), envvars = env).statusCode shouldBe 1
    }

    test("http transport with explicit token") {
        val launcher = RecordingLauncher()
        val token = "k".repeat(40)
        command(launcher).test(
            listOf("--transport", "http", "--port", "9000", "--path", "/x", "--legacy-sse", "--allowed-origin", "localhost"),
            envvars = env + ("INSIGHTAPPSEC_MCP_HTTP_TOKEN" to token),
        ).statusCode shouldBe 0
        val s = launcher.httpSettings!!
        s.port shouldBe 9000
        s.path shouldBe "/x"
        s.legacySse shouldBe true
        s.authToken.value shouldBe token
        s.allowedOrigins shouldBe listOf("localhost")
        s.allowedHosts shouldBe null
    }

    test("http transport generates a strong token when none is given") {
        val launcher = RecordingLauncher()
        val messages = mutableListOf<String>()
        command(launcher, messages).test(listOf("--transport", "http"), envvars = env).statusCode shouldBe 0
        val token = launcher.httpSettings!!.authToken.value
        token.length shouldBe 43
        messages.any { it.contains("generated HTTP bearer token") && it.contains(token) } shouldBe true
        (InsightAppSecCommand.generateToken() == token) shouldBe false
    }

    test("http transport rejects short tokens and unsafe remote binds") {
        command().test(listOf("--transport", "http", "--http-token", "short"), envvars = env).stderr shouldContain "at least 32"
        command().test(listOf("--transport", "http", "--host", "0.0.0.0"), envvars = env).stderr shouldContain "--allow-remote"
        command().test(listOf("--transport", "http", "--host", "0.0.0.0", "--allow-remote"), envvars = env).stderr shouldContain
            "--allowed-host"
        val launcher = RecordingLauncher()
        val messages = mutableListOf<String>()
        command(launcher, messages).test(
            listOf("--transport", "http", "--host", "0.0.0.0", "--allow-remote", "--allowed-host", "mcp.internal"),
            envvars = env,
        ).statusCode shouldBe 0
        launcher.httpSettings!!.allowedHosts shouldBe listOf("mcp.internal")
        messages.any { it.contains("without TLS") } shouldBe true
    }

    context("updates") {
        test("--check-update reports without needing an API key") {
            val updates = FakeUpdates(outcome = UpdateOutcome.Available("1.0.0", newer, installable = true))
            val result = command(updates = updates).test(listOf("--check-update"))
            result.statusCode shouldBe 0
            result.stdout shouldContain "1.2.0 is available"
            updates.calls shouldBe listOf("check:true")
        }

        test("--update installs, and fails when it cannot") {
            val ok = FakeUpdates(outcome = UpdateOutcome.Installed(SemVer(1, 2, 0), applied = true))
            command(updates = ok).test(listOf("--update")).stdout shouldContain "updated to 1.2.0"
            ok.calls shouldBe listOf("update:true")

            val failed = command(updates = FakeUpdates(outcome = UpdateOutcome.Failed("SHA-256 mismatch"))).test(listOf("--update"))
            failed.statusCode shouldBe 1
            failed.stderr shouldContain "SHA-256 mismatch"

            val notJar = command(updates = FakeUpdates(outcome = UpdateOutcome.Available("1.0.0", newer, installable = false))).test(listOf("--update"))
            notJar.statusCode shouldBe 1
            notJar.stderr shouldContain "manually"
        }

        test("--no-auto-update only reports a new release, on stderr") {
            val updates = FakeUpdates(outcome = UpdateOutcome.Available("1.0.0", newer, installable = true))
            val messages = runWithBackground(listOf("--no-auto-update"), updates)
            updates.calls shouldBe listOf("resume", "check:false")
            messages.any { it.contains("1.2.0 is available") } shouldBe true
            val viaEnv = FakeUpdates()
            runWithBackground(emptyList(), viaEnv, mapOf("INSIGHTAPPSEC_AUTO_UPDATE" to "false"))
            viaEnv.calls shouldBe listOf("resume", "check:false")
        }

        test("auto-update is on by default: installs in the background and finishes staged updates") {
            val updates = FakeUpdates(outcome = UpdateOutcome.Installed(SemVer(1, 2, 0), applied = false), pending = SemVer(1, 1, 0))
            val messages = runWithBackground(emptyList(), updates)
            updates.calls shouldBe listOf("resume", "update:false")
            messages.any { it.contains("finishing the update to version 1.1.0") } shouldBe true
            messages.any { it.contains("when this process exits") } shouldBe true
        }

        test("the update service is shared with the status tool and settings carry the auto-update choice") {
            val cmd = command()
            cmd.test(listOf("--check-update", "--no-auto-update")).statusCode shouldBe 0
            cmd.updateSettings().autoUpdate shouldBe false
            command().also { it.test(listOf("--check-update")) }.updateSettings().autoUpdate shouldBe true
            val launcher = RecordingLauncher()
            command(launcher).test(emptyList(), envvars = env).statusCode shouldBe 0
            launcher.stdioServer!!.tools.keys.contains("ias_status") shouldBe true
        }

        test("quiet outcomes stay quiet and errors never stop the server") {
            val quiet = FakeUpdates(outcome = UpdateOutcome.Skipped("checked recently"))
            runWithBackground(emptyList(), quiet).none { it.contains("Update") } shouldBe true
            val broken = FakeUpdates(error = IllegalStateException("boom"))
            runWithBackground(emptyList(), broken).any { it.contains("update check failed: boom") } shouldBe true
        }

        test("--no-update-check disables the background check") {
            val updates = FakeUpdates()
            command(updates = updates).test(listOf("--no-update-check"), envvars = env).statusCode shouldBe 0
            updates.calls shouldBe emptyList()
        }

        test("update settings: repository validation, token and state directory") {
            command().test(listOf("--check-update", "--update-repo", "../evil")).statusCode shouldBe 1
            val dir = tempdir()
            val cmd = command()
            cmd.test(
                listOf("--check-update", "--update-repo", "me/fork", "--update-state-dir", dir.path),
                envvars = mapOf("INSIGHTAPPSEC_UPDATE_TOKEN" to " tok "),
            ).statusCode shouldBe 0
            val settings = cmd.updateSettings()
            settings.repo shouldBe "me/fork"
            settings.token!!.value shouldBe "tok"
            settings.stateDir shouldBe dir.toPath()
            val defaults = command().also { it.test(listOf("--check-update")) }.updateSettings()
            defaults.repo shouldBe InsightAppSecCommand.DEFAULT_UPDATE_REPO
            defaults.token shouldBe null
            defaults.stateDir.toString() shouldContain ".insightappsec-mcp"
        }

        test("the default update service skips installs outside the release jar") {
            // Under the test runner this is a development-style classes directory, so nothing can be installed and
            // nothing is fetched until a check is requested.
            defaultUpdateService(UpdateSettings("o/r", null, tempdir().toPath())).use { service ->
                service.resumePending() shouldBe null
            }
        }
    }

    test("version and help") {
        command().test(listOf("--version")).stdout shouldContain "1.0.0"
        command().test(listOf("--help")).stdout shouldContain "Read-only by default"
    }
})
