package com.jitunicornfx.mcp.insightappsec.update

import com.jitunicornfx.mcp.insightappsec.update.UpdateFixtures.release
import com.jitunicornfx.mcp.insightappsec.update.UpdateFixtures.releaseJar
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.engine.spec.tempdir
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

class UpdaterSpec : FunSpec({

    context("SemVer and BuildInfo") {
        test("parses plain versions only and orders numerically") {
            SemVer.parse("v1.2.3") shouldBe SemVer(1, 2, 3)
            SemVer.parse(" 10.0.0 ") shouldBe SemVer(10, 0, 0)
            listOf(null, "", "1.2", "1.2.3-rc1", "01.2.3", "1.2.3.4", "v1.2.x", "1.2.3\n<script>").forEach { SemVer.parse(it) shouldBe null }
            (SemVer(1, 10, 0) > SemVer(1, 9, 9)) shouldBe true
            SemVer(2, 0, 1).toString() shouldBe "2.0.1"
        }

        test("build version comes from the expanded resource") {
            BuildInfo.version shouldBe "1.0.0"
            BuildInfo.readVersion(null) shouldBe BuildInfo.DEV_VERSION
            BuildInfo.readVersion("version=\${version}".byteInputStream()) shouldBe BuildInfo.DEV_VERSION
            BuildInfo.readVersion("other=1".byteInputStream()) shouldBe BuildInfo.DEV_VERSION
            BuildInfo.readVersion("version= 2.0.0 ".byteInputStream()) shouldBe "2.0.0"
        }
    }

    context("JarVerifier") {
        test("accepts a release jar and reads its version") {
            val jar = releaseJar(tempdir().toPath().resolve("a.jar"), "1.2.0")
            JarVerifier.versionOf(jar) shouldBe SemVer(1, 2, 0)
            JarVerifier.verify(jar, SemVer(1, 2, 0))
            shouldThrow<UpdateException> { JarVerifier.verify(jar, SemVer(1, 3, 0)) }.message shouldContain "expected 1.3.0"
        }

        test("rejects files that are not self-updating release jars") {
            val dir = tempdir().toPath()
            val cases = listOf(
                "not a valid jar" to dir.resolve("x.jar").also { Files.writeString(it, "hello") },
                "not an insightappsec-mcp release jar" to releaseJar(dir.resolve("b.jar"), "1.0.0", selfUpdate = false),
                "not an insightappsec-mcp release jar" to releaseJar(dir.resolve("c.jar"), "1.0.0", mainClass = "evil.Main"),
                "missing the update helper" to releaseJar(dir.resolve("d.jar"), "1.0.0", helper = false),
                "no build information" to releaseJar(dir.resolve("e.jar"), "1.0.0", buildInfo = false),
                "no release version" to releaseJar(dir.resolve("f.jar"), "1.0.0-SNAPSHOT"),
            )
            cases.forEach { (message, path) -> shouldThrow<UpdateException> { JarVerifier.versionOf(path) }.message shouldContain message }
        }

        test("finds the running jar only when it is the release jar") {
            val dir = tempdir().toPath()
            JarVerifier.runningJar(null) shouldBe null
            JarVerifier.runningJar(dir) shouldBe null
            JarVerifier.runningJar(dir.resolve("x.txt").also { Files.writeString(it, "x") }) shouldBe null
            JarVerifier.runningJar(dir.resolve("bad.jar").also { Files.writeString(it, "x") }) shouldBe null
            JarVerifier.runningJar(releaseJar(dir.resolve("lib.jar"), "1.0.0", selfUpdate = false)) shouldBe null
            val good = releaseJar(dir.resolve("app.jar"), "1.0.0")
            JarVerifier.runningJar(good) shouldBe good.toAbsolutePath().normalize()
            // Under the test runner the code comes from a classes directory, not a jar.
            JarVerifier.runningJar() shouldBe null
            JarVerifier.isSelfUpdating(null) shouldBe false
        }
    }

    context("UpdateInstaller") {
        test("replaces an unlocked jar directly") {
            val dir = tempdir().toPath()
            val target = releaseJar(dir.resolve("app.jar"), "1.0.0")
            val installer = UpdateInstaller(target) { _, _ -> error("helper should not run") }
            releaseJar(installer.staged, "1.1.0")
            installer.install() shouldBe UpdateInstaller.Result.APPLIED
            JarVerifier.versionOf(target) shouldBe SemVer(1, 1, 0)
            Files.exists(installer.staged) shouldBe false
        }

        test("hands over to the helper when the jar cannot be replaced") {
            val dir = tempdir().toPath()
            // A non-empty directory cannot be replaced, like a jar locked by a running JVM on Windows.
            val target = Files.createDirectories(dir.resolve("app.jar")).also { Files.writeString(it.resolve("f"), "x") }
            val launched = mutableListOf<Pair<Path, Path>>()
            val installer = UpdateInstaller(target) { s, t -> launched += s to t }
            releaseJar(installer.staged, "1.1.0")
            installer.install() shouldBe UpdateInstaller.Result.DEFERRED
            launched.single() shouldBe (installer.staged to target)
        }

        test("resumes newer staged updates and discards stale or broken ones") {
            val dir = tempdir().toPath()
            val target = releaseJar(dir.resolve("app.jar"), "1.0.0")
            val installer = UpdateInstaller(target) { _, _ -> error("unexpected") }
            installer.resume(SemVer(1, 0, 0)) shouldBe null

            releaseJar(installer.staged, "1.0.0")
            installer.resume(SemVer(1, 0, 0)) shouldBe null
            Files.exists(installer.staged) shouldBe false

            Files.writeString(installer.staged, "garbage")
            installer.resume(SemVer(1, 0, 0)) shouldBe null
            Files.exists(installer.staged) shouldBe false

            releaseJar(installer.staged, "1.4.0")
            installer.resume(SemVer(1, 0, 0)) shouldBe SemVer(1, 4, 0)
            JarVerifier.versionOf(target) shouldBe SemVer(1, 4, 0)
        }
    }

    context("ApplyUpdate helper") {
        test("copies the staged jar over the target after the parent exits") {
            val dir = tempdir().toPath()
            val staged = dir.resolve("s.jar").also { Files.writeString(it, "new") }
            val target = dir.resolve("t.jar").also { Files.writeString(it, "old") }
            var waitedFor = 0L
            ApplyUpdate.run(42, staged, target, waitForExit = { waitedFor = it }) shouldBe true
            waitedFor shouldBe 42
            Files.readString(target) shouldBe "new"
            Files.exists(staged) shouldBe true
        }

        test("gives up after the retry budget") {
            val dir = tempdir().toPath()
            val staged = dir.resolve("s.jar").also { Files.writeString(it, "new") }
            val target = Files.createDirectories(dir.resolve("t.jar")).also { Files.writeString(it.resolve("f"), "x") }
            ApplyUpdate.run(1, staged, target, attempts = 3, retryDelayMillis = 1, waitForExit = {}) shouldBe false
            Files.exists(dir.resolve(".t.jar.applying")) shouldBe false
        }

        test("main ignores bad arguments and applies with good ones") {
            val dir = tempdir().toPath()
            val staged = dir.resolve("s.jar").also { Files.writeString(it, "new") }
            val target = dir.resolve("t.jar").also { Files.writeString(it, "old") }
            main(arrayOf())
            main(arrayOf("nope", staged.toString(), target.toString()))
            Files.readString(target) shouldBe "old"
            main(arrayOf(exitedPid().toString(), staged.toString(), target.toString()))
            Files.readString(target) shouldBe "new"
        }

        test("the process launcher runs the helper in a separate JVM") {
            val dir = tempdir().toPath()
            val staged = dir.resolve("s.jar").also { Files.writeString(it, "fresh") }
            val target = dir.resolve("t.jar").also { Files.writeString(it, "stale") }
            val classpath = listOf(ApplyUpdate::class.java, Unit::class.java)
                .joinToString(File.pathSeparator) { File(it.protectionDomain.codeSource.location.toURI()).path }
            val pid = exitedPid()
            ProcessHelperLauncher(pid = { pid }, classpath = { classpath }).launch(staged, target)
            val deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos()
            while (Files.readString(target) != "fresh" && System.nanoTime() < deadline) Thread.sleep(100)
            Files.readString(target) shouldBe "fresh"
        }
    }

    context("Updater") {
        val now = Instant.parse("2026-12-03T10:00:00Z")
        val clock = Clock.fixed(now, ZoneOffset.UTC)

        class Env(currentVersion: String = "1.0.0", withInstaller: Boolean = true) {
            val dir: Path = tempdir().toPath()
            val target: Path = releaseJar(dir.resolve("app.jar"), "1.0.0")
            val helperCalls = mutableListOf<Path>()
            val installer = UpdateInstaller(target) { s, _ -> helperCalls.add(s) }
            val source = FakeSource()
            val updater = Updater(currentVersion, source, installer.takeIf { withInstaller }, dir.resolve("state"), clock)

            fun publish(version: String, digest: Boolean = true, checksum: String? = null, size: Long? = null): ByteArray {
                val bytes = Files.readAllBytes(releaseJar(dir.resolve("r-$version.jar"), version))
                val sha = UpdateFixtures.sha256(bytes)
                source.release = release(version, bytes, digest = if (digest) sha else null, checksum = checksum != null, size = size ?: bytes.size.toLong())
                source.files[1] = bytes
                checksum?.let { source.files[2] = it.replace("SHA", sha).toByteArray() }
                return bytes
            }
        }

        test("development builds never update") {
            val env = Env(currentVersion = "0.0.0-dev")
            env.updater.check(force = true) shouldBe UpdateOutcome.Skipped("development build 0.0.0-dev")
            env.updater.resumePending() shouldBe null
            env.source.latestCalls shouldBe 0
        }

        test("reports up to date when there is no newer release") {
            val env = Env()
            env.updater.check(force = true).shouldBeInstanceOf<UpdateOutcome.UpToDate>().message shouldContain "1.0.0 is up to date"
            env.publish("1.0.0")
            env.updater.check(force = true).shouldBeInstanceOf<UpdateOutcome.UpToDate>()
        }

        test("check reports a newer release without installing it") {
            val env = Env()
            env.publish("1.2.0")
            val outcome = env.updater.check(force = true).shouldBeInstanceOf<UpdateOutcome.Available>()
            outcome.message shouldContain "1.2.0 is available (running 1.0.0): https://github.com/o/r/releases/tag/v1.2.0"
            outcome.message shouldContain "--update"
            JarVerifier.versionOf(env.target) shouldBe SemVer(1, 0, 0)
        }

        test("update installs a verified newer release") {
            val env = Env()
            val bytes = env.publish("1.2.0")
            val outcome = env.updater.update(force = true).shouldBeInstanceOf<UpdateOutcome.Installed>()
            outcome.applied shouldBe true
            outcome.message shouldContain "Restart"
            Files.readAllBytes(env.target).toList() shouldBe bytes.toList()
            Files.exists(env.installer.download) shouldBe false
            UpdateOutcome.Installed(SemVer(1, 2, 0), applied = false).message shouldContain "when this process exits"
        }

        test("update falls back to the .sha256 file when GitHub has no digest") {
            val env = Env()
            env.publish("1.3.0", digest = false, checksum = "SHA  insightappsec-mcp-all.jar\n")
            env.updater.update(force = true).shouldBeInstanceOf<UpdateOutcome.Installed>()
            JarVerifier.versionOf(env.target) shouldBe SemVer(1, 3, 0)
        }

        test("update refuses anything that fails verification") {
            suspend fun failure(setup: Env.() -> Unit): String {
                val env = Env().apply(setup)
                val outcome = env.updater.update(force = true).shouldBeInstanceOf<UpdateOutcome.Failed>()
                JarVerifier.versionOf(env.target) shouldBe SemVer(1, 0, 0)
                Files.exists(env.installer.download) shouldBe false
                Files.exists(env.installer.staged) shouldBe false
                return outcome.message
            }
            failure { publish("1.2.0", digest = false) } shouldContain "no SHA-256 digest"
            failure { publish("1.2.0", digest = false, checksum = "not-a-hash") } shouldContain "no SHA-256 digest"
            failure { publish("1.2.0"); source.files[1] = source.files.getValue(1) + byteArrayOf(0) } shouldContain "SHA-256 mismatch"
            failure { publish("1.2.0", size = 3) } shouldContain "size mismatch"
            failure {
                publish("1.2.0")
                val other = Files.readAllBytes(releaseJar(dir.resolve("other.jar"), "1.1.0"))
                source.files[1] = other
                source.release = source.release!!.copy(jar = source.release!!.jar.copy(sha256 = UpdateFixtures.sha256(other), size = other.size.toLong()))
            } shouldContain "is version 1.1.0, expected 1.2.0"
            failure { source.error = UpdateException("GitHub returned HTTP 500") } shouldContain "HTTP 500"
        }

        test("update without a release jar only reports availability") {
            val env = Env(withInstaller = false)
            env.publish("1.2.0")
            val outcome = env.updater.update(force = true).shouldBeInstanceOf<UpdateOutcome.Available>()
            outcome.installable shouldBe false
            outcome.message shouldContain "download the new jar manually"
            env.updater.resumePending() shouldBe null
        }

        test("checks are throttled across runs unless forced") {
            val env = Env()
            env.publish("1.2.0")
            env.updater.check(force = false).shouldBeInstanceOf<UpdateOutcome.Available>()
            env.updater.check(force = false) shouldBe UpdateOutcome.Skipped("checked within the last 24 hours")
            env.updater.check(force = true).shouldBeInstanceOf<UpdateOutcome.Available>()
            env.source.latestCalls shouldBe 2
            // A timestamp in the future (clock change) does not block checks.
            Files.writeString(env.dir.resolve("state/last-update-check"), now.plusSeconds(3600).toEpochMilli().toString())
            env.updater.check(force = false).shouldBeInstanceOf<UpdateOutcome.Available>()
            UpdateOutcome.Skipped("x").message shouldBe "Update check skipped: x."
        }

        test("only one instance updates at a time") {
            val env = Env()
            env.publish("1.2.0")
            Files.createDirectories(env.dir.resolve("state"))
            FileChannel.open(env.dir.resolve("state/update.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { ch ->
                ch.lock().use {
                    env.updater.check(force = true) shouldBe UpdateOutcome.Skipped("another instance is checking for updates")
                    env.updater.resumePending() shouldBe null
                }
            }
            env.source.latestCalls shouldBe 0
        }

        test("resumes a staged update and closes the source") {
            val env = Env()
            releaseJar(env.installer.staged, "1.5.0")
            env.updater.resumePending() shouldBe SemVer(1, 5, 0)
            JarVerifier.versionOf(env.target) shouldBe SemVer(1, 5, 0)
            env.updater.close()
            env.source.closed shouldBe true
            env.helperCalls shouldBe emptyList()
        }

        test("status reports the latest release, cached between calls") {
            val env = Env()
            Env().updater.status().let {
                it.latest shouldBe null
                it.state shouldBe "up_to_date" // the repository has no releases yet
            }
            env.publish("1.2.0")
            val s = env.updater.status()
            s.running shouldBe "1.0.0"
            s.autoUpdate shouldBe true
            s.selfUpdating shouldBe true
            s.latest shouldBe SemVer(1, 2, 0)
            s.state shouldBe "update_available"
            s.lastResult shouldBe null
            env.updater.status()
            env.source.latestCalls shouldBe 1
            Updater("1.0.0", env.source, null, env.dir.resolve("s2"), clock, autoUpdate = false).status().let {
                it.autoUpdate shouldBe false
                it.selfUpdating shouldBe false
            }
        }

        test("status after a check reuses its lookup and records the result") {
            val env = Env()
            env.publish("1.2.0")
            env.updater.check(force = true)
            val s = env.updater.status()
            env.source.latestCalls shouldBe 1
            s.lastResult!! shouldContain "1.2.0 is available"
            env.updater.check(force = false) // throttled: a skip does not overwrite the last result
            env.updater.status().lastResult!! shouldContain "1.2.0 is available"
        }

        test("status shows installed and staged updates") {
            val env = Env()
            env.publish("1.2.0")
            env.updater.update(force = true)
            env.updater.status().let {
                it.installed shouldBe SemVer(1, 2, 0)
                it.staged shouldBe null
                it.state shouldBe "installed_restart_required"
            }

            val deferred = Env()
            releaseJar(deferred.installer.staged, "1.3.0")
            deferred.source.release = null
            deferred.updater.status().let {
                it.staged shouldBe SemVer(1, 3, 0)
                it.state shouldBe "staged_for_install"
            }
            // An old or broken staged file is not reported.
            releaseJar(deferred.installer.staged, "0.9.0")
            deferred.updater.status().staged shouldBe null
            Files.writeString(deferred.installer.staged, "junk")
            deferred.updater.status().staged shouldBe null
        }

        test("status reports lookup errors and development builds") {
            val env = Env()
            env.source.error = UpdateException("GitHub rate limit or access refused (HTTP 403).")
            env.updater.status().let {
                it.latest shouldBe null
                it.latestError!! shouldContain "HTTP 403"
                it.state shouldBe "unknown"
            }
            Env(currentVersion = "0.0.0-dev").updater.status().latestError!! shouldContain "development build"
        }

        test("an unwritable state directory is reported, not thrown") {
            val env = Env()
            val blocker = env.dir.resolve("file").also { Files.writeString(it, "x") }
            val updater = Updater("1.0.0", env.source, null, blocker.resolve("state"), clock)
            updater.check(force = true).shouldBeInstanceOf<UpdateOutcome.Failed>().message shouldNotBe ""
        }
    }
})

private fun exitedPid(): Long {
    val exe = if (System.getProperty("os.name").startsWith("Windows")) "java.exe" else "java"
    val process = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", exe).toString(), "-version")
        .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
    process.waitFor()
    return process.pid()
}
