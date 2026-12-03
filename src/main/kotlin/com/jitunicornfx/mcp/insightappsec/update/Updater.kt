package com.jitunicornfx.mcp.insightappsec.update

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.OutputStream
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.time.Clock
import java.time.Duration
import java.time.Instant

/** What a check or update did. [message] is safe to show to the operator. */
sealed interface UpdateOutcome {
    val message: String

    data class UpToDate(val current: String) : UpdateOutcome {
        override val message get() = "insightappsec-mcp $current is up to date."
    }

    data class Available(val current: String, val release: Release, val installable: Boolean) : UpdateOutcome {
        override val message get() = buildString {
            append("insightappsec-mcp ${release.version} is available (running $current)")
            release.pageUrl?.let { append(": $it") }
            append(". ")
            append(
                if (installable) "Run with --update to install it now (automatic installs are turned off)."
                else "This copy does not run from the release jar, so download the new jar manually.",
            )
        }
    }

    data class Installed(val version: SemVer, val applied: Boolean) : UpdateOutcome {
        override val message get() =
            if (applied) "insightappsec-mcp updated to $version. Restart the server to use it."
            else "insightappsec-mcp $version is downloaded and verified; it will be installed when this process exits."
    }

    data class Skipped(val reason: String) : UpdateOutcome {
        override val message get() = "Update check skipped: $reason."
    }

    data class Failed(val reason: String) : UpdateOutcome {
        override val message get() = "Update failed: $reason"
    }
}

/** A snapshot of update state for the status tool. */
data class UpdateStatus(
    val running: String,
    val autoUpdate: Boolean,
    /** True when this copy runs from the release jar and can replace itself. */
    val selfUpdating: Boolean,
    val latest: SemVer?,
    /** Why [latest] is unknown, if it is. */
    val latestError: String?,
    /** A verified newer jar waiting to be swapped in when this process exits. */
    val staged: SemVer?,
    /** A newer jar already installed by this process; it loads on the next start. */
    val installed: SemVer?,
    /** Message of the most recent background check or update in this process. */
    val lastResult: String?,
) {
    val updateAvailable: Boolean
        get() = latest != null && SemVer.parse(running)?.let { latest > it } == true

    val state: String
        get() = when {
            installed != null -> "installed_restart_required"
            staged != null -> "staged_for_install"
            updateAvailable -> "update_available"
            // A successful lookup that found no newer release (or no release at all) is up to date.
            latestError == null -> "up_to_date"
            else -> "unknown"
        }
}

/** Source of [UpdateStatus]; null in the tool executor when update checks are turned off. */
fun interface UpdateStatusSource {
    suspend fun status(): UpdateStatus
}

/** Operations the CLI needs; lets command tests run without the network. */
interface UpdateService : UpdateStatusSource, AutoCloseable {
    suspend fun check(force: Boolean): UpdateOutcome
    suspend fun update(force: Boolean): UpdateOutcome

    /** Finishes an update staged by an earlier run; returns the version being installed, if any. */
    suspend fun resumePending(): SemVer?
}

/**
 * Checks GitHub releases and installs newer ones.
 *
 * A new jar is accepted only if: it is a strictly newer plain x.y.z release; its SHA-256 matches GitHub's digest
 * (or the release's `.sha256` file), with no fallback to "unverified"; its size matches; and it is a self-updating
 * build of this server whose stamped version equals the release tag. Checks are throttled across processes, and a
 * file lock keeps several running instances from updating at once.
 */
class Updater(
    private val currentVersion: String,
    private val source: ReleaseSource,
    /** The running release jar, or null when this copy cannot update itself. */
    private val installer: UpdateInstaller?,
    private val stateDir: Path,
    private val clock: Clock = Clock.systemUTC(),
    private val checkInterval: Duration = Duration.ofHours(24),
    private val maxJarBytes: Long = 256L * 1024 * 1024,
    /** Reported by [status]; whether this process installs updates itself. */
    private val autoUpdate: Boolean = true,
    /** How long [status] reuses a GitHub lookup, to stay well inside GitHub's rate limits. */
    private val statusCacheTtl: Duration = Duration.ofMinutes(10),
) : UpdateService {

    private val current: SemVer? = SemVer.parse(currentVersion)

    @Volatile private var lastResult: String? = null
    @Volatile private var installedVersion: SemVer? = null
    @Volatile private var cachedLatest: Pair<Instant, Release?>? = null

    override suspend fun check(force: Boolean): UpdateOutcome =
        remember(guarded(force) { release -> available(release) })

    override suspend fun update(force: Boolean): UpdateOutcome = remember(
        guarded(force) { release ->
            val inst = installer ?: return@guarded available(release)
            install(inst, release)
        },
    )

    override suspend fun status(): UpdateStatus {
        val stagedVersion = installer?.let { inst ->
            withContext(Dispatchers.IO) {
                if (Files.exists(inst.staged)) runCatching { JarVerifier.versionOf(inst.staged) }.getOrNull() else null
            }
        }?.takeIf { v -> current != null && v > current }
        var error: String? = null
        val latest = when {
            current == null -> null.also { error = "development build; updates are not checked" }
            else -> try {
                latestCached()?.version
            } catch (e: IOException) {
                error = e.message ?: e.javaClass.simpleName
                null
            }
        }
        val installed = installedVersion
        return UpdateStatus(
            running = currentVersion,
            autoUpdate = autoUpdate,
            selfUpdating = installer != null,
            latest = latest,
            latestError = error,
            staged = stagedVersion.takeIf { installed == null || it != installed },
            installed = installed,
            lastResult = lastResult,
        )
    }

    private suspend fun latestCached(): Release? {
        cachedLatest?.let { (at, release) ->
            if (Duration.between(at, clock.instant()).abs() < statusCacheTtl) return release
        }
        return source.latest().also { cachedLatest = clock.instant() to it }
    }

    private fun remember(outcome: UpdateOutcome): UpdateOutcome {
        if (outcome !is UpdateOutcome.Skipped) lastResult = outcome.message
        if (outcome is UpdateOutcome.Installed && outcome.applied) installedVersion = outcome.version
        return outcome
    }

    override suspend fun resumePending(): SemVer? {
        val inst = installer ?: return null
        val cur = current ?: return null
        return withContext(Dispatchers.IO) { withLock { inst.resume(cur) } }
    }

    private fun available(release: Release) = UpdateOutcome.Available(currentVersion, release, installer != null)

    private suspend fun guarded(force: Boolean, onNewer: suspend (Release) -> UpdateOutcome): UpdateOutcome {
        val cur = current ?: return UpdateOutcome.Skipped("development build $currentVersion")
        return try {
            withContext(Dispatchers.IO) { Files.createDirectories(stateDir) }
            withLock {
                if (!force && !due()) return@withLock UpdateOutcome.Skipped("checked within the last ${checkInterval.toHours()} hours")
                recordCheck()
                val release = source.latest().also { cachedLatest = clock.instant() to it }
                if (release == null || release.version <= cur) UpdateOutcome.UpToDate(currentVersion) else onNewer(release)
            } ?: UpdateOutcome.Skipped("another instance is checking for updates")
        } catch (e: IOException) {
            UpdateOutcome.Failed(e.message ?: e.javaClass.simpleName)
        }
    }

    private suspend fun install(inst: UpdateInstaller, release: Release): UpdateOutcome {
        val tmp = inst.download
        try {
            val actual = withContext(Dispatchers.IO) {
                Files.newOutputStream(tmp).use { out -> fetch(release.jar, maxJarBytes, out) }
            }
            val expected = release.jar.sha256 ?: release.checksum?.let { checksum ->
                val text = java.io.ByteArrayOutputStream().also { fetch(checksum, 4096, it) }.toString(Charsets.UTF_8)
                GitHubReleases.parseChecksumFile(text)
            } ?: throw UpdateException("release ${release.version} publishes no SHA-256 digest, refusing to install it.")
            if (!actual.equals(expected, ignoreCase = true)) throw UpdateException("SHA-256 mismatch for ${release.jar.name}.")
            withContext(Dispatchers.IO) {
                if (Files.size(tmp) != release.jar.size) throw UpdateException("size mismatch for ${release.jar.name}.")
                JarVerifier.verify(tmp, release.version)
                Files.move(tmp, inst.staged, ATOMIC_MOVE, REPLACE_EXISTING)
            }
            val result = withContext(Dispatchers.IO) { inst.install() }
            return UpdateOutcome.Installed(release.version, applied = result == UpdateInstaller.Result.APPLIED)
        } finally {
            withContext(Dispatchers.IO) { deleteQuietly(tmp) }
        }
    }

    private suspend fun fetch(asset: ReleaseAsset, max: Long, out: OutputStream): String =
        source.download(asset, max) { buf, n -> out.write(buf, 0, n) }

    private val stampFile get() = stateDir.resolve("last-update-check")

    private fun due(): Boolean {
        val last = runCatching { Instant.ofEpochMilli(Files.readString(stampFile).trim().toLong()) }.getOrNull() ?: return true
        val now = clock.instant()
        return last.isAfter(now) || Duration.between(last, now) >= checkInterval
    }

    private fun recordCheck() {
        bestEffort { Files.writeString(stampFile, clock.millis().toString()) }
    }

    /** Runs [block] while holding the cross-process update lock; returns null if another process holds it. */
    private suspend fun <T> withLock(block: suspend () -> T): T? {
        val channel = withContext(Dispatchers.IO) {
            Files.createDirectories(stateDir)
            FileChannel.open(stateDir.resolve("update.lock"), CREATE, WRITE)
        }
        channel.use {
            val lock = try {
                it.tryLock()
            } catch (_: OverlappingFileLockException) {
                null
            } ?: return null
            return lock.use { block() }
        }
    }

    override fun close() = source.close()
}
