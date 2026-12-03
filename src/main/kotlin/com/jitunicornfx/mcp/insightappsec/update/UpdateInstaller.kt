package com.jitunicornfx.mcp.insightappsec.update

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.util.jar.JarFile
import java.util.jar.Manifest

/** Checks that a file really is a release jar of this server, at the expected version. */
object JarVerifier {
    const val MAIN_CLASS = "com.jitunicornfx.mcp.insightappsec.MainKt"
    const val SELF_UPDATE_ATTRIBUTE = "X-InsightAppSec-Self-Update"
    private const val HELPER_ENTRY = "com/jitunicornfx/mcp/insightappsec/update/ApplyUpdateKt.class"

    /** Returns the version stamped in the jar, or throws [UpdateException] if it is not a self-updatable release jar. */
    fun versionOf(path: Path): SemVer {
        try {
            JarFile(path.toFile(), true).use { jar ->
                if (!isSelfUpdating(jar.manifest)) throw UpdateException("Downloaded file is not an insightappsec-mcp release jar.")
                if (jar.getJarEntry(HELPER_ENTRY) == null) throw UpdateException("Downloaded jar is missing the update helper.")
                val entry = jar.getJarEntry(BuildInfo.RESOURCE) ?: throw UpdateException("Downloaded jar has no build information.")
                return SemVer.parse(BuildInfo.readVersion(jar.getInputStream(entry)))
                    ?: throw UpdateException("Downloaded jar has no release version.")
            }
        } catch (e: UpdateException) {
            throw e
        } catch (e: IOException) {
            throw UpdateException("Downloaded file is not a valid jar.", e)
        } catch (e: SecurityException) {
            throw UpdateException("Downloaded jar has an invalid signature.", e)
        }
    }

    fun verify(path: Path, expected: SemVer) {
        val actual = versionOf(path)
        if (actual != expected) throw UpdateException("Downloaded jar is version $actual, expected $expected.")
    }

    fun isSelfUpdating(manifest: Manifest?): Boolean {
        val attrs = manifest?.mainAttributes ?: return false
        return attrs.getValue("Main-Class") == MAIN_CLASS && attrs.getValue(SELF_UPDATE_ATTRIBUTE) == "true"
    }

    /** The jar this process runs from, if it is the self-contained release jar; null for IDE runs and `build/install`. */
    fun runningJar(location: Path? = codeLocation()): Path? {
        val path = location?.takeIf { Files.isRegularFile(it) && it.fileName.toString().endsWith(".jar") } ?: return null
        return try {
            JarFile(path.toFile()).use { if (isSelfUpdating(it.manifest)) path.toAbsolutePath().normalize() else null }
        } catch (_: IOException) {
            null
        }
    }

    private fun codeLocation(): Path? = runCatching {
        Path.of(JarVerifier::class.java.protectionDomain.codeSource.location.toURI())
    }.getOrNull()
}

/** Starts the out-of-process helper that swaps the jar in once this process has exited. */
fun interface HelperLauncher {
    fun launch(staged: Path, target: Path)
}

/**
 * Runs `java -cp <staged jar> ApplyUpdateKt <pid> <staged> <target>` with no shell involved and no inherited
 * stdio (inheriting stdout would corrupt the MCP stream).
 */
class ProcessHelperLauncher(
    private val pid: () -> Long = { ProcessHandle.current().pid() },
    private val classpath: (Path) -> String = { it.toString() },
) : HelperLauncher {
    override fun launch(staged: Path, target: Path) {
        val exe = if (System.getProperty("os.name").startsWith("Windows")) "java.exe" else "java"
        val java = Path.of(System.getProperty("java.home"), "bin", exe).toString()
        ProcessBuilder(java, "-cp", classpath(staged), HELPER_MAIN, pid().toString(), staged.toString(), target.toString())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
            .outputStream.close()
    }

    companion object {
        const val HELPER_MAIN = "com.jitunicornfx.mcp.insightappsec.update.ApplyUpdateKt"
    }
}

/** Where a verified update waits, and how it replaces the running jar. */
class UpdateInstaller(
    val target: Path,
    private val helper: HelperLauncher = ProcessHelperLauncher(),
) {
    enum class Result { APPLIED, DEFERRED }

    val staged: Path = target.resolveSibling(".${target.fileName}.pending")
    val download: Path = target.resolveSibling(".${target.fileName}.download")

    /**
     * Moves the verified [staged] jar over [target]. Where the running jar is locked (Windows), a helper process
     * applies it after this process exits instead.
     */
    fun install(): Result = try {
        Files.move(staged, target, ATOMIC_MOVE, REPLACE_EXISTING)
        Result.APPLIED
    } catch (_: IOException) {
        helper.launch(staged, target)
        Result.DEFERRED
    }

    /** Re-tries a staged update left over from an earlier run, or deletes it if it is stale or invalid. */
    fun resume(current: SemVer): SemVer? {
        if (!Files.exists(staged)) return null
        val version = runCatching { JarVerifier.versionOf(staged) }.getOrNull()
        if (version == null || version <= current) {
            deleteQuietly(staged)
            return null
        }
        install()
        return version
    }
}
