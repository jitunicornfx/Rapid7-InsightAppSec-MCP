package com.jitunicornfx.mcp.insightappsec.update

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING

/**
 * Entry point of the update helper process: `<parent pid> <staged jar> <target jar>`.
 * Waits for the server to exit, then swaps the staged jar in. Bad arguments are ignored rather than reported,
 * since nobody is watching this process's output.
 */
fun main(args: Array<String>) {
    if (args.size != 3) return
    val pid = args[0].toLongOrNull() ?: return
    ApplyUpdate.run(pid, Path.of(args[1]), Path.of(args[2]))
}

object ApplyUpdate {
    /**
     * Copies [staged] over [target] once process [pid] has exited. The staged file is copied rather than moved
     * because this helper runs from it, which locks it on Windows. Retries while another instance still holds the
     * target open; the leftover staged file is cleaned up by the next server start.
     */
    fun run(
        pid: Long,
        staged: Path,
        target: Path,
        attempts: Int = 120,
        retryDelayMillis: Long = 5_000,
        waitForExit: (Long) -> Unit = { p -> ProcessHandle.of(p).ifPresent { it.onExit().join() } },
    ): Boolean {
        waitForExit(pid)
        val temp = target.resolveSibling(".${target.fileName}.applying")
        repeat(attempts) { attempt ->
            try {
                Files.copy(staged, temp, REPLACE_EXISTING)
                Files.move(temp, target, ATOMIC_MOVE, REPLACE_EXISTING)
                return true
            } catch (_: IOException) {
                if (attempt < attempts - 1) Thread.sleep(retryDelayMillis)
            }
        }
        deleteQuietly(temp)
        return false
    }
}

/** Deletes [path] if it exists; cleanup failures are not worth failing an update over. */
internal fun deleteQuietly(path: Path) = bestEffort { Files.deleteIfExists(path) }

/** Runs a best-effort file operation, ignoring I/O failures. */
internal inline fun bestEffort(block: () -> Unit) {
    try {
        block()
    } catch (_: IOException) {
        // Best effort only.
    }
}
