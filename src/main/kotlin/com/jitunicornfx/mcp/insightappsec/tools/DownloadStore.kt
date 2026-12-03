package com.jitunicornfx.mcp.insightappsec.tools

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Clock
import java.time.format.DateTimeFormatter
import java.time.ZoneOffset

/**
 * Saves downloaded report/file content into an operator-chosen directory.
 *
 * The model never chooses the path: file names are built from a validated resource id, a timestamp and an
 * extension derived from an allow-listed content type, so injected instructions cannot direct writes elsewhere
 * (path traversal) or overwrite existing files.
 */
class DownloadStore(directory: Path, private val clock: Clock = Clock.systemUTC()) {

    val directory: Path = directory.toAbsolutePath().normalize()

    data class SavedFile(val path: Path, val bytes: Int, val sha256: String)

    suspend fun save(resourceId: String, contentType: String?, bytes: ByteArray): SavedFile =
        withContext(Dispatchers.IO) {
            Files.createDirectories(directory)
            require(Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) { "Download directory is not a directory" }
            val safeId = resourceId.filter { it.isLetterOrDigit() || it == '-' }.take(64).ifEmpty { "content" }
            val stamp = STAMP.format(clock.instant())
            val ext = extensionFor(contentType)
            var target = directory.resolve("$safeId-$stamp.$ext").normalize()
            var counter = 1
            while (true) {
                check(target.parent == directory) { "Refusing to write outside the download directory" }
                try {
                    Files.write(target, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
                    break
                } catch (_: FileAlreadyExistsException) {
                    target = directory.resolve("$safeId-$stamp-${counter++}.$ext").normalize()
                }
            }
            restrictPermissions(target)
            SavedFile(target, bytes.size, sha256(bytes))
        }

    private fun restrictPermissions(path: Path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        } catch (_: UnsupportedOperationException) {
            // Non-POSIX file systems (Windows) inherit the directory ACL.
        }
    }

    companion object {
        private val STAMP = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmssSSS'Z'").withZone(ZoneOffset.UTC)

        private val EXTENSIONS = mapOf(
            "application/pdf" to "pdf",
            "application/zip" to "zip",
            "text/csv" to "csv",
            "text/html" to "html",
            "application/json" to "json",
            "text/plain" to "txt",
            "application/xml" to "xml",
            "text/xml" to "xml",
        )

        fun extensionFor(contentType: String?): String =
            EXTENSIONS[contentType?.substringBefore(';')?.trim()?.lowercase()] ?: "bin"

        fun sha256(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    }
}
