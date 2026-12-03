package com.jitunicornfx.mcp.insightappsec.update

import com.jitunicornfx.mcp.insightappsec.update.GitHubReleases.Companion.toHex
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest

object UpdateFixtures {
    fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    /** Writes a jar shaped like a release build (or deliberately not, via the flags). */
    fun releaseJar(
        path: Path,
        version: String,
        selfUpdate: Boolean = true,
        helper: Boolean = true,
        buildInfo: Boolean = true,
        mainClass: String = JarVerifier.MAIN_CLASS,
    ): Path {
        val manifest = Manifest().apply {
            mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
            mainAttributes[Attributes.Name.MAIN_CLASS] = mainClass
            if (selfUpdate) mainAttributes.putValue(JarVerifier.SELF_UPDATE_ATTRIBUTE, "true")
        }
        JarOutputStream(Files.newOutputStream(path), manifest).use { out ->
            if (helper) {
                out.putNextEntry(JarEntry("com/jitunicornfx/mcp/insightappsec/update/ApplyUpdateKt.class"))
                out.write(byteArrayOf(1, 2, 3))
                out.closeEntry()
            }
            if (buildInfo) {
                out.putNextEntry(JarEntry(BuildInfo.RESOURCE))
                out.write("version=$version\n".toByteArray())
                out.closeEntry()
            }
        }
        return path
    }

    fun release(
        version: String,
        jarBytes: ByteArray,
        digest: String? = sha256(jarBytes),
        checksum: Boolean = false,
        size: Long = jarBytes.size.toLong(),
    ) = Release(
        version = SemVer.parse(version)!!,
        tag = "v$version",
        pageUrl = "https://github.com/o/r/releases/tag/v$version",
        jar = ReleaseAsset(1, GitHubReleases.JAR_ASSET, size, "https://api.github.com/repos/o/r/releases/assets/1", digest),
        checksum = if (checksum) ReleaseAsset(2, GitHubReleases.CHECKSUM_ASSET, 80, "https://api.github.com/repos/o/r/releases/assets/2", null) else null,
    )
}

/** In-memory release feed: asset id -> bytes. */
class FakeSource(
    var release: Release? = null,
    val files: MutableMap<Long, ByteArray> = mutableMapOf(),
    var error: java.io.IOException? = null,
) : ReleaseSource {
    var latestCalls = 0
    var closed = false

    override suspend fun latest(): Release? {
        latestCalls++
        error?.let { throw it }
        return release
    }

    override suspend fun download(asset: ReleaseAsset, maxBytes: Long, sink: (ByteArray, Int) -> Unit): String {
        val bytes = files.getValue(asset.id)
        if (bytes.size > maxBytes) throw UpdateException("too big")
        sink(bytes, bytes.size)
        return UpdateFixtures.sha256(bytes)
    }

    override fun close() {
        closed = true
    }
}
