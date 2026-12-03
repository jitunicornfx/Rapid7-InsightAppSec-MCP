package com.jitunicornfx.mcp.insightappsec.update

import com.jitunicornfx.mcp.insightappsec.config.Secret
import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.utils.io.readAvailable
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.Closeable
import java.io.IOException
import java.security.MessageDigest

class UpdateException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** One downloadable file attached to a release. [sha256] is GitHub's server-computed digest, when it supplies one. */
data class ReleaseAsset(val id: Long, val name: String, val size: Long, val apiUrl: String, val sha256: String?)

data class Release(
    val version: SemVer,
    val tag: String,
    /** The release page, only if it is a github.com https URL. */
    val pageUrl: String?,
    val jar: ReleaseAsset,
    /** Optional `<jar>.sha256` side-car file, used when GitHub has no digest for the jar. */
    val checksum: ReleaseAsset?,
)

/** Where releases come from; [GitHubReleases] in production, a fake in tests. */
interface ReleaseSource : Closeable {
    /** The newest published, non-draft, non-prerelease release, or null if the repository has none. */
    suspend fun latest(): Release?

    /** Streams [asset] to [sink], failing if it is larger than [maxBytes]. Returns the SHA-256 (lowercase hex). */
    suspend fun download(asset: ReleaseAsset, maxBytes: Long, sink: (ByteArray, Int) -> Unit): String
}

@Serializable
internal data class GhRelease(
    @SerialName("tag_name") val tagName: String,
    val draft: Boolean = false,
    val prerelease: Boolean = false,
    @SerialName("html_url") val htmlUrl: String? = null,
    val assets: List<GhAsset> = emptyList(),
)

@Serializable
internal data class GhAsset(
    val id: Long,
    val name: String,
    val size: Long,
    val url: String,
    val digest: String? = null,
    val state: String? = null,
)

/**
 * Reads releases of a GitHub repository over the REST API.
 *
 * Hardening: https only; redirects are followed by hand and only to GitHub's own download hosts; the optional token
 * is sent to api.github.com and never to a redirect target; metadata and downloads are size-capped.
 */
class GitHubReleases(
    private val repo: String,
    private val token: Secret? = null,
    engine: HttpClientEngine? = null,
) : ReleaseSource {

    init {
        require(REPO_PATTERN.matches(repo)) { "Update repository must look like 'owner/name'." }
    }

    private val http: HttpClient = engine?.let { HttpClient(it) { configure() } } ?: HttpClient(OkHttp) {
        engine {
            config {
                followRedirects(false)
                followSslRedirects(false)
            }
        }
        configure()
    }

    private fun HttpClientConfig<*>.configure() {
        expectSuccess = false
        followRedirects = false
        install(HttpTimeout) {
            connectTimeoutMillis = 10_000
            socketTimeoutMillis = 30_000
            requestTimeoutMillis = 300_000
        }
    }

    override suspend fun latest(): Release? {
        val url = "https://$API_HOST/repos/$repo/releases/latest"
        val text = http.prepareGet(url) {
            header(HttpHeaders.Accept, "application/vnd.github+json")
            header("X-GitHub-Api-Version", "2022-11-28")
            header(HttpHeaders.UserAgent, userAgent())
            token?.let { header(HttpHeaders.Authorization, "Bearer ${it.value}") }
        }.execute { response ->
            when (response.status.value) {
                404 -> return@execute null
                200 -> Unit
                403, 429 -> throw UpdateException("GitHub rate limit or access refused (HTTP ${response.status.value}).")
                else -> throw UpdateException("GitHub returned HTTP ${response.status.value} for the latest release.")
            }
            val bytes = ArrayList<Byte>()
            readLimited(response, MAX_METADATA_BYTES) { buf, n -> for (i in 0 until n) bytes += buf[i] }
            bytes.toByteArray().decodeToString()
        } ?: return null
        return parseRelease(text)
    }

    override suspend fun download(asset: ReleaseAsset, maxBytes: Long, sink: (ByteArray, Int) -> Unit): String {
        val digest = MessageDigest.getInstance("SHA-256")
        var url = Url(asset.apiUrl)
        repeat(MAX_REDIRECTS + 1) { hop ->
            checkHost(url, first = hop == 0)
            val next: Url? = http.prepareGet(url) {
                header(HttpHeaders.Accept, "application/octet-stream")
                header(HttpHeaders.UserAgent, userAgent())
                // Never forward the token to a storage host.
                if (url.host == API_HOST) token?.let { header(HttpHeaders.Authorization, "Bearer ${it.value}") }
            }.execute { response ->
                val status = response.status.value
                if (status in 300..399) {
                    val location = response.headers[HttpHeaders.Location]
                        ?: throw UpdateException("Download redirect without a Location header.")
                    return@execute Url(location)
                }
                if (status != 200) throw UpdateException("Download of ${asset.name} failed with HTTP $status.")
                response.headers[HttpHeaders.ContentLength]?.toLongOrNull()?.let {
                    if (it > maxBytes) throw UpdateException("${asset.name} is larger than the $maxBytes-byte limit.")
                }
                readLimited(response, maxBytes) { buf, n ->
                    digest.update(buf, 0, n)
                    sink(buf, n)
                }
                null
            }
            if (next == null) return digest.digest().toHex()
            url = next
        }
        throw UpdateException("Too many redirects while downloading ${asset.name}.")
    }

    private fun checkHost(url: Url, first: Boolean) {
        val allowed = if (first) setOf(API_HOST) else DOWNLOAD_HOSTS
        if (url.protocol != URLProtocol.HTTPS || url.host !in allowed) {
            throw UpdateException("Refusing to download from untrusted location '${url.protocol.name}://${url.host}'.")
        }
    }

    private suspend fun readLimited(response: HttpResponse, maxBytes: Long, sink: (ByteArray, Int) -> Unit) {
        val channel = response.bodyAsChannel()
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = channel.readAvailable(buffer, 0, buffer.size)
            if (n < 0) break
            total += n
            if (total > maxBytes) throw UpdateException("Response exceeded the $maxBytes-byte limit.")
            if (n > 0) sink(buffer, n)
        }
    }

    override fun close() = http.close()

    companion object {
        const val API_HOST = "api.github.com"
        const val JAR_ASSET = "insightappsec-mcp-all.jar"
        const val CHECKSUM_ASSET = "$JAR_ASSET.sha256"
        const val MAX_METADATA_BYTES = 2L * 1024 * 1024
        private const val MAX_REDIRECTS = 5
        val DOWNLOAD_HOSTS = setOf(
            API_HOST,
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "github-releases.githubusercontent.com",
        )
        val REPO_PATTERN = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
        private val SHA256_HEX = Regex("^[0-9a-f]{64}$")
        private val json = Json { ignoreUnknownKeys = true }

        private fun userAgent() = "${BuildInfo.NAME}/${BuildInfo.version}"

        internal fun parseRelease(text: String): Release? {
            val raw = try {
                json.decodeFromString(GhRelease.serializer(), text)
            } catch (e: IllegalArgumentException) {
                throw UpdateException("Unexpected response from GitHub.", e)
            }
            if (raw.draft || raw.prerelease) return null
            val version = SemVer.parse(raw.tagName)
                ?: throw UpdateException("Latest release tag '${safe(raw.tagName)}' is not a plain x.y.z version.")
            fun asset(name: String) = raw.assets
                .firstOrNull { it.name == name && (it.state == null || it.state == "uploaded") }
                ?.let { ReleaseAsset(it.id, it.name, it.size, it.url, parseDigest(it.digest)) }
            val jar = asset(JAR_ASSET) ?: throw UpdateException("Release ${version} has no $JAR_ASSET asset.")
            val page = raw.htmlUrl?.takeIf { it.startsWith("https://github.com/") && it.none(Char::isWhitespace) }
            return Release(version, raw.tagName, page, jar, asset(CHECKSUM_ASSET))
        }

        internal fun parseDigest(digest: String?): String? =
            digest?.lowercase()?.removePrefix("sha256:")?.takeIf { SHA256_HEX.matches(it) }

        /** Extracts the hash from a `sha256sum`-style line. */
        internal fun parseChecksumFile(text: String): String? =
            text.trim().split(Regex("\\s+")).firstOrNull()?.lowercase()?.takeIf { SHA256_HEX.matches(it) }

        /** Keeps attacker-influenced text (such as a tag name) out of logs except for harmless characters. */
        internal fun safe(text: String): String = text.filter { it.isLetterOrDigit() || it in ".-_" }.take(40)

        internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
    }
}
