package com.jitunicornfx.mcp.insightappsec.config

import com.jitunicornfx.mcp.insightappsec.api.AccessLevel
import com.jitunicornfx.mcp.insightappsec.api.Endpoint
import com.jitunicornfx.mcp.insightappsec.security.InjectionMode
import com.jitunicornfx.mcp.insightappsec.security.TextSanitizer
import java.net.URI
import java.nio.file.Path
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** Wraps a secret so it is never printed by accident (toString, data-class rendering, logging). */
class Secret(val value: String) {
    override fun toString(): String = "Secret(****)"
    override fun equals(other: Any?): Boolean = other is Secret && other.value == value
    override fun hashCode(): Int = value.hashCode()
}

class ConfigException(message: String) : IllegalArgumentException(message)

/** Resource ceilings that bound what a single tool call can consume or produce. */
data class Limits(
    val maxResponseBytes: Long = 20L * 1024 * 1024,
    val maxOutputChars: Int = 120_000,
    val maxStringChars: Int = 20_000,
    val maxRequestBodyBytes: Int = 1024 * 1024,
    val maxUploadBytes: Int = 10 * 1024 * 1024,
    val maxInlineBinaryBytes: Int = 512 * 1024,
    val callsPerMinute: Int = 120,
    val mutationsPerMinute: Int = 20,
    val maxConcurrentRequests: Int = 8,
    val connectTimeout: Duration = 10.seconds,
    val requestTimeout: Duration = 60.seconds,
    val toolTimeout: Duration = 180.seconds,
    val maxRetries: Int = 3,
) {
    init {
        require(maxResponseBytes > 0) { "maxResponseBytes must be positive" }
        require(maxOutputChars >= 1000) { "maxOutputChars must be at least 1000" }
        require(maxStringChars > 0) { "maxStringChars must be positive" }
        require(maxRequestBodyBytes > 0) { "maxRequestBodyBytes must be positive" }
        require(maxUploadBytes > 0) { "maxUploadBytes must be positive" }
        require(maxInlineBinaryBytes >= 0) { "maxInlineBinaryBytes must not be negative" }
        require(callsPerMinute > 0) { "callsPerMinute must be positive" }
        require(mutationsPerMinute > 0) { "mutationsPerMinute must be positive" }
        require(maxConcurrentRequests > 0) { "maxConcurrentRequests must be positive" }
        require(maxRetries in 0..10) { "maxRetries must be between 0 and 10" }
    }
}

/** Decides which endpoints are exposed as tools. */
data class ToolPolicy(
    val accessLevel: AccessLevel = AccessLevel.READ_ONLY,
    val allowSecretTools: Boolean = false,
    /** If non-empty, only these tool names (or group names, case-insensitive) are exposed. */
    val include: Set<String> = emptySet(),
    /** Tool names or group names that are never exposed. */
    val exclude: Set<String> = emptySet(),
) {
    fun isEnabled(endpoint: Endpoint): Boolean {
        if (endpoint.risk !in accessLevel.allows) return false
        if (endpoint.returnsSecrets && !allowSecretTools) return false
        if (matches(exclude, endpoint)) return false
        return include.isEmpty() || matches(include, endpoint)
    }

    private fun matches(selectors: Set<String>, endpoint: Endpoint): Boolean = selectors.any {
        it.equals(endpoint.toolName, ignoreCase = true) ||
            it.equals(endpoint.operationId, ignoreCase = true) ||
            it.equals(endpoint.group, ignoreCase = true)
    }
}

data class ServerConfig(
    val baseUrl: String,
    val apiKey: Secret,
    val policy: ToolPolicy = ToolPolicy(),
    val limits: Limits = Limits(),
    val injectionMode: InjectionMode = InjectionMode.ANNOTATE,
    val redactSecrets: Boolean = true,
    val downloadDir: Path? = null,
) {
    init {
        validateApiKey(apiKey.value)
    }

    companion object {
        const val API_HOST_SUFFIX = ".api.insight.rapid7.com"
        const val API_BASE_PATH = "/ias/v1"

        /** Insight platform regions known at the time of writing; other well-formed region codes are accepted too. */
        val KNOWN_REGIONS = listOf("us", "us2", "us3", "eu", "ca", "au", "ap", "me1")

        private val REGION = Regex("^[a-z]{2}[0-9]?(-[a-z]+-[0-9])?$")
        private val API_KEY = Regex("^[A-Za-z0-9._:-]{16,256}$")

        fun validateApiKey(key: String) {
            if (TextSanitizer.containsControlCharacters(key) || !API_KEY.matches(key)) {
                throw ConfigException(
                    "The InsightAppSec API key is malformed (expected 16-256 characters of [A-Za-z0-9._:-]).",
                )
            }
        }

        fun regionBaseUrl(region: String): String {
            val normalized = region.trim().lowercase()
            if (!REGION.matches(normalized)) {
                throw ConfigException("Invalid region '$region'. Known regions: ${KNOWN_REGIONS.joinToString()}")
            }
            return "https://$normalized$API_HOST_SUFFIX$API_BASE_PATH"
        }

        /**
         * Validates an explicit base URL. By default only HTTPS URLs on the Rapid7 Insight API domain are allowed,
         * which prevents the API key from being sent to an arbitrary host (SSRF / credential exfiltration).
         */
        fun validateBaseUrl(raw: String, allowCustomHost: Boolean, allowInsecureHttp: Boolean): String {
            val uri = try {
                URI(raw.trim())
            } catch (e: Exception) {
                throw ConfigException("Invalid base URL: ${e.message}")
            }
            val scheme = uri.scheme?.lowercase()
            if (scheme != "https" && !(allowInsecureHttp && scheme == "http")) {
                throw ConfigException("Base URL must use https (got '${uri.scheme}').")
            }
            val host = uri.host?.lowercase() ?: throw ConfigException("Base URL has no host.")
            if (uri.userInfo != null) throw ConfigException("Base URL must not contain credentials.")
            if (uri.query != null || uri.fragment != null) {
                throw ConfigException("Base URL must not contain a query or fragment.")
            }
            if (!allowCustomHost && !host.endsWith(API_HOST_SUFFIX)) {
                throw ConfigException(
                    "Base URL host '$host' is not a Rapid7 Insight API host (*$API_HOST_SUFFIX). " +
                        "Use --allow-custom-host only for trusted proxies or test servers.",
                )
            }
            return raw.trim().trimEnd('/')
        }
    }
}
