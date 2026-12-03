package com.jitunicornfx.mcp.insightappsec.cli

import com.github.ajalt.clikt.command.SuspendingCliktCommand
import com.github.ajalt.clikt.core.Context
import com.github.ajalt.clikt.core.ProgramResult
import com.github.ajalt.clikt.core.UsageError
import com.github.ajalt.clikt.parameters.options.default
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.split
import com.github.ajalt.clikt.parameters.options.validate
import com.github.ajalt.clikt.parameters.options.versionOption
import com.github.ajalt.clikt.parameters.types.choice
import com.github.ajalt.clikt.parameters.types.enum
import com.github.ajalt.clikt.parameters.types.int
import com.github.ajalt.clikt.parameters.types.path
import com.github.ajalt.clikt.parameters.types.restrictTo
import com.jitunicornfx.mcp.insightappsec.api.AccessLevel
import com.jitunicornfx.mcp.insightappsec.api.InsightAppSecClient
import com.jitunicornfx.mcp.insightappsec.config.ConfigException
import com.jitunicornfx.mcp.insightappsec.config.Limits
import com.jitunicornfx.mcp.insightappsec.config.Secret
import com.jitunicornfx.mcp.insightappsec.config.ServerConfig
import com.jitunicornfx.mcp.insightappsec.config.ToolPolicy
import com.jitunicornfx.mcp.insightappsec.security.InjectionMode
import com.jitunicornfx.mcp.insightappsec.server.HttpSettings
import com.jitunicornfx.mcp.insightappsec.server.McpServerFactory
import com.jitunicornfx.mcp.insightappsec.server.runHttp
import com.jitunicornfx.mcp.insightappsec.server.runStdio
import com.jitunicornfx.mcp.insightappsec.spec.SpecSchemas
import com.jitunicornfx.mcp.insightappsec.tools.ToolExecutor
import com.jitunicornfx.mcp.insightappsec.update.BuildInfo
import com.jitunicornfx.mcp.insightappsec.update.GitHubReleases
import com.jitunicornfx.mcp.insightappsec.update.JarVerifier
import com.jitunicornfx.mcp.insightappsec.update.UpdateInstaller
import com.jitunicornfx.mcp.insightappsec.update.UpdateOutcome
import com.jitunicornfx.mcp.insightappsec.update.UpdateService
import com.jitunicornfx.mcp.insightappsec.update.Updater
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.util.Base64
import kotlin.time.Duration.Companion.seconds

/** Starts transports; replaced in tests so command parsing can be verified without opening sockets. */
interface Launcher {
    suspend fun stdio(server: Server)
    suspend fun http(server: Server, settings: HttpSettings)
}

object DefaultLauncher : Launcher {
    override suspend fun stdio(server: Server) = runStdio(server)
    override suspend fun http(server: Server, settings: HttpSettings) = withContext(Dispatchers.IO) { runHttp(server, settings) }
}

/** Where and how to look for releases. */
data class UpdateSettings(val repo: String, val token: Secret?, val stateDir: Path, val autoUpdate: Boolean = true)

/** Production wiring: GitHub releases, installing over the running jar when it is the release jar. */
fun defaultUpdateService(settings: UpdateSettings): UpdateService = Updater(
    currentVersion = BuildInfo.version,
    source = GitHubReleases(settings.repo, settings.token),
    installer = JarVerifier.runningJar()?.let { UpdateInstaller(it) },
    stateDir = settings.stateDir,
    autoUpdate = settings.autoUpdate,
)

class InsightAppSecCommand(
    private val launcher: Launcher = DefaultLauncher,
    private val stderr: (String) -> Unit = { System.err.println(it) },
    private val updates: (UpdateSettings) -> UpdateService = ::defaultUpdateService,
) : SuspendingCliktCommand(name = "insightappsec-mcp") {

    override fun help(context: Context): String =
        "MCP server for the Rapid7 InsightAppSec API. Read-only by default; the API key is read from " +
            "\$INSIGHTAPPSEC_API_KEY or --api-key-file."

    init {
        versionOption(McpServerFactory.SERVER_VERSION)
    }

    // ---- API connection
    private val region by option("--region", envvar = "INSIGHTAPPSEC_REGION", help = "Insight platform region (us, us2, us3, eu, ca, au, ap, ...).")
        .default("us")
    private val baseUrl by option("--base-url", envvar = "INSIGHTAPPSEC_BASE_URL", help = "Override the API base URL (must be https on *.api.insight.rapid7.com unless --allow-custom-host).")
    private val allowCustomHost by option("--allow-custom-host", help = "Allow a base URL outside *.api.insight.rapid7.com (trusted proxies/tests only).").flag()
    private val allowInsecureHttp by option("--allow-insecure-http", help = "Allow an http:// base URL (local testing only; sends the API key in clear text).").flag()
    private val apiKey by option("--api-key", envvar = "INSIGHTAPPSEC_API_KEY", help = "InsightAppSec API key. Prefer the environment variable: command-line values are visible to other local users.")
    private val apiKeyFile by option("--api-key-file", envvar = "INSIGHTAPPSEC_API_KEY_FILE", help = "File containing the API key.")
        .path(mustExist = true, canBeDir = false, mustBeReadable = true)

    // ---- Tool policy
    private val accessLevel by option("--access-level", envvar = "INSIGHTAPPSEC_ACCESS_LEVEL", help = "Which tools to expose: read-only (default), read-write, or full (adds destructive tools).")
        .choice("read-only" to AccessLevel.READ_ONLY, "read-write" to AccessLevel.READ_WRITE, "full" to AccessLevel.FULL)
        .default(AccessLevel.READ_ONLY)
    private val allowSecretTools by option("--allow-secret-tools", help = "Expose tools that return engine credentials.").flag()
    private val includeTools by option("--include-tools", help = "Comma-separated tool names, operation ids or groups to expose (default: all permitted).")
        .split(",").default(emptyList())
    private val excludeTools by option("--exclude-tools", help = "Comma-separated tool names, operation ids or groups to hide.")
        .split(",").default(emptyList())

    // ---- Output safety
    private val injectionMode by option("--injection-mode", help = "How to treat content that looks like prompt injection: annotate (default) or redact.")
        .enum<InjectionMode> { it.name.lowercase() }.default(InjectionMode.ANNOTATE)
    private val redactSecrets by option("--redact-secrets", help = "Redact secrets in API responses (default on).")
        .flag("--no-redact-secrets", default = true)
    private val downloadDir by option("--download-dir", envvar = "INSIGHTAPPSEC_DOWNLOAD_DIR", help = "Directory where downloaded reports/files are saved.")
        .path(canBeFile = false)

    // ---- Limits
    private val callsPerMinute by option("--calls-per-minute", help = "Maximum tool calls per minute.").int().restrictTo(1..10_000).default(120)
    private val mutationsPerMinute by option("--mutations-per-minute", help = "Maximum write/destructive calls per minute.").int().restrictTo(1..1_000).default(20)
    private val maxOutputChars by option("--max-output-chars", help = "Maximum characters returned per tool result.").int().restrictTo(1_000..2_000_000).default(120_000)
    private val requestTimeout by option("--request-timeout", help = "HTTP request timeout in seconds.").int().restrictTo(1..600).default(60)

    // ---- Transport
    private val transport by option("--transport", envvar = "INSIGHTAPPSEC_MCP_TRANSPORT", help = "stdio (default) or http (Streamable HTTP).")
        .choice("stdio", "http").default("stdio")
    private val host by option("--host", help = "HTTP bind address (default 127.0.0.1).").default("127.0.0.1")
    private val port by option("--port", help = "HTTP port.").int().restrictTo(1..65535).default(8765)
    private val httpPath by option("--path", help = "HTTP path of the MCP endpoint.").default("/mcp")
    private val httpToken by option("--http-token", envvar = "INSIGHTAPPSEC_MCP_HTTP_TOKEN", help = "Bearer token clients must present (min 32 chars). Generated if omitted.")
    private val allowedHosts by option("--allowed-host", help = "Host header value to accept (repeatable). Required with --allow-remote.").multiple()
    private val allowedOrigins by option("--allowed-origin", help = "Origin host to accept (repeatable).").multiple()
    private val allowRemote by option("--allow-remote", help = "Permit binding to a non-loopback address. Put TLS in front (reverse proxy).").flag()
    private val legacySse by option("--legacy-sse", help = "Also serve the deprecated HTTP+SSE transport at /sse.").flag()

    private val listTools by option("--list-tools", help = "Print the tools that would be exposed, then exit.").flag()

    // ---- Updates
    private val checkUpdate by option("--check-update", help = "Check GitHub for a newer release, print the result, and exit.").flag()
    private val updateNow by option("--update", help = "Download, verify and install the latest release, then exit.").flag()
    private val updateCheck by option("--update-check", envvar = "INSIGHTAPPSEC_UPDATE_CHECK", help = "Check for new releases in the background at startup, at most once a day (default on).")
        .flag("--no-update-check", default = true)
    private val autoUpdate by option("--auto-update", envvar = "INSIGHTAPPSEC_AUTO_UPDATE", help = "Install new releases automatically in the background; they take effect the next time the server starts (default on). --no-auto-update only reports them.")
        .flag("--no-auto-update", default = true)
    private val updateRepo by option("--update-repo", envvar = "INSIGHTAPPSEC_UPDATE_REPO", help = "GitHub repository (owner/name) to take releases from.")
        .default(DEFAULT_UPDATE_REPO)
        .validate { require(GitHubReleases.REPO_PATTERN.matches(it)) { "must look like owner/name" } }
    private val updateStateDir by option("--update-state-dir", envvar = "INSIGHTAPPSEC_UPDATE_STATE_DIR", help = "Directory for update-check state (default ~/.insightappsec-mcp).")
        .path(canBeFile = false)

    override suspend fun run() {
        if (checkUpdate || updateNow) return runUpdateCommand()
        val config = try {
            buildConfig()
        } catch (e: ConfigException) {
            throw UsageError(e.message)
        }
        val schemas = SpecSchemas.loadBundled()
        // One update service per run, shared by the background job and the ias_status tool.
        val updateService = if (updateCheck && !listTools) updates(updateSettings()) else null
        try {
            InsightAppSecClient(config.baseUrl, config.apiKey, config.limits).use { client ->
                val executor = ToolExecutor(config, client, schemas, updates = updateService)
                val factory = McpServerFactory(config, executor, schemas)
                if (listTools) {
                    factory.tools.forEach { echo("${it.name}\t${it.annotations?.title ?: ""}") }
                    return
                }
                stderr(
                    "insightappsec-mcp ${BuildInfo.version}: ${factory.tools.size} tools enabled " +
                        "(access level ${config.policy.accessLevel}).",
                )
                val server = factory.create()
                val httpSettings = if (transport == "http") buildHttpSettings() else null
                coroutineScope {
                    val background = updateService?.let { service -> launch { backgroundUpdate(service) } }
                    try {
                        if (httpSettings != null) launcher.http(server, httpSettings) else launcher.stdio(server)
                    } finally {
                        background?.cancel()
                    }
                }
            }
        } finally {
            updateService?.close()
        }
    }

    internal fun updateSettings() = UpdateSettings(
        repo = updateRepo,
        token = currentContext.readEnvvar("INSIGHTAPPSEC_UPDATE_TOKEN")?.trim()?.takeIf { it.isNotEmpty() }?.let(::Secret),
        stateDir = updateStateDir ?: Path.of(System.getProperty("user.home"), ".insightappsec-mcp"),
        autoUpdate = autoUpdate,
    )

    private suspend fun runUpdateCommand() {
        val outcome = updates(updateSettings()).use { if (updateNow) it.update(force = true) else it.check(force = true) }
        val failed = outcome is UpdateOutcome.Failed || (updateNow && outcome is UpdateOutcome.Available)
        echo(outcome.message, err = failed)
        if (failed) throw ProgramResult(1)
    }

    /** Never lets an update problem affect the running server; reports only things the operator should act on. */
    private suspend fun backgroundUpdate(service: UpdateService) {
        try {
            service.resumePending()?.let { stderr("insightappsec-mcp: finishing the update to version $it.") }
            when (val outcome = if (autoUpdate) service.update(force = false) else service.check(force = false)) {
                is UpdateOutcome.UpToDate, is UpdateOutcome.Skipped -> Unit
                else -> stderr("insightappsec-mcp: ${outcome.message}")
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            stderr("insightappsec-mcp: update check failed: ${e.message}")
        }
    }

    internal fun buildConfig(): ServerConfig {
        val key = resolveApiKey()
        val url = baseUrl?.let { ServerConfig.validateBaseUrl(it, allowCustomHost, allowInsecureHttp) }
            ?: ServerConfig.regionBaseUrl(region)
        return ServerConfig(
            baseUrl = url,
            apiKey = Secret(key),
            policy = ToolPolicy(
                accessLevel = accessLevel,
                allowSecretTools = allowSecretTools,
                include = includeTools.map(String::trim).filter(String::isNotEmpty).toSet(),
                exclude = excludeTools.map(String::trim).filter(String::isNotEmpty).toSet(),
            ),
            limits = Limits(
                callsPerMinute = callsPerMinute,
                mutationsPerMinute = mutationsPerMinute,
                maxOutputChars = maxOutputChars,
                requestTimeout = requestTimeout.seconds,
            ),
            injectionMode = injectionMode,
            redactSecrets = redactSecrets,
            downloadDir = downloadDir,
        )
    }

    private fun resolveApiKey(): String {
        apiKeyFile?.let { return readKeyFile(it) }
        val key = apiKey?.trim()
        if (key.isNullOrEmpty()) {
            throw ConfigException("No API key. Set INSIGHTAPPSEC_API_KEY or pass --api-key-file.")
        }
        return key
    }

    private fun readKeyFile(path: Path): String {
        if (Files.size(path) > MAX_KEY_FILE_BYTES) throw ConfigException("API key file is unexpectedly large.")
        return Files.readString(path).trim()
    }

    internal fun buildHttpSettings(): HttpSettings {
        val token = httpToken?.trim()?.takeIf { it.isNotEmpty() } ?: generateToken().also {
            stderr("insightappsec-mcp: generated HTTP bearer token (set INSIGHTAPPSEC_MCP_HTTP_TOKEN to fix it): $it")
        }
        if (token.length < HttpSettings.MIN_TOKEN_LENGTH) {
            throw UsageError("--http-token must be at least ${HttpSettings.MIN_TOKEN_LENGTH} characters.")
        }
        val settings = HttpSettings(
            host = host,
            port = port,
            path = httpPath,
            authToken = Secret(token),
            allowedHosts = allowedHosts.ifEmpty { null },
            allowedOrigins = allowedOrigins.ifEmpty { null },
            legacySse = legacySse,
        )
        if (!settings.isLoopback) {
            if (!allowRemote) {
                throw UsageError("Refusing to bind to non-loopback address '$host' without --allow-remote.")
            }
            if (allowedHosts.isEmpty()) {
                throw UsageError("--allow-remote requires at least one --allowed-host (DNS-rebinding protection).")
            }
            stderr("insightappsec-mcp: WARNING: serving on $host without TLS; put a TLS-terminating proxy in front.")
        }
        return settings
    }

    companion object {
        private const val MAX_KEY_FILE_BYTES = 4096L
        const val DEFAULT_UPDATE_REPO = "jitunicornfx/Rapid7-InsightAppSec-MCP"

        fun generateToken(): String {
            val bytes = ByteArray(32)
            SecureRandom().nextBytes(bytes)
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        }
    }
}
