# Rapid7 InsightAppSec MCP Server

A Model Context Protocol (MCP) server for the [Rapid7 InsightAppSec](https://www.rapid7.com/products/insightappsec/)
v1 REST API, written in Kotlin. It exposes **all 102 API operations** as MCP tools: apps, files, attack templates,
blackouts, engines and engine groups, modules, reports, scan configs, scans, schedules, search, tags, targets,
vulnerabilities, comments, discoveries, history and variance documentation.

The server is designed on the assumption that **the data it returns is hostile**. InsightAppSec vulnerability
evidence contains raw HTTP responses from the web applications being scanned, so any site you scan can try to plant
prompt-injection text that your AI assistant later reads. The [Security model](#security-model) section explains the
defences.

| Component | Choice |
|-----------|--------|
| Language | Kotlin 2.5 (JVM 21+) |
| MCP | [Kotlin MCP SDK](https://github.com/modelcontextprotocol/kotlin-sdk) 0.16 |
| Outbound HTTP | Ktor client with the **OkHttp** engine |
| Inbound HTTP | Ktor server with the **CIO** engine (Streamable HTTP, optional legacy SSE) |
| CLI | Clikt 5 (suspending command) |
| Tests | Kotest 6 + Ktor MockEngine/testApplication, JaCoCo coverage (gate: 95% lines) |

## Quick start

Download `insightappsec-mcp-all.jar` from the
[latest release](https://github.com/jitunicornfx/Rapid7-InsightAppSec-MCP/releases/latest), or build it:

```powershell
.\gradlew.bat shadowJar
$env:INSIGHTAPPSEC_API_KEY = "<your Insight platform API key>"
java --enable-native-access=ALL-UNNAMED -jar build\libs\insightappsec-mcp-all.jar --region us
```

To see which tools a configuration exposes without starting the server:

```powershell
java -jar build\libs\insightappsec-mcp-all.jar --access-level full --list-tools
```

### Claude Desktop / Claude Code (stdio)

```json
{
  "mcpServers": {
    "insightappsec": {
      "command": "java",
      "args": ["--enable-native-access=ALL-UNNAMED", "-jar", "C:/MCP Servers/insightappsec-mcp-all.jar",
               "--region", "us", "--access-level", "read-only"],
      "env": { "INSIGHTAPPSEC_API_KEY": "<key>" }
    }
  }
}
```

### Streamable HTTP

```powershell
$env:INSIGHTAPPSEC_MCP_HTTP_TOKEN = "<at least 32 random characters>"
java -jar build\libs\insightappsec-mcp-all.jar --transport http --port 8765
```

Clients connect to `http://127.0.0.1:8765/mcp` with `Authorization: Bearer <token>`. If no token is given, a
random one is generated and printed to stderr. `GET /healthz` is unauthenticated and returns `ok`.

## Configuration

| Option | Environment variable | Default | Purpose |
|--------|---------------------|---------|---------|
| `--region` | `INSIGHTAPPSEC_REGION` | `us` | Insight region (`us`, `us2`, `us3`, `eu`, `ca`, `au`, `ap`, ...) |
| `--api-key` | `INSIGHTAPPSEC_API_KEY` | | API key. Prefer the environment variable; command-line values are visible in the process list |
| `--api-key-file` | `INSIGHTAPPSEC_API_KEY_FILE` | | Read the key from a file |
| `--base-url` | `INSIGHTAPPSEC_BASE_URL` | | Override the base URL (https on `*.api.insight.rapid7.com` only) |
| `--allow-custom-host` / `--allow-insecure-http` | | off | Allow other hosts or plain http (trusted proxies and tests only) |
| `--access-level` | `INSIGHTAPPSEC_ACCESS_LEVEL` | `read-only` | `read-only`, `read-write`, or `full` (adds destructive tools) |
| `--allow-secret-tools` | | off | Expose `ias_get_engine_credential` and `ias_regenerate_engine_credential` |
| `--include-tools` / `--exclude-tools` | | | Comma-separated tool names, operation ids, or groups (e.g. `Scans`) |
| `--injection-mode` | | `annotate` | `annotate` flags suspicious fields; `redact` removes them |
| `--no-redact-secrets` | | redaction on | Disable secret redaction in responses |
| `--download-dir` | `INSIGHTAPPSEC_DOWNLOAD_DIR` | | Where `download_content=true` saves report and file content |
| `--calls-per-minute` / `--mutations-per-minute` | | 120 / 20 | Rate limits for all calls and for write/destructive calls |
| `--max-output-chars` / `--request-timeout` | | 120000 / 60s | Output and HTTP bounds |
| `--transport` | `INSIGHTAPPSEC_MCP_TRANSPORT` | `stdio` | `stdio` or `http` |
| `--host` / `--port` / `--path` | | `127.0.0.1` / 8765 / `/mcp` | HTTP listener |
| `--http-token` | `INSIGHTAPPSEC_MCP_HTTP_TOKEN` | generated | Bearer token (32+ characters) |
| `--allow-remote` + `--allowed-host` | | off | Bind a non-loopback address (needs an explicit Host allow list) |
| `--allowed-origin` | | localhost | Allowed browser `Origin` hosts |
| `--legacy-sse` | | off | Also serve the deprecated HTTP+SSE transport at `/sse` |

| `--check-update` / `--update` | | | Check GitHub for a newer release, or download and install it, then exit |
| `--update-check` / `--no-update-check` | `INSIGHTAPPSEC_UPDATE_CHECK` | on | Background check at startup, at most once a day |
| `--auto-update` / `--no-auto-update` | `INSIGHTAPPSEC_AUTO_UPDATE` | on | Install new releases in the background, or only report them |
| `--update-repo` | `INSIGHTAPPSEC_UPDATE_REPO` | this repository | `owner/name` to take releases from (for forks) |
| `--update-state-dir` | `INSIGHTAPPSEC_UPDATE_STATE_DIR` | `~/.insightappsec-mcp` | Where the last-check time and update lock live |
| | `INSIGHTAPPSEC_UPDATE_TOKEN` | | Optional GitHub token, sent only to `api.github.com` |

Logging goes to stderr. Set `INSIGHTAPPSEC_LOG_LEVEL` / `INSIGHTAPPSEC_AUDIT_LOG_LEVEL` to tune it.

## Updates

Updates install automatically. When the server starts it checks this repository's GitHub releases in the background,
at most once every 24 hours. It then downloads and verifies any newer release and installs it. The new version takes
effect the next time the client starts the server. The check never delays startup and its failures never affect the
server.

* `--no-auto-update` (or `INSIGHTAPPSEC_AUTO_UPDATE=false` in the client config's `env`) still checks, but only
  writes a line to stderr when a newer version exists.
* `--no-update-check` turns off all contact with GitHub.

```powershell
java -jar insightappsec-mcp-all.jar --check-update   # report only
java -jar insightappsec-mcp-all.jar --update         # download, verify and install now
```

The `ias_status` tool shows the loaded version and whether an update is available, staged to install when the
server exits, or installed and waiting for a restart.

Before a downloaded jar replaces the running one, the server checks that:

* the release is a published, non-prerelease `vX.Y.Z` tag that is strictly newer than the running version, so
  downgrades are refused;
* the jar's SHA-256 matches the digest GitHub computed when it was uploaded, or the release's `.sha256` file. There is
  no "unverified" fallback;
* its size matches, and it is a release build of this server whose stamped version equals the tag;
* it came over https from `api.github.com` or GitHub's download hosts, with redirects checked hop by hop and any
  token kept off the storage hosts.

The new jar is written next to the old one and moved into place atomically. Windows locks a running jar, so there a
small helper process, started directly without a shell, swaps it in once the server exits. If the helper cannot
finish, the next start tries again. Only the self-contained release jar updates itself; copies run from
`build\install` or an IDE just report new versions. A cross-process lock stops several running instances from
updating at once.

The checksum shows the file is the one uploaded to the release; it cannot catch a compromised release. Release jars
are built by [the release workflow](.github/workflows/release.yml) and carry a build-provenance attestation, which
you can check with `gh attestation verify insightappsec-mcp-all.jar -R jitunicornfx/Rapid7-InsightAppSec-MCP`.

To publish a release, push a version tag: `git tag v1.1.0; git push origin v1.1.0`.

## Tools

Each API operation becomes a tool named `ias_<operationId>`, for example `ias_get_vulnerabilities`,
`ias_submit_scan`, or `ias_patch_scan_config_options`. Arguments use snake_case (`app_id`, `page_token`). Request
bodies go in a `body` object whose schema comes from the bundled OpenAPI spec. Three helper tools are always
available:

* `ias_status`: a health check. It reports the server version that is loaded and the update state (`up_to_date`,
  `update_available`, `staged_for_install`, `installed_restart_required`, `unknown` or `disabled`). It also checks
  that the InsightAppSec API is reachable and accepts the API key, using one `GET /apps?size=1` request whose data
  is discarded.
* `ias_get_api_schema`: returns the full schema of any API object, for example `ScanConfigOptions`.
* `ias_server_info`: shows the access level, limits, and which tools are disabled and why.

Some tools need special arguments:

* List tools take `index`, `size` (1-1000), `sort`, and `page_token`.
* `ias_get_report` and `ias_get_file` take `download_content: true` to fetch the content instead of the metadata.
* `ias_upload_file` takes `content_text` or `content_base64`. It never reads local files.
* Destructive tools require `confirm: true`.

| Access level | Tools exposed (without secret tools) |
|--------------|--------------------------------------|
| `read-only` | 49 + 3 helpers |
| `read-write` | 83 + 3 helpers |
| `full` | 100 + 3 helpers (102 with `--allow-secret-tools`) |

## Security model

Defence in depth against prompt injection and misuse:

1. **Least privilege by default.** The server starts read-only. Write tools, destructive tools (every DELETE, plus
   credential regeneration), and secret-returning tools each need an explicit opt-in. Tools also carry
   `readOnlyHint`/`destructiveHint` annotations so clients can ask the user before calling them.
2. **Untrusted-data fencing.** Every API result is wrapped between `UNTRUSTED_INSIGHTAPPSEC_DATA` markers that use a
   random nonce for each response, with a notice telling the model to treat the content as data. Content cannot forge
   the closing marker. The server instructions repeat these rules.
3. **Injection detection.** String fields are scanned for override phrases, role reassignment, chat-template tokens,
   fake system markup, tool-call requests, exfiltration requests, concealment, and markdown image beacons. Matches
   are listed by JSON path in a warning. In `--injection-mode redact` the matching field is removed instead.
4. **Invisible-text stripping.** Control and ANSI characters, zero-width and bidi characters, Unicode tag characters
   (ASCII smuggling), and variation selectors are removed. Overlong strings and outputs are truncated.
5. **Secret redaction.** Password, token, cookie, and key fields, as well as bearer tokens, PEM private keys, AWS keys,
   JWTs, and the configured API key, are replaced with `***REDACTED-BY-MCP***`. Request bodies that contain this
   placeholder are rejected, so a redacted value can never be written back over a real secret.
6. **Strict input validation.** Unknown arguments are rejected. Identifiers must be UUIDs before they are placed in a
   URL, which blocks path traversal; the client also percent-encodes `/` as a second layer. Sort, page-token, and
   integer values are pattern- and range-checked. Bodies are limited in size and depth and may not contain invisible
   characters, so the model cannot be used to plant hidden text in comments.
7. **Destructive confirmation.** Destructive tools need a JSON boolean `confirm: true`; the string `"true"` does not
   count.
8. **Blast-radius limits.** Separate rate limits apply to all calls and to mutations, along with per-call timeouts,
   a concurrency cap (coroutine semaphore), and limits on response, upload, and output size.
9. **Credential and SSRF safety.** The API key is accepted only for https `*.api.insight.rapid7.com` hosts, redirects
   are never followed (so the key cannot be forwarded to another host), and the key format is validated, which
   blocks header injection. The key is never logged.
10. **No model-controlled file access.** Uploads take inline content only. Downloads go to an operator-configured
    directory under server-generated names, with no overwriting and no traversal.
11. **HTTP transport hardening.** The listener binds to loopback by default. It requires a constant-time-compared
    bearer token, applies DNS-rebinding protection (Host and Origin allow lists), limits body size, sets `no-store`
    and `nosniff` headers, and requires `--allow-remote` plus an explicit Host list before binding publicly. CIO does
    not terminate TLS, so put a TLS proxy in front for remote use.
12. **Verified updates.** Self-updates accept only newer releases whose SHA-256, size and stamped version check out
    (see [Updates](#updates)). Use `--no-auto-update` to review releases before installing them.
13. **Audit trail.** Each call logs a structured line to stderr with the tool, risk, outcome, HTTP status, duration,
    validated IDs, and injection and redaction counts. Argument values are not logged.

These defences reduce risk but cannot remove it. Keep humans in the loop for write and destructive actions.

## Development

```powershell
.\gradlew.bat check                        # tests + coverage gate (fails below 95% line coverage)
.\gradlew.bat jacocoTestReport             # build\reports\jacoco\test\html\index.html
```

`EndpointCatalogSpec` checks that the hand-curated endpoint catalog matches the bundled OpenAPI spec
(`src/main/resources/openapi/insightappsec-api-v1.json`) one-to-one. `ToolExecutorSpec` calls every one of the 102
tools against a mock API and checks the HTTP method, path, and body it sends.
