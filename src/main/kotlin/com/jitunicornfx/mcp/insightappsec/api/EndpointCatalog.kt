package com.jitunicornfx.mcp.insightappsec.api

import com.jitunicornfx.mcp.insightappsec.api.HttpVerb.DELETE
import com.jitunicornfx.mcp.insightappsec.api.HttpVerb.GET
import com.jitunicornfx.mcp.insightappsec.api.HttpVerb.PATCH
import com.jitunicornfx.mcp.insightappsec.api.HttpVerb.POST
import com.jitunicornfx.mcp.insightappsec.api.HttpVerb.PUT
import com.jitunicornfx.mcp.insightappsec.api.Risk.DESTRUCTIVE
import com.jitunicornfx.mcp.insightappsec.api.Risk.READ
import com.jitunicornfx.mcp.insightappsec.api.Risk.WRITE

/**
 * The complete set of InsightAppSec v1 API operations (102 operations, matching the bundled OpenAPI spec).
 *
 * The catalog is hand-curated rather than generated so each operation carries an explicit, reviewed [Risk]
 * classification. `EndpointCatalogSpec` verifies it stays in lock-step with the bundled spec.
 */
object EndpointCatalog {

    private fun id(apiName: String, what: String) =
        ParamSpec(apiName, ParamLocation.PATH, ParamType.Uuid, required = true, description = "UUID of the $what.")

    private fun flag(apiName: String, description: String) =
        ParamSpec(apiName, ParamLocation.QUERY, ParamType.Bool, required = false, description = description)

    private val PAGING: List<ParamSpec> = listOf(
        ParamSpec(
            "index", ParamLocation.QUERY, ParamType.Integer(0, 1_000_000), false,
            "0-based page index (default 0). Use page_token instead to go beyond 10,000 results.",
        ),
        ParamSpec("size", ParamLocation.QUERY, ParamType.Integer(1, 1000), false, "Page size, 1-1000 (default 50)."),
        ParamSpec(
            "sort", ParamLocation.QUERY, ParamType.Sort, false,
            "Sort terms with optional directions, e.g. 'vulnerability.severity,DESC,vulnerability.status'.",
        ),
        ParamSpec(
            "page-token", ParamLocation.QUERY, ParamType.PageToken, false,
            "Opaque page token returned by a previous call; alternative to index.",
        ),
    )

    private const val FILE_CONTENT_ACCEPT = "application/octet-stream, application/json"
    private const val REPORT_CONTENT_ACCEPT = "application/pdf, application/zip, text/csv, application/json"

    val endpoints: List<Endpoint> = listOf(
        // ---------------------------------------------------------------- Apps
        Endpoint("get-apps", GET, "/apps", "Apps", "Get a page of Apps.", READ, PAGING),
        Endpoint("create-app", POST, "/apps", "Apps", "Create a new App.", WRITE, body = BodySpec.Json("App")),
        Endpoint("get-app", GET, "/apps/{app-id}", "Apps", "Get an App.", READ, listOf(id("app-id", "App"))),
        Endpoint(
            "update-app", PUT, "/apps/{app-id}", "Apps", "Update (replace) an existing App.", WRITE,
            listOf(id("app-id", "App")), BodySpec.Json("App"),
        ),
        Endpoint(
            "delete-app", DELETE, "/apps/{app-id}", "Apps",
            "Delete an existing App and everything associated with it.", DESTRUCTIVE, listOf(id("app-id", "App")),
        ),
        Endpoint(
            "get-app-tags", GET, "/apps/{app-id}/tags", "Apps", "Get all Tags applied to an App.", READ,
            listOf(id("app-id", "App")),
        ),
        Endpoint(
            "add-app-tag", POST, "/apps/{app-id}/tags", "Apps", "Add a Tag to an App.", WRITE,
            listOf(id("app-id", "App")), BodySpec.Json("ReferenceResource"),
        ),
        Endpoint(
            "remove-app-tag", DELETE, "/apps/{app-id}/tags/{tag-id}", "Apps", "Remove a Tag from an App.",
            DESTRUCTIVE, listOf(id("app-id", "App"), id("tag-id", "Tag")),
        ),
        Endpoint(
            "get-app-users", GET, "/apps/{app-id}/users", "Apps", "Get users associated with an App.", READ,
            listOf(id("app-id", "App")),
        ),
        Endpoint(
            "add-app-user", POST, "/apps/{app-id}/users", "Apps", "Associate a user with an App.", WRITE,
            listOf(id("app-id", "App")), BodySpec.Json("RequiredIdResource"),
        ),
        Endpoint(
            "remove-app-user", DELETE, "/apps/{app-id}/users/{user-id}", "Apps", "Dissociate a user from an App.",
            DESTRUCTIVE, listOf(id("app-id", "App"), id("user-id", "user")),
        ),

        // ---------------------------------------------------------------- Files
        Endpoint(
            "get-files", GET, "/apps/{app-id}/files", "Files", "Get a page of Files for an App.", READ,
            listOf(id("app-id", "App")) + PAGING,
        ),
        Endpoint(
            "create-file", POST, "/apps/{app-id}/files", "Files",
            "Create a new File record (upload its content afterwards with ias_upload_file).", WRITE,
            listOf(id("app-id", "App")), BodySpec.Json("File"),
        ),
        Endpoint(
            "get-file", GET, "/apps/{app-id}/files/{file-id}", "Files",
            "Get a File's information, or its content when download_content=true.", READ,
            listOf(id("app-id", "App"), id("file-id", "File")),
            response = ResponseKind.JSON_OR_CONTENT, contentAccept = FILE_CONTENT_ACCEPT,
        ),
        Endpoint(
            "update-file", PUT, "/apps/{app-id}/files/{file-id}", "Files", "Update an existing File record.", WRITE,
            listOf(id("app-id", "App"), id("file-id", "File")), BodySpec.Json("File"),
        ),
        Endpoint(
            "upload-file", POST, "/apps/{app-id}/files/{file-id}", "Files",
            "Upload a File's content (sent as application/octet-stream).", WRITE,
            listOf(id("app-id", "App"), id("file-id", "File")), BodySpec.Binary,
        ),
        Endpoint(
            "delete-file", DELETE, "/apps/{app-id}/files/{file-id}", "Files", "Delete an existing File.", DESTRUCTIVE,
            listOf(id("app-id", "App"), id("file-id", "File")),
        ),

        // ---------------------------------------------------------------- Attack Templates
        Endpoint(
            "get-attack-templates", GET, "/attack-templates", "Attack Templates", "Get a page of Attack Templates.",
            READ, PAGING,
        ),
        Endpoint(
            "create-attack-template", POST, "/attack-templates", "Attack Templates", "Create a new Attack Template.",
            WRITE, body = BodySpec.Json("AttackTemplate"),
        ),
        Endpoint(
            "get-attack-modules-configs", GET, "/attack-templates/module-configs", "Attack Templates",
            "Get the default configuration of all Attack Modules.", READ,
        ),
        Endpoint(
            "get-attack-template", GET, "/attack-templates/{attack-template-id}", "Attack Templates",
            "Get an Attack Template.", READ, listOf(id("attack-template-id", "Attack Template")),
        ),
        Endpoint(
            "update-attack-template", PUT, "/attack-templates/{attack-template-id}", "Attack Templates",
            "Update an Attack Template (not allowed for system-defined templates).", WRITE,
            listOf(id("attack-template-id", "Attack Template")), BodySpec.Json("AttackTemplate"),
        ),
        Endpoint(
            "delete-attack-template", DELETE, "/attack-templates/{attack-template-id}", "Attack Templates",
            "Delete an Attack Template (not allowed for system-defined templates).", DESTRUCTIVE,
            listOf(id("attack-template-id", "Attack Template")),
        ),
        Endpoint(
            "get-attack-modules", GET, "/attack-templates/{attack-template-id}/modules", "Attack Templates",
            "Get the Attack Modules of an Attack Template.", READ, listOf(id("attack-template-id", "Attack Template")),
        ),
        Endpoint(
            "create-attack-module", POST, "/attack-templates/{attack-template-id}/modules", "Attack Templates",
            "Add an Attack Module to an Attack Template.", WRITE,
            listOf(id("attack-template-id", "Attack Template")), BodySpec.Json("AttackModule"),
        ),
        Endpoint(
            "update-attack-module", PUT, "/attack-templates/{attack-template-id}/modules/{attack-module-id}",
            "Attack Templates", "Update an Attack Module of an Attack Template.", WRITE,
            listOf(id("attack-template-id", "Attack Template"), id("attack-module-id", "Attack Module")),
            BodySpec.Json("AttackModule"),
        ),
        Endpoint(
            "delete-attack-module", DELETE, "/attack-templates/{attack-template-id}/modules/{attack-module-id}",
            "Attack Templates", "Delete an Attack Module from an Attack Template.", DESTRUCTIVE,
            listOf(id("attack-template-id", "Attack Template"), id("attack-module-id", "Attack Module")),
        ),

        // ---------------------------------------------------------------- Blackouts
        Endpoint("get-blackouts", GET, "/blackouts", "Blackouts", "Get a page of Blackouts.", READ, PAGING),
        Endpoint(
            "create-blackout", POST, "/blackouts", "Blackouts", "Create a new Blackout window.", WRITE,
            body = BodySpec.Json("Blackout"),
        ),
        Endpoint(
            "get-blackout", GET, "/blackouts/{blackout-id}", "Blackouts", "Get a Blackout.", READ,
            listOf(id("blackout-id", "Blackout")),
        ),
        Endpoint(
            "update-blackout", PUT, "/blackouts/{blackout-id}", "Blackouts", "Update an existing Blackout.", WRITE,
            listOf(id("blackout-id", "Blackout")), BodySpec.Json("Blackout"),
        ),
        Endpoint(
            "delete-blackout", DELETE, "/blackouts/{blackout-id}", "Blackouts", "Delete an existing Blackout.",
            DESTRUCTIVE, listOf(id("blackout-id", "Blackout")),
        ),

        // ---------------------------------------------------------------- Engine Groups
        Endpoint(
            "get-engine-groups", GET, "/engine-groups", "Engine Groups", "Get a page of Engine Groups.", READ, PAGING,
        ),
        Endpoint(
            "create-engine-group", POST, "/engine-groups", "Engine Groups", "Create a new Engine Group.", WRITE,
            body = BodySpec.Json("EngineGroup"),
        ),
        Endpoint(
            "get-engine-group", GET, "/engine-groups/{engine-group-id}", "Engine Groups", "Get an Engine Group.",
            READ, listOf(id("engine-group-id", "Engine Group")),
        ),
        Endpoint(
            "update-engine-group", PUT, "/engine-groups/{engine-group-id}", "Engine Groups",
            "Update an existing Engine Group.", WRITE, listOf(id("engine-group-id", "Engine Group")),
            BodySpec.Json("EngineGroup"),
        ),
        Endpoint(
            "delete-engine-group", DELETE, "/engine-groups/{engine-group-id}", "Engine Groups",
            "Delete an existing Engine Group.", DESTRUCTIVE, listOf(id("engine-group-id", "Engine Group")),
        ),
        Endpoint(
            "get-engine-group-engines", GET, "/engine-groups/{engine-group-id}/engines", "Engine Groups",
            "Get the Engines in an Engine Group.", READ, listOf(id("engine-group-id", "Engine Group")) + PAGING,
        ),

        // ---------------------------------------------------------------- Engines
        Endpoint("get-engines", GET, "/engines", "Engines", "Get a page of Engines.", READ, PAGING),
        Endpoint(
            "create-engine", POST, "/engines", "Engines", "Create a new on-premise scan Engine.", WRITE,
            body = BodySpec.Json("Engine"),
        ),
        Endpoint(
            "get-engine", GET, "/engines/{engine-id}", "Engines", "Get an Engine.", READ,
            listOf(id("engine-id", "Engine")),
        ),
        Endpoint(
            "update-engine", PUT, "/engines/{engine-id}", "Engines", "Update an existing Engine.", WRITE,
            listOf(id("engine-id", "Engine")), BodySpec.Json("Engine"),
        ),
        Endpoint(
            "delete-engine", DELETE, "/engines/{engine-id}", "Engines", "Delete an existing Engine.", DESTRUCTIVE,
            listOf(id("engine-id", "Engine")),
        ),
        Endpoint(
            "get-engine-credential", GET, "/engines/{engine-id}/credential", "Engines",
            "Get an Engine's registration credential (secret).", READ, listOf(id("engine-id", "Engine")),
            returnsSecrets = true,
        ),
        Endpoint(
            "regenerate-engine-credential", PUT, "/engines/{engine-id}/credential", "Engines",
            "Regenerate an Engine's credential; the previous credential stops working.", DESTRUCTIVE,
            listOf(id("engine-id", "Engine")), returnsSecrets = true,
        ),
        Endpoint(
            "delete-engine-credential", DELETE, "/engines/{engine-id}/credential", "Engines",
            "Delete an Engine's credential; the engine can no longer authenticate.", DESTRUCTIVE,
            listOf(id("engine-id", "Engine")),
        ),
        Endpoint(
            "upgrade-engine", POST, "/engines/{engine-id}/upgrade", "Engines",
            "Upgrade an Engine (it must be IDLE and not on the latest version).", WRITE,
            listOf(id("engine-id", "Engine")),
        ),

        // ---------------------------------------------------------------- Modules (vulnerability knowledge base)
        Endpoint("get-modules", GET, "/modules", "Modules", "Get the metadata of all attack modules.", READ),
        Endpoint(
            "get-module", GET, "/modules/{module-id}", "Modules", "Get the metadata of a module.", READ,
            listOf(id("module-id", "module")),
        ),
        Endpoint(
            "get-attack", GET, "/modules/{module-id}/attacks/{attack-id}", "Modules",
            "Get the metadata of an attack.", READ,
            listOf(
                id("module-id", "module"),
                ParamSpec("attack-id", ParamLocation.PATH, ParamType.SafeId, true, "Identifier of the attack."),
            ),
        ),
        Endpoint(
            "get-attack-documentation", GET, "/modules/{module-id}/attacks/{attack-id}/documentation", "Modules",
            "Get the documentation of an attack.", READ,
            listOf(
                id("module-id", "module"),
                ParamSpec("attack-id", ParamLocation.PATH, ParamType.SafeId, true, "Identifier of the attack."),
            ),
        ),

        // ---------------------------------------------------------------- Reports
        Endpoint("get-reports", GET, "/reports", "Reports", "Get a page of Reports.", READ, PAGING),
        Endpoint(
            "generate-report", POST, "/reports", "Reports",
            "Generate a new Report; poll ias_get_report until its status is COMPLETE.", WRITE,
            body = BodySpec.Json("ReportGeneration"),
        ),
        Endpoint(
            "get-report", GET, "/reports/{report-id}", "Reports",
            "Get a Report's information, or its content (PDF/ZIP/CSV) when download_content=true.", READ,
            listOf(id("report-id", "Report")),
            response = ResponseKind.JSON_OR_CONTENT, contentAccept = REPORT_CONTENT_ACCEPT,
        ),
        Endpoint(
            "delete-report", DELETE, "/reports/{report-id}", "Reports", "Delete an existing Report.", DESTRUCTIVE,
            listOf(id("report-id", "Report")),
        ),

        // ---------------------------------------------------------------- Scan Configs
        Endpoint(
            "get-scan-configs", GET, "/scan-configs", "Scan Configs", "Get a page of Scan Configs.", READ,
            listOf(flag("include-errors", "Include configuration errors (default true).")) + PAGING,
        ),
        Endpoint(
            "create-scan-config", POST, "/scan-configs", "Scan Configs", "Create a new Scan Config.", WRITE,
            body = BodySpec.Json("ScanConfig"),
        ),
        Endpoint(
            "get-scan-configs-options-default", GET, "/scan-configs/options/default", "Scan Configs",
            "Get the current default Scan Config options.", READ,
        ),
        Endpoint(
            "get-scan-config", GET, "/scan-configs/{scan-config-id}", "Scan Configs", "Get a Scan Config.", READ,
            listOf(id("scan-config-id", "Scan Config")),
        ),
        Endpoint(
            "update-scan-config", PUT, "/scan-configs/{scan-config-id}", "Scan Configs",
            "Update an existing Scan Config.", WRITE, listOf(id("scan-config-id", "Scan Config")),
            BodySpec.Json("ScanConfig"),
        ),
        Endpoint(
            "delete-scan-config", DELETE, "/scan-configs/{scan-config-id}", "Scan Configs",
            "Delete an existing Scan Config.", DESTRUCTIVE, listOf(id("scan-config-id", "Scan Config")),
        ),
        Endpoint(
            "get-scan-config-options", GET, "/scan-configs/{scan-config-id}/options", "Scan Configs",
            "Get the options of a Scan Config.", READ, listOf(id("scan-config-id", "Scan Config")),
        ),
        Endpoint(
            "update-scan-config-options", PUT, "/scan-configs/{scan-config-id}/options", "Scan Configs",
            "Replace all options of a Scan Config.", WRITE, listOf(id("scan-config-id", "Scan Config")),
            BodySpec.Json("ScanConfigOptions"),
        ),
        Endpoint(
            "patch-scan-config-options", PATCH, "/scan-configs/{scan-config-id}/options", "Scan Configs",
            "Partially update the options of a Scan Config.", WRITE, listOf(id("scan-config-id", "Scan Config")),
            BodySpec.Json("ScanConfigOptions"),
        ),

        // ---------------------------------------------------------------- Scans
        Endpoint("get-scans", GET, "/scans", "Scans", "Get a page of Scans.", READ, PAGING),
        Endpoint(
            "submit-scan", POST, "/scans", "Scans",
            "Submit a new Scan. This launches active attack traffic against the configured target.", WRITE,
            body = BodySpec.Json("Scan"),
        ),
        Endpoint("get-scan", GET, "/scans/{scan-id}", "Scans", "Get a Scan.", READ, listOf(id("scan-id", "Scan"))),
        Endpoint(
            "delete-scan", DELETE, "/scans/{scan-id}", "Scans", "Delete a Scan and its results.", DESTRUCTIVE,
            listOf(id("scan-id", "Scan")),
        ),
        Endpoint(
            "get-scan-action", GET, "/scans/{scan-id}/action", "Scans", "Get any current Scan action.", READ,
            listOf(id("scan-id", "Scan")),
        ),
        Endpoint(
            "submit-scan-action", PUT, "/scans/{scan-id}/action", "Scans",
            "Submit a Scan action: PAUSE, RESUME, STOP, AUTHENTICATE or CANCEL.", WRITE,
            listOf(id("scan-id", "Scan")), BodySpec.Json("ScanStateActionResource"),
        ),
        Endpoint(
            "get-scan-engine-events", GET, "/scans/{scan-id}/engine-events", "Scans",
            "Get the engine events of a Scan.", READ, listOf(id("scan-id", "Scan")),
        ),
        Endpoint(
            "get-scan-execution-details", GET, "/scans/{scan-id}/execution-details", "Scans",
            "Get real-time execution details of a Scan.", READ, listOf(id("scan-id", "Scan")),
        ),
        Endpoint(
            "get-scan-platform-events", GET, "/scans/{scan-id}/platform-events", "Scans",
            "Get the platform events of a Scan.", READ, listOf(id("scan-id", "Scan")),
        ),

        // ---------------------------------------------------------------- Schedules
        Endpoint("get-schedules", GET, "/schedules", "Schedules", "Get a page of Schedules.", READ, PAGING),
        Endpoint(
            "create-schedule", POST, "/schedules", "Schedules", "Create a new scan Schedule.", WRITE,
            body = BodySpec.Json("Schedule"),
        ),
        Endpoint(
            "get-schedule", GET, "/schedules/{schedule-id}", "Schedules", "Get a Schedule.", READ,
            listOf(id("schedule-id", "Schedule")),
        ),
        Endpoint(
            "update-schedule", PUT, "/schedules/{schedule-id}", "Schedules", "Update an existing Schedule.", WRITE,
            listOf(id("schedule-id", "Schedule")), BodySpec.Json("Schedule"),
        ),
        Endpoint(
            "delete-schedule", DELETE, "/schedules/{schedule-id}", "Schedules", "Delete an existing Schedule.",
            DESTRUCTIVE, listOf(id("schedule-id", "Schedule")),
        ),

        // ---------------------------------------------------------------- Search
        Endpoint(
            "perform-search", POST, "/search", "Search",
            "Search any resource type with the InsightAppSec query language, e.g. " +
                "type=VULNERABILITY, query=\"vulnerability.severity='HIGH'\".",
            READ,
            listOf(flag("limitData", "Return a reduced representation of each result.")) + PAGING,
            BodySpec.Json("SearchRequest"),
        ),

        // ---------------------------------------------------------------- Tags
        Endpoint(
            "get-tags", GET, "/tags", "Tags", "Get a page of Tags.", READ,
            listOf(flag("root", "Return only root-level Tags (default false).")) + PAGING,
        ),
        Endpoint("create-tag", POST, "/tags", "Tags", "Create a new Tag.", WRITE, body = BodySpec.Json("Tag")),
        Endpoint("get-tag", GET, "/tags/{tag-id}", "Tags", "Get a Tag.", READ, listOf(id("tag-id", "Tag"))),
        Endpoint(
            "update-tag", PUT, "/tags/{tag-id}", "Tags", "Update an existing Tag.", WRITE,
            listOf(id("tag-id", "Tag")), BodySpec.Json("Tag"),
        ),
        Endpoint(
            "delete-tag", DELETE, "/tags/{tag-id}", "Tags", "Delete an existing Tag.", DESTRUCTIVE,
            listOf(id("tag-id", "Tag"), flag("cascade", "Also delete child Tags (default false).")),
        ),

        // ---------------------------------------------------------------- Targets
        Endpoint("get-targets", GET, "/targets", "Targets", "Get a page of Targets.", READ, PAGING),
        Endpoint(
            "create-target", POST, "/targets", "Targets", "Create a Target domain.", WRITE,
            body = BodySpec.Json("Target"),
        ),
        Endpoint(
            "get-target", GET, "/targets/{target-id}", "Targets", "Get a Target.", READ,
            listOf(id("target-id", "Target")),
        ),
        Endpoint(
            "update-target", PUT, "/targets/{target-id}", "Targets", "Update a Target.", WRITE,
            listOf(id("target-id", "Target")), BodySpec.Json("Target"),
        ),
        Endpoint(
            "delete-target", DELETE, "/targets/{target-id}", "Targets", "Delete an existing Target.", DESTRUCTIVE,
            listOf(id("target-id", "Target")),
        ),

        // ---------------------------------------------------------------- Vulnerabilities
        Endpoint(
            "get-vulnerabilities", GET, "/vulnerabilities", "Vulnerabilities", "Get a page of Vulnerabilities.",
            READ, PAGING,
        ),
        Endpoint(
            "get-documentation-by-variances", POST, "/vulnerabilities/variances/documentation", "Vulnerabilities",
            "Get CWE/CVE-based descriptions and remediation guidance for a set of vulnerability variances.", READ,
            body = BodySpec.Json("VarianceFilterRequest"),
        ),
        Endpoint(
            "get-vulnerability", GET, "/vulnerabilities/{vuln-id}", "Vulnerabilities", "Get a Vulnerability.", READ,
            listOf(id("vuln-id", "Vulnerability")),
        ),
        Endpoint(
            "update-vulnerability", PUT, "/vulnerabilities/{vuln-id}", "Vulnerabilities",
            "Update a Vulnerability (for example its status or severity).", WRITE,
            listOf(id("vuln-id", "Vulnerability")), BodySpec.Json("Vulnerability"),
        ),
        Endpoint(
            "get-vulnerability-comments", GET, "/vulnerabilities/{vuln-id}/comments", "Vulnerabilities",
            "Get the comments on a Vulnerability.", READ, listOf(id("vuln-id", "Vulnerability")),
        ),
        Endpoint(
            "create-vulnerability-comment", POST, "/vulnerabilities/{vuln-id}/comments", "Vulnerabilities",
            "Add a comment to a Vulnerability.", WRITE, listOf(id("vuln-id", "Vulnerability")),
            BodySpec.Json("VulnerabilityComment"),
        ),
        Endpoint(
            "get-vulnerability-comment", GET, "/vulnerabilities/{vuln-id}/comments/{comment-id}", "Vulnerabilities",
            "Get a comment on a Vulnerability.", READ,
            listOf(id("vuln-id", "Vulnerability"), id("comment-id", "comment")),
        ),
        Endpoint(
            "update-vulnerability-comment", PUT, "/vulnerabilities/{vuln-id}/comments/{comment-id}",
            "Vulnerabilities", "Update a comment on a Vulnerability.", WRITE,
            listOf(id("vuln-id", "Vulnerability"), id("comment-id", "comment")),
            BodySpec.Json("VulnerabilityComment"),
        ),
        Endpoint(
            "delete-vulnerability-comment", DELETE, "/vulnerabilities/{vuln-id}/comments/{comment-id}",
            "Vulnerabilities", "Delete a comment on a Vulnerability.", DESTRUCTIVE,
            listOf(id("vuln-id", "Vulnerability"), id("comment-id", "comment")),
        ),
        Endpoint(
            "get-vulnerability-discoveries", GET, "/vulnerabilities/{vuln-id}/discoveries", "Vulnerabilities",
            "Get a page of discoveries (scan findings) of a Vulnerability.", READ,
            listOf(id("vuln-id", "Vulnerability")) + PAGING,
        ),
        Endpoint(
            "get-vulnerability-discovery", GET, "/vulnerabilities/{vuln-id}/discoveries/{vuln-discovery-id}",
            "Vulnerabilities", "Get a single discovery of a Vulnerability.", READ,
            listOf(id("vuln-id", "Vulnerability"), id("vuln-discovery-id", "Vulnerability Discovery")),
        ),
        Endpoint(
            "get-vulnerability-history", GET, "/vulnerabilities/{vuln-id}/history", "Vulnerabilities",
            "Get the change history of a Vulnerability.", READ, listOf(id("vuln-id", "Vulnerability")),
        ),
        Endpoint(
            "get-documentation-by-variance", GET, "/vulnerabilities/{vuln-id}/variances/{variance-id}/documentation",
            "Vulnerabilities", "Get CWE/CVE-based description and remediation guidance for one variance.", READ,
            listOf(id("vuln-id", "Vulnerability"), id("variance-id", "variance")),
        ),
    )

    private val byToolName: Map<String, Endpoint> = endpoints.associateBy { it.toolName }

    init {
        require(byToolName.size == endpoints.size) { "Duplicate tool names in endpoint catalog" }
    }

    fun byTool(name: String): Endpoint? = byToolName[name]
}
