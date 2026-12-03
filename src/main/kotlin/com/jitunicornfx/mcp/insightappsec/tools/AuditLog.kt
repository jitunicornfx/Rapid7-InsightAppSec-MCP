package com.jitunicornfx.mcp.insightappsec.tools

import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** One audited tool invocation. Contains no argument values except validated identifiers. */
data class AuditEvent(
    val tool: String,
    val risk: String,
    val outcome: String,
    val httpStatus: Int? = null,
    val durationMs: Long,
    val identifiers: Map<String, String> = emptyMap(),
    val injectionFindings: Int = 0,
    val secretsRedacted: Int = 0,
)

/** Receives audit events; the default implementation writes structured lines to the `audit` logger (stderr). */
fun interface AuditSink {
    fun record(event: AuditEvent)
}

object LoggingAuditSink : AuditSink {
    private val logger = KotlinLogging.logger("insightappsec.audit")

    override fun record(event: AuditEvent) {
        val line = buildJsonObject {
            put("tool", event.tool)
            put("risk", event.risk)
            put("outcome", event.outcome)
            event.httpStatus?.let { put("http_status", it) }
            put("duration_ms", event.durationMs)
            if (event.identifiers.isNotEmpty()) {
                put("ids", buildJsonObject { event.identifiers.forEach { (k, v) -> put(k, v) } })
            }
            if (event.injectionFindings > 0) put("injection_findings", event.injectionFindings)
            if (event.secretsRedacted > 0) put("secrets_redacted", event.secretsRedacted)
        }
        logger.info { line.toString() }
    }
}
