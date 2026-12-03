package com.jitunicornfx.mcp.insightappsec

import com.github.ajalt.clikt.command.main
import com.jitunicornfx.mcp.insightappsec.cli.InsightAppSecCommand

suspend fun main(args: Array<String>) {
    // kotlin-logging prints a startup banner to stdout, which would corrupt the stdio MCP stream.
    // This must be set before the first logger is created.
    System.setProperty("kotlin-logging.logStartupMessage", "false")
    InsightAppSecCommand().main(args)
}
