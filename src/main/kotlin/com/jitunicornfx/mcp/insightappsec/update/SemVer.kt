package com.jitunicornfx.mcp.insightappsec.update

import java.io.InputStream
import java.util.Properties

/** A plain `major.minor.patch` release version. Pre-release and build suffixes are deliberately not accepted. */
data class SemVer(val major: Int, val minor: Int, val patch: Int) : Comparable<SemVer> {
    override fun compareTo(other: SemVer): Int = compareValuesBy(this, other, SemVer::major, SemVer::minor, SemVer::patch)

    override fun toString(): String = "$major.$minor.$patch"

    companion object {
        private val PATTERN = Regex("^v?(0|[1-9]\\d{0,5})\\.(0|[1-9]\\d{0,5})\\.(0|[1-9]\\d{0,5})$")

        fun parse(text: String?): SemVer? {
            val match = text?.let { PATTERN.matchEntire(it.trim()) } ?: return null
            val (major, minor, patch) = match.destructured
            return SemVer(major.toInt(), minor.toInt(), patch.toInt())
        }
    }
}

/** Facts stamped into the jar at build time (see `processResources` in build.gradle.kts). */
object BuildInfo {
    const val NAME = "insightappsec-mcp"
    const val RESOURCE = "insightappsec-mcp/build.properties"
    const val DEV_VERSION = "0.0.0-dev"

    val version: String by lazy { readVersion(BuildInfo::class.java.classLoader.getResourceAsStream(RESOURCE)) }

    /** Reads `version` from a build.properties stream; unexpanded or missing values mean a development build. */
    fun readVersion(stream: InputStream?): String {
        val value = stream?.use { Properties().apply { load(it) }.getProperty("version") }?.trim()
        return if (value.isNullOrEmpty() || value.contains('$')) DEV_VERSION else value
    }
}
