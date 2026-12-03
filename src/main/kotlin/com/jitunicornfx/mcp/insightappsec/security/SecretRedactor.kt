package com.jitunicornfx.mcp.insightappsec.security

/**
 * Detects secrets in API data so they are not placed in the model's context, where a prompt-injection payload
 * could persuade the model to leak them (for example scan-config authentication passwords or OAuth secrets).
 */
class SecretRedactor(knownSecrets: Collection<String> = emptyList()) {

    private val knownSecrets: List<String> = knownSecrets.filter { it.length >= 8 }

    /** True when a JSON field with this name holding a string value should be redacted. */
    fun isSensitiveKey(key: String): Boolean {
        val normalized = key.lowercase().replace('-', '_')
        if (normalized in ALWAYS_SENSITIVE) return true
        if (normalized in SAFE_KEYS) return false
        if (SAFE_SUFFIXES.any { normalized.endsWith(it) }) return false
        return SENSITIVE_KEY.containsMatchIn(normalized)
    }

    /** Replaces secret-looking substrings (bearer tokens, private keys, the configured API key, ...) in text. */
    fun redactValue(value: String): String {
        var result = value
        for (secret in knownSecrets) {
            if (result.contains(secret)) result = result.replace(secret, PLACEHOLDER)
        }
        for (pattern in VALUE_PATTERNS) {
            result = pattern.replace(result) { match ->
                // Keep a recognisable prefix (e.g. "Bearer ") when the pattern captured one.
                val prefix = if (match.groups.size > 1) match.groups[1]?.value.orEmpty() else ""
                prefix + PLACEHOLDER
            }
        }
        return result
    }

    companion object {
        /** Distinctive marker; request bodies containing it are rejected so redacted values are never written back. */
        const val PLACEHOLDER = "***REDACTED-BY-MCP***"

        private val SENSITIVE_KEY = Regex(
            "(password|passwd|passphrase|secret|api_?key|apikey|private_?key|access_?key|token|credential|" +
                "authorization|auth_header|cookie|session_?id|otp|totp|seed|signing_?key|hmac_?key|client_?assertion)",
        )

        /** Keys that are sensitive even though they end in an otherwise safe suffix such as `_id`. */
        private val ALWAYS_SENSITIVE = setOf("session_id", "sessionid", "jsessionid", "client_id_secret", "secret_id")

        /** Keys that match [SENSITIVE_KEY] but hold non-secret values needed for normal operation. */
        private val SAFE_KEYS = setOf(
            "page_token", "next_page_token", "previous_page_token", "token_replacement_config",
            "global_token_replacement", "one_time_token_config", "one_time_password_config",
            "credential_type", "session_id_regex", "cookie_policy",
        )

        private val SAFE_SUFFIXES = listOf(
            "_name", "_names", "_type", "_location", "_regex", "_url", "_uri", "_id", "_ids", "_field",
            "_parameter", "_enabled", "_length", "_format", "_mode", "_source", "_position", "_count",
        )

        private val VALUE_PATTERNS: List<Regex> = listOf(
            Regex("""(?i)\b((?:Bearer|Basic|Digest|NTLM|Negotiate)\s+)[A-Za-z0-9._~+/=-]{8,}"""),
            Regex("""-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"""),
            Regex("""\b(AKIA|ASIA)[A-Z0-9]{16}\b"""),
            Regex("""\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"""), // JWT
            Regex("""(?i)((?:x-api-key|api[_-]?key|password|passwd|client_secret)\s*[:=]\s*)[^\s&"',;]{4,}"""),
        )
    }
}
