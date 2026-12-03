package com.jitunicornfx.mcp.insightappsec.security

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.TimeSource

/**
 * Coroutine-safe token bucket. Calls are rejected rather than queued, so a model stuck in a loop (or being
 * steered by injected instructions) cannot hammer the API or mass-modify resources.
 */
class RateLimiter(
    private val capacity: Int,
    private val refillPeriod: Duration = 1.minutes,
    private val timeSource: TimeSource = TimeSource.Monotonic,
) {
    private val mutex = Mutex()
    private var tokens = capacity.toDouble()
    private var lastRefill = timeSource.markNow()

    init {
        require(capacity > 0) { "capacity must be positive" }
        require(refillPeriod.isPositive()) { "refillPeriod must be positive" }
    }

    /** Takes one token if available. */
    suspend fun tryAcquire(): Boolean = mutex.withLock {
        val elapsed = lastRefill.elapsedNow()
        lastRefill = timeSource.markNow()
        tokens = minOf(capacity.toDouble(), tokens + capacity * (elapsed / refillPeriod))
        if (tokens >= 1.0) {
            tokens -= 1.0
            true
        } else {
            false
        }
    }
}
