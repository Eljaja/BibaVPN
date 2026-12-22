package dev.bibavpn

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

enum class UnlockRestartEvent {
    SCREEN_ON,
    USER_PRESENT,
}

sealed class UnlockRestartDecision {
    data class Skip(val skipReason: String) : UnlockRestartDecision()
    data object Restart : UnlockRestartDecision()
}

object UnlockRestartPolicy {
    const val BOUNCE_THRESHOLD_MS = 500L
    const val THROTTLE_THRESHOLD_MS = 2500L

    fun decide(
        event: UnlockRestartEvent,
        nowElapsed: Long,
        lastScreenOffElapsed: Long,
        lastFullStackRestartElapsed: Long,
        allowRestart: Boolean,
        hasSavedConfig: Boolean,
    ): UnlockRestartDecision {
        if (!allowRestart) {
            return UnlockRestartDecision.Skip("allowRestart=false")
        }
        val sinceScreenOffMs = nowElapsed - lastScreenOffElapsed
        if (event == UnlockRestartEvent.SCREEN_ON && sinceScreenOffMs < BOUNCE_THRESHOLD_MS) {
            return UnlockRestartDecision.Skip("display bounce")
        }
        val sinceLastRestartMs = nowElapsed - lastFullStackRestartElapsed
        if (sinceLastRestartMs < THROTTLE_THRESHOLD_MS) {
            return UnlockRestartDecision.Skip("throttle")
        }
        if (!hasSavedConfig) {
            return UnlockRestartDecision.Skip("no saved config")
        }
        return UnlockRestartDecision.Restart
    }
}

/** Guarded by the service's networkTrackingLock. A busy worker polls again on completion. */
internal class HandoverRestartPolicy<T : Any> {
    var pending: T? = null
        private set
    private var stableAt = 0L

    fun select(network: T, now: Long) {
        if (network == pending) return
        pending = network
        stableAt = now + 1500L
    }

    fun cancel() {
        pending = null
    }

    /** Null means idle, a positive delay means recheck, and zero consumes one stable handover. */
    fun pollDelayMs(selected: T?, now: Long, lastRestart: Long, busy: Boolean): Long? {
        if (pending == null) return null
        if (pending != selected) {
            cancel()
            return null
        }
        if (busy) return null
        val delay = maxOf(0L, stableAt - now, lastRestart + UnlockRestartPolicy.THROTTLE_THRESHOLD_MS - now)
        if (delay == 0L) cancel()
        return delay
    }
}

/** One cancellation signal per connection, so a fast reconnect cannot revive an old worker. */
internal class RestartSession {
    private val stopped = CountDownLatch(1)
    val stopRequested: Boolean get() = stopped.count == 0L

    fun stop() = stopped.countDown()

    /** JNI can still be joining the old client or waiting for the SOCKS port after a handover. */
    internal inline fun startWithRecovery(preserveTunnel: Boolean, start: () -> String?): String? {
        if (stopRequested) return null
        val error = start() ?: return null
        if (!preserveTunnel || stopped.await(750L, TimeUnit.MILLISECONDS)) return error
        return if (stopRequested) error else start()
    }
}
