import dev.bibavpn.HandoverRestartPolicy
import dev.bibavpn.RestartSession
import dev.bibavpn.UnlockRestartDecision
import dev.bibavpn.UnlockRestartEvent
import dev.bibavpn.UnlockRestartPolicy

private fun assertSkip(
    label: String,
    event: UnlockRestartEvent,
    now: Long,
    lastOff: Long,
    lastRestart: Long,
    allow: Boolean = true,
    hasConfig: Boolean = true,
) {
    val d =
        UnlockRestartPolicy.decide(
            event = event,
            nowElapsed = now,
            lastScreenOffElapsed = lastOff,
            lastFullStackRestartElapsed = lastRestart,
            allowRestart = allow,
            hasSavedConfig = hasConfig,
        )
    if (d !is UnlockRestartDecision.Skip) {
        throw AssertionError("$label: expected Skip, got $d")
    }
}

private fun assertRestart(
    label: String,
    event: UnlockRestartEvent,
    now: Long,
    lastOff: Long,
    lastRestart: Long,
    allow: Boolean = true,
    hasConfig: Boolean = true,
) {
    val d =
        UnlockRestartPolicy.decide(
            event = event,
            nowElapsed = now,
            lastScreenOffElapsed = lastOff,
            lastFullStackRestartElapsed = lastRestart,
            allowRestart = allow,
            hasSavedConfig = hasConfig,
        )
    if (d !is UnlockRestartDecision.Restart) {
        throw AssertionError("$label: expected Restart, got $d")
    }
}

private fun handoverAfterWake() {
    val policy = HandoverRestartPolicy<String>()
    val wake = 10_000L
    fun poll(offset: Long, busy: Boolean = false) =
        policy.pollDelayMs("LTE", wake + offset, lastRestart = wake, busy = busy)

    // At +1900 the network is stable, but the wake restart still has 600 ms of throttle.
    policy.select("LTE", wake + 400)
    check(poll(400) == 2100L)
    policy.select("LTE", wake + 1800) // duplicate capabilities must not reset debounce
    check(poll(1900) == 600L)
    check(poll(2499) == 1L)
    check(poll(2500) == 0L)
    check(poll(2501) == null)

    // A long-running wake restart rechecks the handover when its worker returns.
    policy.select("LTE", wake + 400)
    check(poll(400, busy = true) == null)
    check(poll(2700, busy = true) == null)
    check(poll(3100) == 0L)
    check(poll(3101) == null)

    // STOP permanently removes work, even if a stale timer runs after reconnect on LTE.
    policy.select("LTE", wake + 400)
    check(poll(1900) == 600L)
    policy.cancel()
    check(poll(2500) == null)
}

private fun latestNetworkWins() {
    val policy = HandoverRestartPolicy<String>()
    policy.select("LTE", 10_400)
    policy.select("Wi-Fi", 12_300)
    check(policy.pollDelayMs("Wi-Fi", 12_500, 10_000, false) == 1300L)
    // An intervening restart moves the throttle deadline again.
    check(policy.pollDelayMs("Wi-Fi", 13_800, 13_000, false) == 1700L)
    check(policy.pollDelayMs("Wi-Fi", 15_500, 13_000, false) == 0L)
    check(policy.pending == null)
    policy.select("LTE", 16_000)
    check(policy.pollDelayMs(null, 18_000, 13_000, false) == null)
    check(policy.pending == null)
    policy.select("Wi-Fi", 19_000)
    check(policy.pollDelayMs("LTE", 21_000, 13_000, false) == null)
    check(policy.pending == null)
}

private fun preservedTunnelRecovery() {
    val session = RestartSession()
    var starts = 0
    check(session.startWithRecovery(true) { if (++starts == 1) "client stopping" else null } == null)
    check(starts == 2)
    starts = 0
    check(session.startWithRecovery(true) { "bind failed ${++starts}" } == "bind failed 2")
    check(starts == 2)
    starts = 0
    check(session.startWithRecovery(false) { starts++; "failed" } == "failed")
    check(starts == 1)

    starts = 0
    session.startWithRecovery(true) {
        starts++
        session.stop()
        "client stopping"
    }
    check(starts == 1)
    val reconnected = RestartSession()
    check(!reconnected.stopRequested && session.stopRequested)
    session.startWithRecovery(true) { error("cancelled session restarted") }
}

fun main() {
    // SCREEN_ON bounce: 0 ms and 499 ms since SCREEN_OFF
    assertSkip("bounce_0", UnlockRestartEvent.SCREEN_ON, now = 1000, lastOff = 1000, lastRestart = 0)
    assertSkip("bounce_499", UnlockRestartEvent.SCREEN_ON, now = 1499, lastOff = 1000, lastRestart = 0)

    // 500 ms boundary — not bounce; last restart ≥ 2500 ms ago
    assertRestart(
        "boundary_500",
        UnlockRestartEvent.SCREEN_ON,
        now = 5000,
        lastOff = 4500,
        lastRestart = 2500,
    )

    // USER_PRESENT inside bounce window — must not bounce; last restart ≥ 2500 ms ago
    assertRestart(
        "user_present_in_bounce",
        UnlockRestartEvent.USER_PRESENT,
        now = 5000,
        lastOff = 4900,
        lastRestart = 2500,
    )

    // Throttle at 2499 ms since last restart
    assertSkip(
        "throttle_2499",
        UnlockRestartEvent.SCREEN_ON,
        now = 6000,
        lastOff = 0,
        lastRestart = 3501,
    )

    // allowRestart=false
    assertSkip(
        "disabled",
        UnlockRestartEvent.SCREEN_ON,
        now = 6000,
        lastOff = 0,
        lastRestart = 0,
        allow = false,
    )

    // missing config
    assertSkip(
        "no_config",
        UnlockRestartEvent.SCREEN_ON,
        now = 6000,
        lastOff = 0,
        lastRestart = 0,
        hasConfig = false,
    )

    handoverAfterWake()
    latestNetworkWins()
    preservedTunnelRecovery()

    println("ok")
}
