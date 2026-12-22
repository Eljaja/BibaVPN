//! Desktop tunnel health checks. Only the local client and listener can fail fast.

use std::thread;
use std::time::Duration;

use bibavpn::local_client::last_confirmed_open;
use tauri::{AppHandle, Emitter};
use tracing::warn;

use super::{
    bump_epoch, connect_desktop, disconnect_inner, fail_fd_exhaustion_recovery,
    is_fd_exhaustion_message, lock_inner, next_recovery_backoff, probe_http_status,
    probe_local_http_health, should_start_watchdog_recovery, snapshot_from_state, AppState, VpnPhase,
};

const INTERVAL: Duration = Duration::from_secs(12);
const FAILED_ROUNDS: u8 = 3;
const CONNECT_REQUESTS: [&[u8]; 2] = [
    b"CONNECT connectivitycheck.gstatic.com:443 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com:443\r\n\r\n",
    b"CONNECT cp.cloudflare.com:443 HTTP/1.1\r\nHost: cp.cloudflare.com:443\r\n\r\n",
];

/// Bind both the failure history and the actual listener port to the installed
/// client. Editing the configuration does not move a live listener.
#[derive(Clone, Copy)]
pub(super) struct Session {
    http_port: u16,
    confirmed_open: u64,
    failed_rounds: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Round {
    ClientExited,
    ListenerDown,
    Healthy,
    BothTargetsFailed,
}

impl Session {
    pub(super) fn new(http_port: u16) -> Self {
        Self {
            http_port,
            confirmed_open: last_confirmed_open(),
            failed_rounds: 0,
        }
    }

    fn probe(&self, current: impl Fn() -> bool) -> Option<Round> {
        if !probe_local_http_health(self.http_port) {
            thread::sleep(Duration::from_secs(2));
            if !current() {
                return None;
            }
            if !probe_local_http_health(self.http_port) {
                return Some(Round::ListenerDown);
            }
        }

        // A successful client OPEN is already end-to-end evidence. Avoid extra
        // traffic on active tunnels, including while the first target times out.
        probe_targets(|request| {
            if !current() {
                return None;
            }
            Some(
                last_confirmed_open() != self.confirmed_open
                    || probe_http_status(self.http_port, request, Duration::from_secs(8)),
            )
        })
    }

    /// Sample again at the recovery decision so an OPEN that succeeded during
    /// the last probe also clears the streak. A finished task cannot recover.
    fn needs_recovery(&mut self, round: Round, confirmed_open: u64) -> bool {
        let progress = confirmed_open != self.confirmed_open;
        self.confirmed_open = confirmed_open;
        if round == Round::ClientExited {
            return true;
        }
        if progress || round == Round::Healthy {
            self.failed_rounds = 0;
            return false;
        }
        if round == Round::ListenerDown {
            return true;
        }
        self.failed_rounds += 1;
        self.failed_rounds >= FAILED_ROUNDS
    }
}

fn probe_targets(mut probe: impl FnMut(&[u8]) -> Option<bool>) -> Option<Round> {
    // CONNECT is acknowledged only after the exit opens the destination.
    for request in CONNECT_REQUESTS {
        if probe(request)? {
            return Some(Round::Healthy);
        }
    }
    Some(Round::BothTargetsFailed)
}

/// Returns true only for a newly confirmed outage or an unfinished recovery.
fn prepare_recovery(state: &AppState, app: &AppHandle) -> bool {
    let (token, session, client_dead) = {
        let g = lock_inner(&state.inner);
        if g.phase != VpnPhase::Connected {
            return g.phase == VpnPhase::Idle && g.recovery_pending;
        }
        let Some(vpn) = &g.vpn else {
            return false;
        };
        (g.connect_token, vpn.watchdog, vpn.join.is_finished())
    };
    let result = if client_dead {
        Some(Round::ClientExited)
    } else {
        session.probe(|| {
            let g = lock_inner(&state.inner);
            should_start_watchdog_recovery(g.phase, g.vpn.is_some(), g.connect_token, token)
        })
    };
    let Some(mut round) = result else {
        return false;
    };
    {
        let mut g = lock_inner(&state.inner);
        if !should_start_watchdog_recovery(g.phase, g.vpn.is_some(), g.connect_token, token) {
            return false;
        }
        let Some(vpn) = &mut g.vpn else {
            return false;
        };
        if vpn.join.is_finished() {
            round = Round::ClientExited;
        }
        if !vpn.watchdog.needs_recovery(round, last_confirmed_open()) {
            return false;
        }
        // Keep retrying even if the first connect fails. The system proxy stays
        // applied until recovery succeeds or the user explicitly disconnects.
        g.recovery_pending = true;
    }
    warn!(target: "bibavpn_desktop", ?round, "туннель недоступен — переподключение VPN");
    disconnect_inner(state, app, false);
    true
}

pub(super) fn spawn(app: AppHandle, state: AppState) {
    thread::spawn(move || {
        let mut backoff = Duration::ZERO;
        loop {
            // No timed polling while disconnected. A successful install wakes
            // us, and pending recovery stays runnable even with no live client.
            let g = state
                .watchdog_wake
                .wait_while(lock_inner(&state.inner), |g| {
                    g.vpn.is_none() && !g.recovery_pending
                })
                .unwrap_or_else(|p| p.into_inner());
            if !g.recovery_pending {
                backoff = Duration::ZERO;
            }
            drop(g);
            // The same spacing applies after wake. A slow tick is not proof
            // of a broken tunnel, and each target pair counts as just one round.
            thread::sleep(INTERVAL + backoff);
            if !prepare_recovery(&state, &app) {
                continue;
            }
            if let Err(e) = connect_desktop(&state, &app, true) {
                let mut g = lock_inner(&state.inner);
                if !g.recovery_pending || g.phase != VpnPhase::Idle {
                    continue;
                }
                if is_fd_exhaustion_message(&e) {
                    drop(g);
                    fail_fd_exhaustion_recovery(&state, &app, &e);
                    continue;
                }
                backoff = next_recovery_backoff(backoff);
                warn!(
                    target: "bibavpn_desktop",
                    backoff_secs = backoff.as_secs(),
                    "автовосстановление VPN не удалось: {e}"
                );
                g.last_error = Some(format!("Нет связи с сервером, переподключение… ({e})"));
                bump_epoch(&mut g);
            }
            let snap = snapshot_from_state(&app, &state);
            let _ = app.emit("vpn-state", &snap);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{probe_targets, Round, Session};

    fn session() -> Session {
        Session {
            http_port: 18080,
            confirmed_open: 10,
            failed_rounds: 0,
        }
    }

    #[test]
    fn either_target_is_sufficient_and_the_second_is_only_a_fallback() {
        let mut count = 0;
        let outcome = probe_targets(|request| {
            count += 1;
            if count == 1 {
                assert!(request.starts_with(b"CONNECT connectivitycheck.gstatic.com:443 "));
                Some(false)
            } else {
                assert!(request.starts_with(b"CONNECT cp.cloudflare.com:443 "));
                Some(true)
            }
        });
        assert_eq!(outcome, Some(Round::Healthy));
        assert_eq!(count, 2);
        let first = probe_targets(|_| {
            count += 1;
            Some(true)
        });
        assert_eq!(first, Some(Round::Healthy));
        assert_eq!(count, 3);
    }

    #[test]
    fn cancelled_check_never_counts_as_a_failed_round() {
        let mut attempted = false;
        let outcome = probe_targets(|_| {
            if attempted {
                return None;
            }
            attempted = true;
            Some(false)
        });
        assert_eq!(outcome, None);
    }

    #[test]
    fn only_consecutive_failed_rounds_trigger_recovery() {
        let mut watch = session();
        let failed = probe_targets(|_| Some(false)).unwrap();
        assert_eq!(failed, Round::BothTargetsFailed);
        assert!(!watch.needs_recovery(failed, 10));
        assert!(!watch.needs_recovery(failed, 10));
        assert!(!watch.needs_recovery(Round::Healthy, 10));
        assert!(!watch.needs_recovery(failed, 10));
        assert!(!watch.needs_recovery(failed, 10));
        assert!(watch.needs_recovery(failed, 10));
    }

    #[test]
    fn fresh_mux_opens_clear_failures_but_old_opens_do_not_mask_an_outage() {
        let mut watch = session();
        let failed = Round::BothTargetsFailed;
        assert!(!watch.needs_recovery(failed, 10));
        assert!(!watch.needs_recovery(failed, 10));
        assert!(!watch.needs_recovery(failed, 11));
        assert!(!watch.needs_recovery(failed, 11));
        assert!(!watch.needs_recovery(failed, 11));
        assert!(watch.needs_recovery(failed, 11));
    }

    #[test]
    fn confirmed_local_failure_does_not_wait_for_remote_rounds() {
        assert!(session().needs_recovery(Round::ClientExited, 11));
        assert!(session().needs_recovery(Round::ListenerDown, 10));
        assert!(!session().needs_recovery(Round::ListenerDown, 11));
    }
}
