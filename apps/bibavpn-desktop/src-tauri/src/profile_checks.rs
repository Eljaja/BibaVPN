//! Sequential profile checks. Never publishes a VPN handle or changes saved configuration.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::{distributions::Alphanumeric, Rng};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::config::{SavedConfig, TunnelProfile};
use crate::{block_on_rt, config_io_guard, lock_inner, AppState};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileCheckResult {
    profile_id: String,
    status: &'static str,
    error_code: Option<&'static str>,
    elapsed_ms: Option<u64>,
    // Compare the complete saved profile, including credentials, without exposing them to events.
    #[serde(skip)]
    source: Vec<u8>,
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileChecks {
    revision: u64,
    running: bool,
    cancelling: bool,
    cancelled: bool,
    #[serde(skip)]
    cancel: Option<watch::Sender<bool>>,
    completed: usize,
    total: usize,
    results: Vec<ProfileCheckResult>,
}

static CHECKS: Mutex<ProfileChecks> = Mutex::new(ProfileChecks {
    revision: 0,
    running: false,
    cancelling: false,
    cancelled: false,
    cancel: None,
    completed: 0,
    total: 0,
    results: Vec::new(),
});

fn checks() -> std::sync::MutexGuard<'static, ProfileChecks> {
    CHECKS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Call under CONFIG_IO, before any config mutation; check startup takes the same lock.
pub(crate) fn ensure_idle() -> Result<(), String> {
    crate::peer_swap::ensure_idle()?;
    if checks().running {
        Err("profile_checks_running".into())
    } else {
        Ok(())
    }
}

fn profile_source(profile: &TunnelProfile) -> Vec<u8> {
    // TunnelProfile contains only serializable values; serialization cannot fail.
    serde_json::to_vec(profile).expect("serialize saved profile")
}

pub(crate) fn snapshot(cfg: &SavedConfig) -> ProfileChecks {
    let mut status = checks();
    if !status.running {
        let before = status.results.len();
        status.results.retain(|result| {
            cfg.profiles.iter().any(|profile| {
                profile.id == result.profile_id && profile_source(profile) == result.source
            })
        });
        if before != status.results.len() {
            status.completed = status.results.iter().filter(|r| matches!(r.status, "passed" | "failed")).count();
            status.total = status.results.len();
            status.revision += 1;
        }
    }
    status.clone()
}

fn publish(app: &AppHandle, update: impl FnOnce(&mut ProfileChecks)) {
    let snapshot = {
        let mut status = checks();
        update(&mut status);
        status.revision += 1;
        status.clone()
    };
    let _ = app.emit("profile-checks", snapshot);
}

pub(crate) fn cancel(app: &AppHandle) -> ProfileChecks {
    publish(app, |status| {
        if status.running {
            status.cancelling = true;
            if let Some(cancel) = &status.cancel {
                let _ = cancel.send(true);
            }
        }
    });
    checks().clone()
}

struct RunGuard(AppHandle);

impl Drop for RunGuard {
    fn drop(&mut self) {
        publish(&self.0, |status| {
            status.running = false;
            status.cancelled = status.cancelling;
            status.cancelling = false;
            status.cancel = None;
            for result in &mut status.results {
                if result.status == "checking" || result.status == "pending" {
                    result.status = if status.cancelled { "cancelled" } else { "failed" };
                    result.error_code = if status.cancelled { None } else { Some("interrupted") };
                }
            }
            status.completed = status.results.iter().filter(|r| matches!(r.status, "passed" | "failed")).count();
        });
    }
}

pub(crate) fn start(state: AppState, app: AppHandle) -> Result<ProfileChecks, String> {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (profiles, initial) = {
        let _io = config_io_guard();
        ensure_idle()?;
        let profiles = lock_inner(&state.inner).cfg.profiles.clone();
        let mut status = checks();
        status.running = true;
        status.cancelling = false;
        status.cancelled = false;
        status.cancel = Some(cancel_tx);
        status.completed = 0;
        status.total = profiles.len();
        status.results = profiles.iter().map(|profile| ProfileCheckResult {
            profile_id: profile.id.clone(),
            status: "pending",
            error_code: None,
            elapsed_ms: None,
            source: profile_source(profile),
        }).collect();
        status.revision += 1;
        (profiles, status.clone())
    };
    let _ = app.emit("profile-checks", &initial);
    // A dedicated worker outlives tab changes and does not occupy the IPC blocking pool.
    let guard = RunGuard(app.clone());
    let worker = std::thread::Builder::new().name("profile-checks".into()).spawn(move || {
        let _guard = guard;
        #[cfg(target_os = "android")]
        let protection = crate::android_vpn::install_profile_check_protection(&app);
        for (index, profile) in profiles.iter().enumerate() {
            if *cancel_rx.borrow() { break; }
            publish(&app, |status| status.results[index].status = "checking");
            let started = Instant::now();
            #[cfg(target_os = "android")]
            let outcome = match &protection {
                Ok(()) => check_profile(&state, profile, cancel_rx.clone()),
                Err(_) => Err("local"),
            };
            #[cfg(not(target_os = "android"))]
            let outcome = check_profile(&state, profile, cancel_rx.clone());
            publish(&app, |status| {
                let result = &mut status.results[index];
                result.status = match outcome {
                    Ok(()) => "passed",
                    Err("cancelled") => "cancelled",
                    Err(_) => "failed",
                };
                result.error_code = outcome.err().filter(|code| *code != "cancelled");
                result.elapsed_ms = Some(started.elapsed().as_millis().min(u64::MAX as u128) as u64);
                status.completed = index + usize::from(outcome != Err("cancelled"));
            });
            if *cancel_rx.borrow() { break; }
        }
    });
    worker.map_err(|_| "profile_checks_start_failed".to_string())?;
    Ok(initial)
}

struct ProbeClient {
    shutdown: watch::Sender<bool>,
    join: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Drop for ProbeClient {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.join.abort();
    }
}

impl ProbeClient {
    async fn stop(&mut self) {
        let _ = self.shutdown.send(true);
        if tokio::time::timeout(Duration::from_secs(3), &mut self.join).await.is_err() {
            self.join.abort();
            let _ = (&mut self.join).await;
        }
    }
}

fn check_profile(state: &AppState, profile: &TunnelProfile, mut cancel: watch::Receiver<bool>) -> Result<(), &'static str> {
    if *cancel.borrow() { return Err("cancelled"); }
    let json = profile.start_config_json().map_err(|_| "config")?;
    let mut opts = bibavpn::start_json_config::local_client_options_from_json_str_for_probe(&json)
        .map_err(|_| "config")?;
    if *cancel.borrow() { return Err("cancelled"); }
    // A fresh random loopback port avoids both the active VPN's listener and saved bind settings.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").map_err(|_| "local")?;
    let address = reservation.local_addr().map_err(|_| "local")?;
    let user = random_credential();
    let password = random_credential();
    opts.socks_bind = address.to_string();
    opts.socks_auth = Some((user.clone(), password.clone()));
    opts.http_proxy_bind = None;
    drop(reservation);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let mut client = ProbeClient {
        shutdown,
        join: state.rt.spawn(bibavpn::local_client::run_local_client_probe(opts, shutdown_rx, Some(ready_tx))),
    };
    let deadline = Instant::now() + Duration::from_secs(18);
    let ready = loop {
        if *cancel.borrow() { break Err("cancelled"); }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { break Err("timeout"); }
        match ready_rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(()) => break Ok(()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break Err("tunnel"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    let outcome = ready.and_then(|()| block_on_rt(&state.rt, async move {
        tokio::select! {
            biased;
            _ = cancel.wait_for(|stop| *stop) => Err("cancelled"),
            result = async {
                // Require an actual origin response. A successful SOCKS CONNECT is insufficient.
                for host in ["connectivitycheck.gstatic.com", "cp.cloudflare.com"] {
                    if matches!(tokio::time::timeout(Duration::from_secs(6),
                        probe_http(address, &user, &password, host)).await, Ok(Ok(()))) {
                        return Ok(());
                    }
                }
                Err("response")
            } => result,
        }
    }));
    block_on_rt(&state.rt, async move { client.stop().await });
    outcome
}

fn random_credential() -> String {
    rand::thread_rng().sample_iter(&Alphanumeric).take(32).map(char::from).collect()
}

async fn probe_http(address: std::net::SocketAddr, user: &str, password: &str, host: &str) -> anyhow::Result<()> {
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 2]).await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    anyhow::ensure!(reply == [5, 2], "probe SOCKS method");
    let mut auth = Vec::with_capacity(3 + user.len() + password.len());
    auth.extend_from_slice(&[1, user.len() as u8]);
    auth.extend_from_slice(user.as_bytes());
    auth.push(password.len() as u8);
    auth.extend_from_slice(password.as_bytes());
    stream.write_all(&auth).await?;
    stream.read_exact(&mut reply).await?;
    anyhow::ensure!(reply == [1, 0], "probe SOCKS authentication");
    let mut connect = Vec::with_capacity(7 + host.len());
    connect.extend_from_slice(&[5, 1, 0, 3, host.len() as u8]);
    connect.extend_from_slice(host.as_bytes());
    connect.extend_from_slice(&80u16.to_be_bytes());
    stream.write_all(&connect).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    anyhow::ensure!(header[0..3] == [5, 0, 0], "probe SOCKS CONNECT");
    let address_len = match header[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await? as usize,
        _ => anyhow::bail!("probe SOCKS address"),
    };
    let mut bound = [0; 257];
    stream.read_exact(&mut bound[..address_len + 2]).await?;
    let request = format!("GET /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = [0; 8192];
    let mut used = 0;
    loop {
        anyhow::ensure!(used < response.len(), "probe response headers too large");
        let count = stream.read(&mut response[used..]).await?;
        anyhow::ensure!(count > 0, "probe response incomplete");
        used += count;
        if response[..used].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let line_end = response[..used].windows(2).position(|bytes| bytes == b"\r\n")
                .ok_or_else(|| anyhow::anyhow!("probe HTTP status"))?;
            let line = std::str::from_utf8(&response[..line_end])?;
            let mut parts = line.split_whitespace();
            anyhow::ensure!(matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
                && parts.next() == Some("204"), "probe origin did not return HTTP 204");
            return Ok(());
        }
    }
}
