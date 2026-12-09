//! Shared SOCKS5 / HTTP CONNECT front-end for desktop binary and Android JNI.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use anyhow::Context;
use futures_util::{stream::FuturesUnordered, SinkExt, StreamExt};
use rand::rngs::OsRng;
use rand::Rng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout, Duration};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, error, info, warn};

use crate::accept::classify_accept_error;
use crate::transport_capabilities::log_client_transport_caps;

use crate::activity::ActivityTracker;
use crate::client_tls_stream::ClientTlsStream;
use crate::crypto_layer::{self, SessionCrypto};
use crate::decoy_traffic::{run_decoy_gets_loop, run_one_decoy_get, DecoyConfig};
use crate::desync;
use crate::frame::{AdaptivePadState, PadMode, DEFAULT_MAX_WS_BINARY};
use crate::http_connect;
use crate::protocol::{
    decode_v3_open_err, encode_v3_auth, encode_v3_mux_open, encode_v3_open_with_flags,
    is_v3_open_ok, OPEN_FLAG_STATUS,
};
use crate::retry::{sleep_outbound_backoff, OUTBOUND_CONNECT_ATTEMPTS};
use crate::stealth::{
    build_websocket_request, default_user_agent_for_profile, WsHandshakeParams,
    DEFAULT_ACCEPT_LANGUAGE,
};
use crate::stealth_v12::{DecoyMode, DesyncMode, StealthProfile, TcpFooling};
use crate::tcp_mux::{
    self, MuxClientConfig, MuxOpenStreamDropped, TcpMuxClientSlot, TcpMuxSessionPool,
};
use crate::tls_util::{client_tls_config, ClientTlsParams, TlsClientProfile, TlsStack};
use crate::udp_mux::{spawn_udp_mux_driver, UdpMuxConfig, UdpMuxHandle};
use crate::ws_bridge::{self, TunnelEnd, WsBridgePrefetch};
use crate::ServerWsOutTiming;
use crate::{
    read_padded_frame_into, socks5, socks5::SocksCommand, write_padded_frame_with_mode_state,
};
use bytes::Bytes;

/// SOCKS UDP: limit concurrent in-flight mux requests per datagram worker pool.
const SOCKS_UDP_WORKERS: usize = 256;


async fn wait_for_mux_connect(
    session: &SessionGuard,
    slot: &TcpMuxSlot,
    shutdown: &mut watch::Receiver<bool>,
) -> anyhow::Result<Option<tokio::sync::OwnedMutexGuard<()>>> {
    let serial = session.mux_connect_serial.clone().lock_owned();
    tokio::pin!(serial);
    loop {
        // Register before observing the slot: publication between check and wait
        // must wake this caller even while secondary handshakes own the lock.
        let ready = session.mux_ready.notified();
        tokio::pin!(ready);
        ready.as_mut().enable();
        if *shutdown.borrow() {
            anyhow::bail!("tcp mux: session stopped");
        }
        if tcp_mux_slot_has_sessions(slot).await {
            return Ok(None);
        }
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("tcp mux: session stopped"),
            _ = &mut ready => {},
            serial = &mut serial => return Ok(Some(serial)),
        }
    }
}

async fn tcp_mux_slot_has_sessions(slot: &TcpMuxSlot) -> bool {
    let g = slot.lock().await;
    match g.as_ref() {
        Some(pool) => !pool.sessions.lock().await.is_empty(),
        None => false,
    }
}

/// After the shared mux WSS dies, reopen quickly without the full outbound backoff ladder.
const TCP_MUX_SLOT_RETRIES: u32 = 8;
/// Fail fast when bringing the tunnel up at VPN connect; per-stream reopen keeps the full ladder.
const STARTUP_MUX_CONNECT_ATTEMPTS: u32 = 4;
const OPEN_STATUS_WAIT: Duration = Duration::from_millis(350);

async fn sleep_mux_slot_retry(attempt: u32) {
    let ms = (50u64 * (attempt as u64 + 1)).min(800);
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

fn tcp_mux_writer_gone(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<crate::tcp_mux::MuxWriterStopped>()
            .is_some()
    }) || format!("{e:#}").contains("tcp mux writer stopped")
}

type TcpMuxSlot = TcpMuxClientSlot;

mod peer_swap;
pub(crate) use peer_swap::swap_active_mesh_peer;

/// Tracks per-session background tasks; abort on VPN shutdown so mux WSS/ping loops stop.
#[derive(Clone)]
struct SessionGuard {
    shutdown: watch::Receiver<bool>,
    tasks: Arc<StdMutex<Vec<JoinHandle<()>>>>,
    stopped: Arc<AtomicBool>,
    mux_connect_serial: Arc<Mutex<()>>,
    mux_ready: Arc<tokio::sync::Notify>,
}

fn abort_session_tasks_sync(session: &SessionGuard) {
    let mut handles = session.tasks.lock().unwrap_or_else(|e| e.into_inner());
    session.stopped.store(true, Ordering::SeqCst);
    for h in handles.drain(..) {
        h.abort();
    }
}

/// Non-cloned owner: aborts tracked tasks on drop so HTTP accept and mux loops stop
/// when `run_local_client` exits for any reason (not only clean shutdown).
struct SessionGuardOwner {
    inner: SessionGuard,
}

impl SessionGuardOwner {
    fn new(shutdown: watch::Receiver<bool>) -> (Self, SessionGuard) {
        let inner = SessionGuard::new(shutdown);
        let guard = inner.clone();
        (Self { inner }, guard)
    }
}

impl Drop for SessionGuardOwner {
    fn drop(&mut self) {
        abort_session_tasks_sync(&self.inner);
    }
}

impl SessionGuard {
    fn new(shutdown: watch::Receiver<bool>) -> Self {
        Self {
            shutdown,
            tasks: Arc::new(StdMutex::new(Vec::new())),
            stopped: Arc::new(AtomicBool::new(false)),
            mux_connect_serial: Arc::new(Mutex::new(())),
            mux_ready: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown.clone()
    }

    fn push_task(&self, handle: JoinHandle<()>) {
        if let Ok(mut g) = self.tasks.lock() {
            g.retain(|task| !task.is_finished());
            if self.stopped.load(Ordering::SeqCst) {
                handle.abort();
            } else {
                g.push(handle);
            }
        }
    }

    fn with_tasks<R>(&self, f: impl FnOnce(&mut Vec<JoinHandle<()>>) -> R) -> R {
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|task| !task.is_finished());
        let start = g.len();
        let result = f(&mut g);
        if self.stopped.load(Ordering::SeqCst) {
            for task in g.drain(start..) {
                task.abort();
            }
        }
        result
    }

    async fn abort_all(&self) {
        let handles = {
            let mut handles = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            self.stopped.store(true, Ordering::SeqCst);
            std::mem::take(&mut *handles)
        };
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            let _ = handle.await;
        }
    }
}

/// Per-connection accept errors must never take down `run_local_client`.
#[cfg(test)]
fn local_accept_error_is_transient(e: &std::io::Error) -> bool {
    let _ = classify_accept_error(e);
    true
}

async fn log_local_accept_error(
    e: std::io::Error,
    label: &str,
    log: &crate::log_ratelimit::LogEvery,
) {
    let recovery = classify_accept_error(&e);
    let backoff = recovery.backoff();
    if log.should_emit() {
        warn!(
            target: "bibavpn_client",
            listener = label,
            error_kind = ?e.kind(),
            errno = e.raw_os_error().unwrap_or(0),
            resource_exhaustion = recovery.is_exhaustion(),
            backoff_ms = backoff.map(|d| d.as_millis() as u64).unwrap_or(0),
            "accept failed, still serving: {e:#}"
        );
    }
    if let Some(d) = backoff {
        tokio::time::sleep(d).await;
    }
}

async fn tcp_mux_open_stream_with_retry(
    mut local: TcpStream,
    host: String,
    port: u16,
    tcp_uplink_prefix: Vec<u8>,
    cfg: Arc<ClientCfg>,
    tcp_mux_slot: TcpMuxSlot,
    session: &SessionGuard,
) -> anyhow::Result<()> {
    for attempt in 0..TCP_MUX_SLOT_RETRIES {
        if tcp_mux_slot.lock().await.is_none() {
            connect_tcp_mux_handle(&cfg, &tcp_mux_slot, session).await?;
        }
        let h = {
            let slot = tcp_mux_slot.lock().await;
            let Some(pool) = slot.as_ref() else {
                drop(slot);
                continue;
            };
            pool.pick().await
        };
        let Some(h) = h else {
            tcp_mux::prune_stopped_mux_sessions(&tcp_mux_slot).await;
            sleep_mux_slot_retry(attempt).await;
            continue;
        };
        match h
            .open_stream(local, host.clone(), port, tcp_uplink_prefix.clone())
            .await
        {
            Ok(()) => return Ok(()),
            Err(MuxOpenStreamDropped { local: l, err }) => {
                if cfg.reality_target.is_none() && err.is::<tcp_mux::MuxSessionFull>() {
                    // Admission failed before OPEN or local payload consumption. Keep
                    // the full mux alive and use the existing authenticated v3 path.
                    static CAPACITY_LOG: crate::log_ratelimit::LogEvery =
                        crate::log_ratelimit::LogEvery::new(4, 64);
                    if CAPACITY_LOG.should_emit() {
                        info!(target: "bibavpn_client", "mux full; opening a dedicated encrypted tunnel");
                    }
                    return tunnel_to_biba(l, host, port, cfg, tcp_uplink_prefix).await;
                }
                if tcp_mux_writer_gone(&err) {
                    tcp_mux::prune_stopped_mux_sessions(&tcp_mux_slot).await;
                    local = l;
                    if attempt + 1 >= TCP_MUX_SLOT_RETRIES {
                        return Err(err);
                    }
                    sleep_mux_slot_retry(attempt).await;
                } else {
                    return Err(err);
                }
            }
        }
    }
    Err(anyhow::anyhow!("tcp mux: open stream retries exhausted"))
}

/// User-facing options (CLI, JSON over JNI, etc.).
#[derive(Clone, Debug)]
pub struct LocalClientOptions {
    pub yb_mesh_endpoint: Option<String>,
    /// Empty selects the bootstrap pool; otherwise connect through this peer alone.
    pub yb_mesh_peer: String,
    pub server_host: String,
    pub server_port: u16,
    pub sni: String,
    pub token: String,
    pub socks_bind: String,
    /// When set, SOCKS5 listener requires RFC 1929 username/password (no no-auth).
    pub socks_auth: Option<(String, String)>,
    pub http_proxy_bind: Option<String>,
    /// Passed through for decoy GETs and logging.
    pub insecure_tls: bool,
    pub max_pad: u8,
    pub junk_frames: u32,
    pub early_ws_frames: u8,
    pub psk: Option<String>,
    pub decoy_max: u8,
    pub ws_host: Option<String>,
    pub ws_origin: Option<String>,
    pub ws_user_agent: Option<String>,
    pub ws_accept_language: Option<String>,
    pub ws_extra_headers: Arc<Vec<(String, String)>>,
    pub max_ws_binary: usize,
    pub ws_ping_secs: u64,
    /// Vary WS ping interval ± this percent (0–50).
    pub ws_ping_jitter_percent: u8,
    /// Random 0..=N ms before each outbound WS binary (TCP tunnel + UDP mux client path).
    pub ws_binary_send_jitter_ms: u8,
    /// If both non-zero and `min <= max`, delay each outbound WS binary by a random ms in this range.
    pub ws_jitter_min_ms: u8,
    pub ws_jitter_max_ms: u8,
    /// Padding cap for UDP mux only (default: same as `max_pad`).
    pub udp_max_pad: Option<u8>,
    /// MTU cap for UDP mux only (default: same as `max_ws_binary`).
    pub udp_max_ws_binary: Option<usize>,
    /// Max seconds to wait for a UDP mux reply per SOCKS datagram (`0` = unlimited).
    pub udp_mux_reply_timeout_secs: u64,
    /// `biba` / uTLS-style rustls hints (cipher order + ALPN). Also set from `biba://` invite.
    pub tls_profile: TlsClientProfile,
    /// PEM bytes (`CERTIFICATE` blocks). Leaf must match one DER exactly; mutually exclusive with `insecure_tls`.
    pub pinned_certs_pem: Option<Vec<u8>>,
    /// WebSocket HTTP path; token is sent in AUTH frame, not in URL (default `/ws`).
    pub ws_path: String,
    /// Multiplex SOCKS TCP over one WSS (default true). Set false for legacy per-connection tunnels.
    pub use_tcp_mux: bool,
    pub pad_mode: PadMode,
    /// Idle dummy WSS binary interval (0 = off).
    pub dummy_interval_secs: u64,
    /// Parallel decoy HTTPS GETs to the same server (camouflage).
    pub decoy_gets: bool,
    pub decoy_gets_interval_secs: u64,
    pub decoy_gets_paths: Vec<String>,
    /// Wire protocol: only `3` (opaque PSK hello + sealed control; requires PSK).
    pub proto: u8,
    /// Domain label for v3 PSK KDF; empty = use `sni`.
    pub proto_domain: String,
    /// REALITY: front domain / SNI (e.g. vk.com).
    pub reality_target: Option<String>,
    /// REALITY: server's public key (32 bytes).
    pub reality_public_key: Option<[u8; 32]>,
    /// REALITY: short ID (8 bytes).
    pub reality_short_id: Option<[u8; 8]>,
    /// Richer decoy HTTP (see `decoy_traffic`).
    pub decoy_mode: DecoyMode,
    /// Raw-socket desync modes: mostly logged until a platform hook exists.
    pub desync_mode: DesyncMode,
    pub tcp_fooling: TcpFooling,
    /// Log-only: TLS record fragmentation is not implemented for rustls.
    pub tls_fragment: bool,
    /// Parallel full mux sessions to the same server (least-loaded session for new SOCKS streams); 1–4.
    pub ws_parallel: u8,
    pub mux_window_mib: tcp_mux::MuxWindow,
    /// After this many seconds without main decoy activity, emit an extra browser-style decoy (0 = off).
    pub idle_decoy_secs: u64,
    /// When set (e.g. from CLI), overrides individual knob defaults for stealth presets.
    pub stealth_profile: Option<StealthProfile>,
    /// `rustls` (default) or `boring` (BoringSSL; build with `boring-tls` feature).
    pub tls_stack: TlsStack,
}

#[derive(Clone)]
struct ClientCfg {
    route: crate::yb_mesh::ServerRoute,
    /// Temporary connectivity checks must never use process-global bypass routes.
    force_tunnel: bool,
    server_host: String,
    server_port: u16,
    sni: String,
    token: String,
    insecure_tls: bool,
    tls: Arc<rustls::ClientConfig>,
    max_pad: u8,
    junk_frames: u32,
    early_ws_frames: u8,
    psk: Option<String>,
    decoy_max: u8,
    ws_host: Option<String>,
    ws_origin: Option<String>,
    ws_user_agent: Option<String>,
    ws_accept_language: Option<String>,
    ws_extra_headers: Arc<Vec<(String, String)>>,
    max_ws_binary: usize,
    ws_ping_secs: u64,
    ws_ping_jitter_percent: u8,
    ws_binary_send_jitter_ms: u8,
    ws_jitter_min_ms: u8,
    ws_jitter_max_ms: u8,
    udp_mux_max_pad: u8,
    udp_mux_max_ws_binary: usize,
    udp_mux_reply_timeout_secs: u64,
    tls_profile: TlsClientProfile,
    ws_path: String,
    use_tcp_mux: bool,
    pad_mode: PadMode,
    dummy_interval_secs: u64,
    decoy_gets: bool,
    decoy_gets_interval_secs: u64,
    decoy_gets_paths: Vec<String>,
    proto: u8,
    proto_domain: String,
    reality_target: Option<String>,
    reality_public_key: Option<[u8; 32]>,
    reality_short_id: Option<[u8; 8]>,
    decoy_mode: DecoyMode,
    desync_mode: DesyncMode,
    tcp_fooling: TcpFooling,
    tls_fragment: bool,
    ws_parallel: u8,
    mux_window_mib: tcp_mux::MuxWindow,
    idle_decoy_secs: u64,
    /// Mux read/write activity for `idle_decoy_secs` (only set when that feature is on).
    activity: Option<Arc<ActivityTracker>>,
    socks_auth: Option<(String, String)>,
    /// Operator-configured SOCKS listener bind; the UDP ASSOCIATE relay reuses its interface.
    socks_bind: String,
    tls_stack: TlsStack,
    /// Used to reject Boring + pin until that combination is supported.
    pinned_certs_pem: Option<Vec<u8>>,
}

impl ClientCfg {
    fn udp_mux_config(&self) -> UdpMuxConfig {
        UdpMuxConfig {
            route: self.route.clone(),
            server_host: self.server_host.clone(),
            server_port: self.server_port,
            sni: self.sni.clone(),
            token: self.token.clone(),
            tls: self.tls.clone(),
            max_pad: self.udp_mux_max_pad,
            junk_frames: self.junk_frames,
            early_ws_frames: self.early_ws_frames,
            psk: self.psk.clone(),
            decoy_max: self.decoy_max,
            ws_host: self.ws_host.clone(),
            ws_origin: self.ws_origin.clone(),
            ws_user_agent: self.ws_user_agent.clone(),
            ws_accept_language: self.ws_accept_language.clone(),
            ws_extra_headers: self.ws_extra_headers.clone(),
            max_ws_binary: self.udp_mux_max_ws_binary,
            ws_ping_secs: self.ws_ping_secs,
            ws_ping_jitter_percent: self.ws_ping_jitter_percent,
            ws_binary_send_jitter_ms: self.ws_binary_send_jitter_ms,
            ws_jitter_min_ms: self.ws_jitter_min_ms,
            ws_jitter_max_ms: self.ws_jitter_max_ms,
            tls_profile: self.tls_profile,
            ws_path: self.ws_path.clone(),
            pad_mode: self.pad_mode,
            proto: self.proto,
            proto_domain: self.proto_domain.clone(),
            reality_public_key: self.reality_public_key,
            reality_short_id: self.reality_short_id,
        }
    }
}

fn effective_proto_domain(cfg: &ClientCfg) -> String {
    let t = cfg.proto_domain.trim();
    if t.is_empty() {
        "default".to_string()
    } else {
        t.to_string()
    }
}

pub fn normalize_ws_path(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        return "/ws".to_string();
    }
    if t.starts_with('/') {
        t.to_string()
    } else {
        format!("/{t}")
    }
}

/// REALITY handshake: client hello (public key + short ID), server hello, then
/// the mandatory AUTH frame proving knowledge of `cfg.token`.
async fn reality_client_handshake<S>(
    ws: &mut WebSocketStream<S>,
    cfg: &ClientCfg,
) -> anyhow::Result<([u8; 32], [u8; 8])>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let server_expected_pubkey = cfg
        .reality_public_key
        .ok_or_else(|| anyhow::anyhow!("REALITY: no server public key configured"))?;

    let short_id = cfg
        .reality_short_id
        .unwrap_or_else(rand::random::<[u8; 8]>);

    let session_key = crate::reality::reality_client_exchange_verify(
        ws,
        &server_expected_pubkey,
        &short_id,
        &cfg.token,
    )
    .await?;

    info!("REALITY handshake complete, session key derived, server verified, AUTH sent");

    Ok((session_key, short_id))
}

type SharedCrypto = Arc<SessionCrypto>;

type ClientWs = WebSocketStream<ClientTlsStream>;

async fn upgrade_client_tls(cfg: &ClientCfg, tcp: crate::yb_mesh::ServerStream) -> anyhow::Result<ClientTlsStream> {
    if let crate::yb_mesh::ServerStream::Direct(ref stream) = tcp {
        let _ = stream.set_nodelay(true);
        desync::after_tcp_connect(stream, cfg.desync_mode, cfg.tcp_fooling).await?;
    }
    desync::note_tls_fragment_requested(cfg.tls_fragment);

    match cfg.tls_stack {
        TlsStack::Rustls => {
            let domain = ServerName::try_from(cfg.sni.clone())?;
            let connector = tokio_rustls::TlsConnector::from(cfg.tls.clone());
            let pinned = cfg.pinned_certs_pem.is_some();
            let t = connector.connect(domain, tcp).await.map_err(|e| {
                if pinned {
                    anyhow::anyhow!(
                        "tls (rustls): pinned leaf certificate mismatch or handshake failed: {e}"
                    )
                } else {
                    anyhow::anyhow!("tls (rustls): {e}")
                }
            })?;
            Ok(ClientTlsStream::Rustls(t))
        }
        TlsStack::Boring => {
            #[cfg(feature = "boring-tls")]
            {
                let params = crate::tls_boring::BoringTlsParams {
                    insecure: cfg.insecure_tls,
                    pinned_certs_pem: cfg.pinned_certs_pem.clone(),
                    tls_fragment: cfg.tls_fragment,
                };
                let t = crate::tls_boring::upgrade_tcp_boring(tcp, &cfg.sni, &params)
                    .await
                    .context("tls (boring)")?;
                Ok(ClientTlsStream::Boring(t))
            }
            #[cfg(not(feature = "boring-tls"))]
            {
                Err(anyhow::anyhow!(
                    "Boring stack not compiled: build with `cargo build -p bibavpn --features boring-tls`"
                ))
            }
        }
    }
}

/// TCP + TLS + WebSocket upgrade (no v3 / REALITY application frames).
async fn dial_outer_wss(cfg: &ClientCfg, log_context: &str) -> anyhow::Result<ClientWs> {
    let path = cfg.ws_path.clone();
    let tcp =
        cfg.route.connect(&cfg.server_host, cfg.server_port)
            .await
            .with_context(|| format!("connect server {}:{}", cfg.server_host, cfg.server_port))?;
    let tls = upgrade_client_tls(cfg, tcp).await?;

    let ws_host = cfg.ws_host.as_deref().or(if cfg.reality_target.is_some() {
        Some(cfg.sni.as_str())
    } else {
        None
    });
    let ws_origin = cfg.ws_origin.as_deref();
    let ws_ua = cfg.ws_user_agent.as_deref();
    let ws_al = cfg.ws_accept_language.as_deref();
    let extra = cfg.ws_extra_headers.as_ref().clone();
    let req = build_websocket_request(WsHandshakeParams {
        host_for_tcp: &cfg.server_host,
        port: cfg.server_port,
        path: &path,
        sni: &cfg.sni,
        host_header: ws_host,
        origin: ws_origin,
        user_agent: ws_ua,
        accept_language: ws_al,
        extra_headers: &extra,
        tls_profile: cfg.tls_profile,
    });

    let (ws, _) = tokio_tungstenite::client_async(req, tls)
        .await
        .map_err(|e| anyhow::anyhow!(e))
        .context("websocket")?;

    info!(
        target: "bibavpn_client",
        server = %cfg.server_host,
        port = cfg.server_port,
        sni = %cfg.sni,
        path = %path,
        context = log_context,
        "outer WSS up"
    );
    Ok(ws)
}

/// One attempt: TCP + TLS + WS + noise + v3 hello + sealed AUTH.
async fn one_try_wss_session(cfg: &ClientCfg) -> anyhow::Result<(ClientWs, SharedCrypto)> {
    anyhow::ensure!(
        cfg.proto == 3,
        "only Biba protocol v3 is supported (use --proto 3)"
    );
    anyhow::ensure!(cfg.psk.is_some(), "Biba v3 requires --psk (or invite psk)");

    let mut ws = dial_outer_wss(cfg, "v3 tunnel").await?;

    info!(
        target: "bibavpn_client",
        proto = cfg.proto,
        "WSS handshake OK, sending noise + auth / v3 hello"
    );

    send_noise_binaries(&mut ws, u32::from(cfg.early_ws_frames), cfg.max_ws_binary).await?;
    send_noise_binaries(&mut ws, cfg.junk_frames, cfg.max_ws_binary)
        .await
        .context("junk frames")?;

    let secret = cfg.psk.as_ref().expect("psk checked");
    let dom = effective_proto_domain(cfg);
    let (c_rand, hello) = crypto_layer::build_hello_v3();
    ws.send(Message::Binary(Bytes::from(hello)))
        .await
        .context("send v3 HELLO")?;
    loop {
        let m = ws.next().await.context("eof before ACK")??;
        match m {
            Message::Binary(b) => {
                let s_rand = crypto_layer::parse_ack(secret, dom.as_str(), b.as_ref(), &c_rand)?;
                let crypto = Arc::new(SessionCrypto::new(
                    secret,
                    dom.as_str(),
                    &c_rand,
                    &s_rand,
                    cfg.decoy_max,
                ));
                let mut pad_st = AdaptivePadState::default();
                let auth_inner = encode_v3_auth(&cfg.token).context("encode v3 AUTH")?;
                let mut wire = Vec::new();
                write_padded_frame_with_mode_state(
                    &mut wire,
                    &auth_inner,
                    cfg.max_pad,
                    cfg.pad_mode,
                    Some(&mut pad_st),
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let blob = crypto
                    .seal_client_to_server(&wire)
                    .context("seal v3 AUTH")?;
                ws.send(Message::Binary(Bytes::from(blob)))
                    .await
                    .context("send v3 AUTH")?;
                return Ok((ws, crypto));
            }
            Message::Pong(_) => continue,
            Message::Ping(p) => {
                ws.send(Message::Pong(p)).await.context("pong")?;
            }
            Message::Close(_) => anyhow::bail!("ws closed before ACK"),
            _ => {}
        }
    }
}

/// Result of classifying the first decrypted server frame after client `OPEN`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OpenWait {
    Ok,
    Err(String),
    Payload(Vec<u8>),
}

/// Classify unpadded inner bytes from the first post-`OPEN` server binary.
pub(crate) fn classify_open_wait_inner(inner: &[u8]) -> OpenWait {
    if is_v3_open_ok(inner) {
        OpenWait::Ok
    } else if let Ok(err) = decode_v3_open_err(inner) {
        OpenWait::Err(err)
    } else {
        OpenWait::Payload(inner.to_vec())
    }
}

async fn wait_open_status_or_payload<S>(
    ws: &mut WebSocketStream<S>,
    crypto: &SharedCrypto,
) -> anyhow::Result<Vec<WsBridgePrefetch>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let m = ws.next().await.context("eof before OPEN result")??;
        match m {
            Message::Binary(b) => {
                let raw = crypto
                    .open_server_to_client(b.as_ref())
                    .context("decrypt OPEN status")?;
                let inner = read_padded_frame_into(raw).context("padded OPEN status")?;
                match classify_open_wait_inner(&inner) {
                    OpenWait::Ok => return Ok(Vec::new()),
                    OpenWait::Err(err) => anyhow::bail!("remote OPEN failed: {err}"),
                    OpenWait::Payload(payload) => {
                        return Ok(vec![WsBridgePrefetch::OpenedPayload(payload)]);
                    }
                }
            }
            Message::Ping(p) => {
                ws.send(Message::Pong(p))
                    .await
                    .context("pong during OPEN wait")?;
            }
            Message::Pong(_) => {}
            Message::Close(_) => anyhow::bail!("closed before OPEN result"),
            other => return Ok(vec![WsBridgePrefetch::Ws(other)]),
        }
    }
}

async fn open_legacy_biba_channel(
    cfg: &Arc<ClientCfg>,
    host: &str,
    port: u16,
) -> anyhow::Result<(ClientWs, SharedCrypto, Vec<WsBridgePrefetch>)> {
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..OUTBOUND_CONNECT_ATTEMPTS {
        match one_try_wss_session(cfg).await {
            Ok((mut ws, crypto)) => {
                let open = encode_v3_open_with_flags(host, port, OPEN_FLAG_STATUS)?;
                let mut wire = Vec::new();
                let mut pad_st = AdaptivePadState::default();
                write_padded_frame_with_mode_state(
                    &mut wire,
                    &open,
                    cfg.max_pad,
                    cfg.pad_mode,
                    Some(&mut pad_st),
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let blob = crypto
                    .seal_client_to_server(&wire)
                    .context("seal OPEN v3")?;
                if blob.len() > cfg.max_ws_binary {
                    anyhow::bail!("sealed OPEN exceeds --max-ws-binary");
                }
                ws.send(Message::Binary(Bytes::from(blob)))
                    .await
                    .context("send OPEN v3")?;
                let prefetched = match timeout(
                    OPEN_STATUS_WAIT,
                    wait_open_status_or_payload(&mut ws, &crypto),
                )
                .await
                {
                    Ok(res) => res?,
                    Err(_) => Vec::new(),
                };
                return Ok((ws, crypto, prefetched));
            }
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 >= OUTBOUND_CONNECT_ATTEMPTS {
                    break;
                }
                sleep_outbound_backoff(attempt).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("tunnel: connect failed")))
}

async fn ensure_tcp_mux_ready(
    cfg: &Arc<ClientCfg>,
    tcp_mux_slot: &TcpMuxSlot,
    session: &SessionGuard,
) -> anyhow::Result<()> {
    if tcp_mux_slot.lock().await.is_none() {
        connect_tcp_mux_handle(cfg, tcp_mux_slot, session).await?;
    }
    Ok(())
}

async fn connect_tcp_mux_handle(
    cfg: &Arc<ClientCfg>,
    tcp_mux_slot: &TcpMuxSlot,
    session: &SessionGuard,
) -> anyhow::Result<()> {
    connect_tcp_mux_handle_attempts(cfg, tcp_mux_slot, OUTBOUND_CONNECT_ATTEMPTS, session).await
}

async fn connect_tcp_mux_handle_attempts(
    cfg: &Arc<ClientCfg>,
    tcp_mux_slot: &TcpMuxSlot,
    max_attempts: u32,
    session: &SessionGuard,
) -> anyhow::Result<()> {
    let mut shutdown = session.shutdown_rx();
    let Some(serial) = wait_for_mux_connect(session, tcp_mux_slot, &mut shutdown).await? else {
        return Ok(());
    };
    if tcp_mux_slot_has_sessions(tcp_mux_slot).await {
        return Ok(());
    }
    let n = cfg.ws_parallel.clamp(1, 4) as usize;
    let mut last_err = None;
    for attempt in 0..max_attempts {
        let mut pending = FuturesUnordered::new();
        for _ in 0..n {
            let cfg = cfg.clone();
            pending.push(async move { prepare_mux_connection(&cfg).await });
        }
        match next_mux_ready(&mut pending, &mut shutdown).await {
            Ok(ready) => {
                let mut slot = tcp_mux_slot.lock().await;
                let pool = TcpMuxSessionPool::new_empty();
                publish_mux_connection(ready, cfg, tcp_mux_slot, session, &pool).await;
                let expected = pool.sessions.clone();
                let mut ended = pool.ended.subscribe();
                *slot = Some(pool);
                drop(slot);
                session.mux_ready.notify_waiters();
                // Transfer the same serialization guard to the bounded fill task.
                // No connection task has been spawned before the first success.
                let cfg = cfg.clone();
                let slot = tcp_mux_slot.clone();
                let session_task = session.clone();
                session.push_task(tokio::spawn(async move {
                    let _serial = serial;
                    loop {
                        let Some((ready, current)) = next_pool_mux_ready(
                            &mut pending,
                            &mut shutdown,
                            &mut ended,
                            &slot,
                            &expected,
                        )
                        .await
                        else {
                            break;
                        };
                        let pool = current.as_ref().expect("validated current pool");
                        publish_mux_connection(ready, &cfg, &slot, &session_task, pool).await;
                    }
                    // Dropping pending closes unfinished sockets, including stalled handshakes.
                }));
                return Ok(());
            }
            Err(error) => last_err = Some(error),
        }
        if attempt + 1 < max_attempts {
            tokio::select! {
                _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("tcp mux: session stopped"),
                _ = sleep_outbound_backoff(attempt) => {},
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("tcp mux: connect failed")))
}

/// The same bounded, completion-ordered batch serves both PSK and REALITY.
/// Caller cancellation drops the batch; after publication SessionGuard owns it.
async fn next_mux_ready<F, T>(
    pending: &mut FuturesUnordered<F>,
    shutdown: &mut watch::Receiver<bool>,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    let mut last_error = None;
    loop {
        let result = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("tcp mux: session stopped"),
            result = pending.next() => result,
        };
        match result {
            Some(Ok(ready)) => return Ok(ready),
            Some(Err(error)) => {
                debug!(target: "bibavpn_client", "TCP mux connection attempt failed: {error:#}");
                last_error = Some(error);
            }
            None => {
                return Err(last_error
                    .unwrap_or_else(|| anyhow::anyhow!("tcp mux: no pending connections")))
            }
        }
    }
}

/// Keep the generation check and publication under the same slot lock.
async fn next_pool_mux_ready<'a, F, T>(
    pending: &mut FuturesUnordered<F>,
    shutdown: &mut watch::Receiver<bool>,
    ended: &mut watch::Receiver<bool>,
    slot: &'a TcpMuxSlot,
    expected: &Arc<Mutex<Vec<(u64, tcp_mux::TcpMuxClientHandle)>>>,
) -> Option<(T, tokio::sync::MutexGuard<'a, Option<TcpMuxSessionPool>>)>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    let ready = tokio::select! {
        biased;
        _ = ended.wait_for(|stop| *stop) => return None,
        ready = next_mux_ready(pending, shutdown) => ready.ok()?,
    };
    let current = slot.lock().await;
    let pool = current.as_ref()?;
    if !Arc::ptr_eq(&pool.sessions, expected) || *shutdown.borrow() || *ended.borrow() {
        return None;
    }
    Some((ready, current))
}

async fn prepare_mux_connection(
    cfg: &ClientCfg,
) -> anyhow::Result<(ClientWs, Option<SharedCrypto>)> {
    if cfg.reality_target.is_some() {
        let mut ws = dial_outer_wss(cfg, "REALITY mux").await?;
        reality_client_handshake(&mut ws, cfg).await?;
        ws.send(Message::Binary(Bytes::from(encode_v3_mux_open())))
            .await
            .context("send MUX_OPEN v3 (REALITY)")?;
        Ok((ws, None))
    } else {
        let (mut ws, crypto) = one_try_wss_session(cfg).await?;
        let mut wire = Vec::new();
        let mut pad_st = AdaptivePadState::default();
        write_padded_frame_with_mode_state(
            &mut wire,
            &encode_v3_mux_open(),
            cfg.max_pad,
            cfg.pad_mode,
            Some(&mut pad_st),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let blob = crypto
            .seal_client_to_server(&wire)
            .context("seal MUX_OPEN v3")?;
        if blob.len() > cfg.max_ws_binary {
            anyhow::bail!("sealed MUX_OPEN exceeds --max-ws-binary");
        }
        ws.send(Message::Binary(Bytes::from(blob)))
            .await
            .context("send MUX_OPEN v3")?;
        Ok((ws, Some(crypto)))
    }
}

// Caller holds the slot lock through registration, so a fast-ending endpoint
// cannot remove itself before it has been published.
async fn publish_mux_connection(
    (ws, crypto): (ClientWs, Option<SharedCrypto>),
    cfg: &ClientCfg,
    slot: &TcpMuxSlot,
    session: &SessionGuard,
    pool: &TcpMuxSessionPool,
) {
    let mcfg = MuxClientConfig {
        mux_window_mib: cfg.mux_window_mib,
        max_pad: cfg.max_pad,
        decoy_max: cfg.decoy_max,
        max_ws_binary: cfg.max_ws_binary,
        ws_ping_secs: cfg.ws_ping_secs,
        ws_ping_jitter_percent: cfg.ws_ping_jitter_percent,
        ws_binary_send_jitter_ms: cfg.ws_binary_send_jitter_ms,
        ws_jitter_min_ms: cfg.ws_jitter_min_ms,
        ws_jitter_max_ms: cfg.ws_jitter_max_ms,
        transport_v2: crypto.is_some(),
        pad_mode: cfg.pad_mode,
        dummy_interval_secs: cfg.dummy_interval_secs,
        activity: cfg.activity.clone(),
    };
    let mut sessions = pool.sessions.lock().await;
    let (sid, handle) = session.with_tasks(|tasks| {
        tcp_mux::spawn_tcp_mux_client(ws, crypto, mcfg, slot.clone(), session.shutdown_rx(), tasks)
    });
    sessions.push((sid, handle));
    info!(target: "bibavpn_client", session_id = sid, server = %cfg.server_host,
        parallel = cfg.ws_parallel, reality = cfg.reality_target.is_some(), "TCP mux WSS ready");
}

/// Build TLS config and run SOCKS5 (+ optional HTTP CONNECT) until `shutdown` becomes `true`.
///
/// `socks_ready`: if set, `()` is sent once the remote mux WSS (when enabled) and local listeners are up.
pub async fn run_local_client(
    opts: LocalClientOptions,
    shutdown: watch::Receiver<bool>,
    socks_ready: Option<std::sync::mpsc::Sender<()>>,
) -> anyhow::Result<()> {
    run_local_client_inner(opts, shutdown, socks_ready, false, None).await
}

/// An isolated check: no split bypass, decoys, or active mesh registration.
pub async fn run_local_client_probe(
    mut opts: LocalClientOptions,
    shutdown: watch::Receiver<bool>,
    socks_ready: Option<std::sync::mpsc::Sender<()>>,
) -> anyhow::Result<()> {
    opts.decoy_gets = false;
    opts.idle_decoy_secs = 0;
    opts.http_proxy_bind = None;
    let mesh = match opts.yb_mesh_endpoint.as_deref() {
        Some(endpoint) => {
            let endpoint = crate::yb_mesh::parse_endpoint(endpoint)?;
            let node = Arc::new(crate::yb_mesh::MeshNode::start(
                crate::yb_mesh::connection_peers(&opts.yb_mesh_peer), vec![],
            ).await?);
            Some((node, endpoint))
        }
        None => None,
    };
    let route = mesh.as_ref().map(|(node, endpoint)| crate::yb_mesh::ServerRoute::Mesh {
        node: node.clone(), endpoint: *endpoint,
    });
    let result = run_local_client_inner(opts, shutdown, socks_ready, true, route).await;
    if let Some((node, _)) = mesh {
        node.shutdown().await;
    }
    result
}

async fn run_local_client_inner(
    opts: LocalClientOptions,
    shutdown: watch::Receiver<bool>,
    socks_ready: Option<std::sync::mpsc::Sender<()>>,
    force_tunnel: bool,
    route_override: Option<crate::yb_mesh::ServerRoute>,
) -> anyhow::Result<()> {
    let (_owner, session) = SessionGuardOwner::new(shutdown.clone());
    let result = run_local_client_session(opts, shutdown, socks_ready, force_tunnel, route_override, session.clone()).await;
    session.abort_all().await;
    result
}

async fn run_local_client_session(
    opts: LocalClientOptions,
    mut shutdown: watch::Receiver<bool>,
    socks_ready: Option<std::sync::mpsc::Sender<()>>,
    force_tunnel: bool,
    route_override: Option<crate::yb_mesh::ServerRoute>,
    session: SessionGuard,
) -> anyhow::Result<()> {
    if opts.insecure_tls {
        info!("TLS: certificate verification disabled (lab only)");
    }
    if opts.tls_profile != TlsClientProfile::default() {
        info!("TLS client profile: {:?}", opts.tls_profile);
    }
    if opts.pinned_certs_pem.is_some() {
        info!("TLS: certificate pinning enabled (leaf must match PEM)");
    }
    if opts.socks_auth.is_some() {
        info!("SOCKS5: username/password required on local listener");
    }
    if opts.socks_auth.is_some() && opts.http_proxy_bind.is_some() {
        tracing::warn!(
            "HTTP local proxy has no auth handshake; SOCKS username/password applies only to the SOCKS port"
        );
    }

    let ws_parallel = opts.ws_parallel.clamp(1, 4);
    log_client_transport_caps(&opts, ws_parallel);
    let activity = if opts.use_tcp_mux && opts.idle_decoy_secs > 0 {
        Some(Arc::new(ActivityTracker::new()))
    } else {
        None
    };

    let tls = client_tls_config(&ClientTlsParams {
        insecure: opts.insecure_tls,
        profile: opts.tls_profile,
        pinned_certs_pem: opts.pinned_certs_pem.clone(),
    })?;

    let udp_mux_max_pad = opts.udp_max_pad.unwrap_or(opts.max_pad);
    let udp_mux_max_ws_binary = opts.udp_max_ws_binary.unwrap_or(opts.max_ws_binary);

    if opts.psk.is_some() {
        info!(
            "Biba v3 PSK mode, decoy_max={}, max_ws_binary={}, ws_ping_secs={}",
            opts.decoy_max, opts.max_ws_binary, opts.ws_ping_secs
        );
    }
    if opts.use_tcp_mux {
        if ws_parallel > 1 {
            info!(
                "TCP mode: multiplexed WSS, {ws_parallel} parallel outer connection(s) (least-loaded session for new streams)"
            );
        } else {
            info!("TCP mode: multiplexed WSS (one outer connection)");
        }
    } else {
        info!("TCP mode: legacy per-connection WSS (--no-mux)");
    }
    if opts.tls_stack != TlsStack::Rustls {
        info!("outer TLS stack: {:?}", opts.tls_stack);
    }

    info!(
        target: "bibavpn_client",
        server = %opts.server_host,
        port = opts.server_port,
        sni = %opts.sni,
        socks_bind = %opts.socks_bind,
        http_proxy = ?opts.http_proxy_bind,
        use_tcp_mux = opts.use_tcp_mux,
        ws_path = %normalize_ws_path(&opts.ws_path),
        "local client starting"
    );

    let route = if let Some(route) = route_override {
        route
    } else if let Some(endpoint) = opts.yb_mesh_endpoint.as_deref() {
        let node = Arc::new(crate::yb_mesh::MeshNode::start(crate::yb_mesh::connection_peers(&opts.yb_mesh_peer), vec![]).await?);
        crate::yb_mesh::ServerRoute::mesh(node, endpoint)?
    } else { crate::yb_mesh::ServerRoute::Direct };

    let mut cfg = Arc::new(ClientCfg {
        route,
        force_tunnel,
        server_host: opts.server_host.clone(),
        server_port: opts.server_port,
        sni: crate::reality::effective_tls_sni(&opts.sni, opts.reality_target.as_deref()),
        token: opts.token,
        insecure_tls: opts.insecure_tls,
        tls,
        max_pad: opts.max_pad,
        junk_frames: opts.junk_frames,
        early_ws_frames: opts.early_ws_frames,
        psk: opts.psk,
        decoy_max: opts.decoy_max,
        ws_host: opts.ws_host,
        ws_origin: opts.ws_origin,
        ws_user_agent: opts.ws_user_agent,
        ws_accept_language: opts.ws_accept_language,
        ws_extra_headers: opts.ws_extra_headers,
        max_ws_binary: opts.max_ws_binary,
        ws_ping_secs: opts.ws_ping_secs,
        ws_ping_jitter_percent: opts.ws_ping_jitter_percent,
        ws_binary_send_jitter_ms: opts.ws_binary_send_jitter_ms,
        ws_jitter_min_ms: opts.ws_jitter_min_ms,
        ws_jitter_max_ms: opts.ws_jitter_max_ms,
        udp_mux_max_pad,
        udp_mux_max_ws_binary,
        udp_mux_reply_timeout_secs: opts.udp_mux_reply_timeout_secs,
        tls_profile: opts.tls_profile,
        ws_path: normalize_ws_path(&opts.ws_path),
        use_tcp_mux: opts.use_tcp_mux,
        pad_mode: opts.pad_mode,
        dummy_interval_secs: opts.dummy_interval_secs,
        decoy_gets: opts.decoy_gets,
        decoy_gets_interval_secs: opts.decoy_gets_interval_secs,
        decoy_gets_paths: opts.decoy_gets_paths.clone(),
        proto: opts.proto,
        proto_domain: opts.proto_domain.clone(),
        reality_target: opts.reality_target.clone(),
        reality_public_key: opts.reality_public_key,
        reality_short_id: opts.reality_short_id,
        decoy_mode: opts.decoy_mode,
        desync_mode: opts.desync_mode,
        tcp_fooling: opts.tcp_fooling,
        tls_fragment: opts.tls_fragment,
        ws_parallel,
        mux_window_mib: opts.mux_window_mib,
        idle_decoy_secs: opts.idle_decoy_secs,
        activity,
        socks_auth: opts.socks_auth.clone(),
        socks_bind: opts.socks_bind.clone(),
        tls_stack: opts.tls_stack,
        pinned_certs_pem: opts.pinned_certs_pem.clone(),
    });

    let decoy_route = Arc::new(std::sync::RwLock::new(cfg.route.clone()));

    if cfg.decoy_gets {
        let ua = cfg
            .ws_user_agent
            .clone()
            .unwrap_or_else(|| default_user_agent_for_profile(cfg.tls_profile).to_string());
        let al = cfg
            .ws_accept_language
            .clone()
            .unwrap_or_else(|| DEFAULT_ACCEPT_LANGUAGE.to_string());
        session.push_task(tokio::spawn(run_decoy_gets_loop(
            DecoyConfig {
                route: crate::yb_mesh::ServerRoute::Shared(decoy_route.clone()),
                server_host: cfg.server_host.clone(),
                server_port: cfg.server_port,
                sni: cfg.sni.clone(),
                insecure: cfg.insecure_tls,
                tls_profile: cfg.tls_profile,
                pinned_certs_pem: opts.pinned_certs_pem.clone(),
                interval_secs: cfg.decoy_gets_interval_secs.max(5),
                paths: cfg.decoy_gets_paths.clone(),
                user_agent: ua,
                accept_language: al,
                mode: cfg.decoy_mode,
            },
            shutdown.clone(),
        )));
    }

    if let Some(ref act) = cfg.activity {
        if cfg.idle_decoy_secs > 0 {
            let idle_s = cfg.idle_decoy_secs;
            let ua = cfg
                .ws_user_agent
                .clone()
                .unwrap_or_else(|| default_user_agent_for_profile(cfg.tls_profile).to_string());
            let al = cfg
                .ws_accept_language
                .clone()
                .unwrap_or_else(|| DEFAULT_ACCEPT_LANGUAGE.to_string());
            let decoy = DecoyConfig {
                route: crate::yb_mesh::ServerRoute::Shared(decoy_route.clone()),
                server_host: cfg.server_host.clone(),
                server_port: cfg.server_port,
                sni: cfg.sni.clone(),
                insecure: cfg.insecure_tls,
                tls_profile: cfg.tls_profile,
                pinned_certs_pem: opts.pinned_certs_pem.clone(),
                interval_secs: idle_s.max(5),
                paths: cfg.decoy_gets_paths.clone(),
                user_agent: ua,
                accept_language: al,
                mode: cfg.decoy_mode,
            };
            let act = act.clone();
            let mut sd = shutdown.clone();
            info!(
                "idle decoy: after {} s without tunneled traffic, issue HTTPS GET (mode {:?})",
                idle_s, cfg.decoy_mode
            );
            session.push_task(tokio::spawn(async move {
                loop {
                    if *sd.borrow() {
                        break;
                    }
                    tokio::select! {
                        _ = sd.changed() => { if *sd.borrow() { break; } }
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {
                            if act.idle_secs() >= idle_s {
                                run_one_decoy_get(&decoy).await;
                                tokio::time::sleep(Duration::from_secs(idle_s.max(5))).await;
                            }
                        }
                    }
                }
            }));
        }
    }

    let mut generation = peer_swap::Generation::new(cfg.clone(), opts.yb_mesh_peer.clone());
    let mut udp_mux_slot = generation.udp.clone();
    let mut tcp_mux_slot = generation.tcp.clone();

    if !opts.yb_mesh_peer.is_empty() && opts.yb_mesh_endpoint.is_some() {
        generation = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("VPN stopped during mesh startup"),
            result = peer_swap::connect_preferred_or_bootstrap(generation.clone()) => result?,
        };
        cfg = generation.cfg.clone();
        if !force_tunnel {
            if let crate::yb_mesh::ServerRoute::Mesh { node, endpoint } = &cfg.route {
                crate::yb_mesh::register_active(node, *endpoint);
            }
        }
        *decoy_route.write().unwrap_or_else(|e| e.into_inner()) = cfg.route.clone();
        udp_mux_slot = generation.udp.clone();
        tcp_mux_slot = generation.tcp.clone();
    } else if cfg.use_tcp_mux {
        info!(
            target: "bibavpn_client",
            server = %cfg.server_host,
            port = cfg.server_port,
            "opening remote multiplexed WSS"
        );
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("VPN stopped during mesh startup"),
            result = connect_tcp_mux_handle_attempts(
                &cfg, &tcp_mux_slot, STARTUP_MUX_CONNECT_ATTEMPTS, &generation.session,
            ) => result,
        }
            .with_context(|| {
                if cfg.pinned_certs_pem.is_some() {
                    "remote tunnel connect failed (verify pin_cert_pem matches the server leaf certificate, SNI, and server reachability)"
                } else {
                    "remote tunnel connect failed (verify server reachability, SNI, token, and PSK)"
                }
            })?;
        info!(target: "bibavpn_client", "remote multiplexed WSS ready");
    } else if opts.yb_mesh_endpoint.is_some() {
        // Require the same remote handshake before announcing a non-mux mesh session.
        timeout(Duration::from_secs(30), prepare_mux_connection(&cfg))
            .await
            .context("mesh startup handshake timed out")??;
    }

    let socks_listener = TcpListener::bind(&opts.socks_bind)
        .await
        .with_context(|| format!("bind socks {}", opts.socks_bind))?;
    info!("SOCKS5 on {}", opts.socks_bind);
    let registration = peer_swap::ActiveClient::new(
        generation, decoy_route, shutdown.clone(), session.clone(), !force_tunnel,
    );
    let router = registration.0.clone();
    if let Some(tx) = socks_ready {
        let _ = tx.send(());
    }

    if let Some(ref http_bind) = opts.http_proxy_bind {
        let http_listener = TcpListener::bind(http_bind)
            .await
            .with_context(|| format!("bind http proxy {http_bind}"))?;
        info!("HTTP proxy (CONNECT + http:// forward) on {http_bind}");
        let router_http = router.clone();
        let mut shutdown_http = shutdown.clone();
        let sess_http_tasks = session.clone();
        static HTTP_ACCEPT_ERR_LOG: crate::log_ratelimit::LogEvery =
            crate::log_ratelimit::LogEvery::new(8, 256);
        session.push_task(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_http.changed() => {
                        if *shutdown_http.borrow() {
                            break;
                        }
                    }
                    res = http_listener.accept() => {
                        match res {
                            Ok((sock, peer)) => {
                                let generation = router_http.snapshot();
                                let c = generation.cfg.clone();
                                let tms = generation.tcp.clone();
                                let sess = generation.session.clone();
                                let task = tokio::spawn(async move {
                                    if let Err(e) = handle_http_peer(sock, c, tms, sess).await {
                                        error!("http {peer}: {e:#}");
                                    }
                                });
                                sess_http_tasks.push_task(task);
                            }
                            Err(e) => {
                                log_local_accept_error(e, "http", &HTTP_ACCEPT_ERR_LOG).await;
                            }
                        }
                    }
                }
            }
        }));
    }

    static SOCKS_ACCEPT_ERR_LOG: crate::log_ratelimit::LogEvery =
        crate::log_ratelimit::LogEvery::new(8, 256);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("local client shutdown");
                    *tcp_mux_slot.lock().await = None;
                    *udp_mux_slot.lock().await = None;
                    return Ok(());
                }
            }
            res = socks_listener.accept() => {
                match res {
                    Ok((sock, peer)) => {
                        let generation = router.snapshot();
                        let c = generation.cfg.clone();
                        let ums = generation.udp.clone();
                        let tms = generation.tcp.clone();
                        let sess = generation.session.clone();
                        let task = tokio::spawn(async move {
                            if let Err(e) = handle_socks_peer(sock, c, ums, tms, sess).await {
                                if socks5::is_benign_handshake_abort(&e) {
                                    debug!("socks {peer}: client closed before SOCKS5 handshake");
                                } else {
                                    error!("socks {peer}: {e:#}");
                                }
                            }
                        });
                        session.push_task(task);
                    }
                    Err(e) => {
                        log_local_accept_error(e, "socks", &SOCKS_ACCEPT_ERR_LOG).await;
                    }
                }
            }
        }
    }
}

pub fn parse_host_port(s: &str) -> anyhow::Result<(String, u16)> {
    let s = s.trim();
    if let Some(i) = s.rfind(':') {
        let (h, p) = s.split_at(i);
        let p = p.trim_start_matches(':').parse::<u16>()?;
        // Bracketed IPv6 (`[::1]:443`) keeps the brackets for URL formatting but
        // resolvers/`SocketAddr` expect the bare literal.
        let h = h
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(h);
        if h.is_empty() {
            anyhow::bail!("empty host in host:port, got {s}");
        }
        return Ok((h.to_string(), p));
    }
    anyhow::bail!("expected host:port, got {s}")
}

pub fn parse_ws_header(line: &str) -> anyhow::Result<(String, String)> {
    let (k, v) = line
        .split_once(':')
        .with_context(|| format!("--ws-header must be 'Name: value', got {line:?}"))?;
    Ok((k.trim().to_string(), v.trim().to_string()))
}

/// Split-tunnel bypass: relay a CONNECT straight to the target from the device,
/// outside the tunnel. On Android the outbound socket is protected via the
/// installed `outbound_protect` hook, so it does not loop back into the TUN.
async fn direct_bypass_relay(
    mut local: TcpStream,
    host: &str,
    port: u16,
    prefetch: &[u8],
) -> anyhow::Result<()> {
    let mut remote = crate::outbound_protect::tcp_connect_host_protected(host, port)
        .await
        .map_err(|e| anyhow::anyhow!("direct bypass connect {host}:{port}: {e}"))?;
    let _ = remote.set_nodelay(true);
    if !prefetch.is_empty() {
        use tokio::io::AsyncWriteExt;
        remote
            .write_all(prefetch)
            .await
            .map_err(|e| anyhow::anyhow!("direct bypass preface {host}:{port}: {e}"))?;
    }
    tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
    Ok(())
}

/// Same relay with an owned preface — used by the plain-HTTP (`http://`) forward
/// path, which has already consumed the request head it needs to replay.
async fn direct_bypass_relay_preface(
    local: TcpStream,
    host: &str,
    port: u16,
    preface: Vec<u8>,
) -> anyhow::Result<()> {
    direct_bypass_relay(local, host, port, &preface).await
}

/// Outcome of domain split routing (DNS map, hostname, or TLS SNI peek).
struct DomainSplitRoute {
    direct: bool,
    prefetch: Vec<u8>,
}

const TLS_SNI_PEEK_TIMEOUT: Duration = Duration::from_secs(2);
const TLS_RECORD_PEEK_MAX: usize = 16_384;

fn log_direct_bypass(label: &str) {
    info!(
        target: "bibavpn_client",
        bypass_host = %label,
        "split tunnel: routing connection direct (bypass)"
    );
}

/// Decide tunnel vs direct for SOCKS/HTTP CONNECT.
///
/// When `sni_peek` is true, the SOCKS/HTTP success reply must already have been sent
/// so the client can send TLS; then peek the first record for SNI on literal IP:443.
async fn resolve_domain_split_route(
    cfg: &ClientCfg,
    host: &str,
    port: u16,
    local: &mut TcpStream,
    existing_prefetch: Vec<u8>,
    sni_peek: bool,
) -> DomainSplitRoute {
    if cfg.force_tunnel {
        return DomainSplitRoute { direct: false, prefetch: existing_prefetch };
    }
    if crate::domain_route::should_bypass(host) {
        log_direct_bypass(host);
        return DomainSplitRoute {
            direct: true,
            prefetch: existing_prefetch,
        };
    }
    if !sni_peek {
        return DomainSplitRoute {
            direct: false,
            prefetch: existing_prefetch,
        };
    }
    if !crate::domain_route::bypass_domains_active() || port != 443 {
        return DomainSplitRoute {
            direct: false,
            prefetch: existing_prefetch,
        };
    }
    if host.parse::<IpAddr>().is_err() {
        return DomainSplitRoute {
            direct: false,
            prefetch: existing_prefetch,
        };
    }
    let peeked = peek_tls_client_hello_record(local, existing_prefetch).await;
    if let Some(sni) = crate::domain_route::extract_client_hello_sni(&peeked) {
        if crate::domain_route::matches_active_bypass(&sni) {
            log_direct_bypass(&sni);
            return DomainSplitRoute {
                direct: true,
                prefetch: peeked,
            };
        }
    }
    DomainSplitRoute {
        direct: false,
        prefetch: peeked,
    }
}

/// Read bytes until the first TLS handshake record is complete (or timeout / error).
///
/// Uses incremental `read` so a timeout never drops bytes already consumed from the
/// socket; partial data is returned as prefetch for the tunnel or direct relay.
async fn peek_tls_client_hello_record(local: &mut TcpStream, prefix: Vec<u8>) -> Vec<u8> {
    let mut buf = prefix;
    let deadline = tokio::time::Instant::now() + TLS_SNI_PEEK_TIMEOUT;
    let mut scratch = [0u8; 4096];

    loop {
        if buf.len() >= 5 {
            if buf[0] != 0x16 {
                break;
            }
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            let total = 5usize.saturating_add(rec_len).min(TLS_RECORD_PEEK_MAX);
            if buf.len() >= total {
                buf.truncate(total);
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let remaining = deadline - tokio::time::Instant::now();
        let n = match timeout(remaining, local.read(&mut scratch)).await {
            Ok(Ok(n)) => n,
            _ => break,
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&scratch[..n]);
        if buf.len() >= TLS_RECORD_PEEK_MAX {
            buf.truncate(TLS_RECORD_PEEK_MAX);
            break;
        }
    }
    buf
}

async fn handle_socks_peer(
    mut local: TcpStream,
    cfg: Arc<ClientCfg>,
    udp_mux_slot: Arc<Mutex<Option<UdpMuxHandle>>>,
    tcp_mux_slot: TcpMuxSlot,
    session: SessionGuard,
) -> anyhow::Result<()> {
    match socks5::socks5_read_command(&mut local, cfg.socks_auth.as_ref()).await? {
        SocksCommand::Connect { host, port } => {
            let bypass =
                resolve_domain_split_route(&cfg, &host, port, &mut local, Vec::new(), false).await;
            if bypass.direct {
                socks5::socks5_reply_ok(&mut local).await?;
                return direct_bypass_relay(local, &host, port, &bypass.prefetch).await;
            }

            let needs_sni_peek = !cfg.force_tunnel && crate::domain_route::bypass_domains_active()
                && port == 443
                && host.parse::<IpAddr>().is_ok();
            let (split, connect_replied) = if needs_sni_peek {
                socks5::socks5_reply_ok(&mut local).await?;
                let split =
                    resolve_domain_split_route(&cfg, &host, port, &mut local, Vec::new(), true).await;
                (split, true)
            } else {
                (
                    DomainSplitRoute {
                        direct: false,
                        prefetch: Vec::new(),
                    },
                    false,
                )
            };
            if split.direct {
                return direct_bypass_relay(local, &host, port, &split.prefetch).await;
            }
            if cfg.use_tcp_mux {
                if let Err(e) = ensure_tcp_mux_ready(&cfg, &tcp_mux_slot, &session).await {
                    if !connect_replied {
                        let _ = socks5::socks5_reply_err(&mut local).await;
                    }
                    return Err(e);
                }
                if !connect_replied {
                    socks5::socks5_reply_ok(&mut local).await?;
                }
                tcp_mux_open_stream_with_retry(
                    local,
                    host,
                    port,
                    split.prefetch,
                    cfg,
                    tcp_mux_slot,
                    &session,
                )
                .await
            } else {
                let (ws, crypto, prefetched_ws_messages) =
                    match open_legacy_biba_channel(&cfg, &host, port).await {
                        Ok(x) => x,
                        Err(e) => {
                            if !connect_replied {
                                let _ = socks5::socks5_reply_err(&mut local).await;
                            }
                            return Err(e);
                        }
                    };
                if !connect_replied {
                    socks5::socks5_reply_ok(&mut local).await?;
                }
                ws_bridge::bridge_ws_tcp_padded(
                    ws,
                    prefetched_ws_messages,
                    local,
                    split.prefetch,
                    cfg.max_pad,
                    cfg.decoy_max,
                    Some(crypto),
                    cfg.max_ws_binary,
                    cfg.ws_ping_secs,
                    cfg.ws_ping_jitter_percent,
                    cfg.ws_binary_send_jitter_ms,
                    cfg.ws_jitter_min_ms,
                    cfg.ws_jitter_max_ms,
                    TunnelEnd::Client,
                    cfg.pad_mode,
                    cfg.dummy_interval_secs,
                    ServerWsOutTiming::default(),
                )
                .await
            }
        }
        SocksCommand::UdpAssociate { .. } => {
            let ctrl_local_ip = local.local_addr().context("socks local_addr")?.ip();
            let bind = socks_udp_relay_bind(&cfg.socks_bind, ctrl_local_ip);
            let udp = UdpSocket::bind(bind)
                .await
                .with_context(|| format!("bind udp relay {bind}"))?;
            let relay_port = udp.local_addr()?.port();
            socks5::socks5_reply_udp_associate(&mut local, relay_port).await?;
            run_socks_udp_assoc(local, udp, cfg, udp_mux_slot, session).await
        }
    }
}

/// Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) so a dual-stack control
/// connection and an IPv4 relay socket compare equal.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Bind address for a UDP ASSOCIATE relay: same interface as the SOCKS
/// listener, ephemeral port. Falls back to the control connection's local IP
/// when `socks_bind` carries a hostname instead of a literal IP. An
/// unspecified `socks_bind` (`0.0.0.0` / `[::]`, used for containerized
/// clients) stays unspecified — there the source filter in
/// `run_socks_udp_assoc` is what keeps the relay closed.
fn socks_udp_relay_bind(socks_bind: &str, ctrl_local_ip: IpAddr) -> SocketAddr {
    let ip = parse_host_port(socks_bind)
        .ok()
        .and_then(|(host, _)| {
            let h = host.trim();
            let h = h
                .strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(h);
            h.parse::<IpAddr>().ok()
        })
        .unwrap_or(ctrl_local_ip);
    SocketAddr::new(ip, 0)
}

/// RFC 1928: only the client that opened the association may use its relay.
/// The client may pick a source port different from its TCP control
/// connection, so the IP decides; the port is latched on the first accepted
/// datagram and required afterwards.
fn socks_udp_source_allowed(
    ctrl_peer_ip: IpAddr,
    latched_port: Option<u16>,
    src: SocketAddr,
) -> bool {
    if canonical_ip(src.ip()) != canonical_ip(ctrl_peer_ip) {
        return false;
    }
    match latched_port {
        Some(p) => p == src.port(),
        None => true,
    }
}

/// SOCKS TCP control connection stays open per RFC; UDP relay shares one WSS UDP mux.
async fn run_socks_udp_assoc(
    mut ctrl: TcpStream,
    udp: UdpSocket,
    cfg: Arc<ClientCfg>,
    mux_slot: Arc<Mutex<Option<UdpMuxHandle>>>,
    session: SessionGuard,
) -> anyhow::Result<()> {
    use crate::log_ratelimit::LogEvery;
    static UDP_SRC_DROP: LogEvery = LogEvery::new(4, 512);
    let mut shutdown = session.shutdown_rx();
    if *shutdown.borrow() || session.stopped.load(Ordering::SeqCst) {
        return Ok(());
    }

    let ctrl_peer = ctrl.peer_addr().context("socks ctrl peer_addr")?;
    let handle = {
        let mut g = tokio::select! {
            biased;
            _ = async { let _ = shutdown.wait_for(|stop| *stop).await; } => return Ok(()),
            slot = mux_slot.lock() => slot,
        };
        if g.is_none() {
            *g = Some(session.with_tasks(|tasks| {
                spawn_udp_mux_driver(cfg.udp_mux_config(), session.shutdown_rx(), tasks)
            }));
        }
        g.as_ref().expect("udp mux just set").clone()
    };

    let workers = Arc::new(Semaphore::new(SOCKS_UDP_WORKERS));
    let mut worker_tasks: JoinSet<()> = JoinSet::new();
    let udp = Arc::new(udp);
    let mut mbuf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 64];
    let reply_timeout_secs = if cfg.udp_mux_reply_timeout_secs == 0 {
        DEFAULT_UDP_MUX_REPLY_TIMEOUT_SECS
    } else {
        cfg.udp_mux_reply_timeout_secs
    };
    let reply_timeout = Duration::from_secs(reply_timeout_secs);
    // Latched on the first datagram accepted from the association owner.
    let mut client_port: Option<u16> = None;

    loop {
        while worker_tasks.try_join_next().is_some() {}
        tokio::select! {
            biased;
            // A peer generation retires independently of the listener task.
            // Close its control socket so the application can establish a new
            // association through the promoted generation.
            _ = async { let _ = shutdown.wait_for(|stop| *stop).await; } => break,
            // The UDP association lives only as long as its TCP control connection
            // (RFC 1928). Reading here instead of a detached task guarantees the
            // control socket is dropped (and the peer sees EOF) when this task is
            // aborted on shutdown.
            r = ctrl.read(&mut ctrl_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            r = udp.recv_from(&mut mbuf) => {
                let (n, peer) = r.context("socks udp recv")?;
                if !socks_udp_source_allowed(ctrl_peer.ip(), client_port, peer) {
                    if UDP_SRC_DROP.should_emit() {
                        tracing::warn!(
                            "socks udp: dropped datagram from {peer} (association owner {ctrl_peer})"
                        );
                    }
                    continue;
                }
                if client_port.is_none() {
                    client_port = Some(peer.port());
                }
                let data = mbuf[..n].to_vec();
                let udp = udp.clone();
                let handle = handle.clone();
                let permit = tokio::select! {
                    biased;
                    _ = async { let _ = shutdown.wait_for(|stop| *stop).await; } => break,
                    permit = workers.clone().acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                };
                worker_tasks.spawn(async move {
                    let _permit = permit;
                    let res: anyhow::Result<()> = async {
                        let (dst_host, dst_port, payload) =
                            crate::protocol::parse_socks5_udp_datagram(&data).context("socks udp parse")?;
                        let mut collision_retries = 0u8;
                        loop {
                            let xid: u64 = rand::random();
                            let (tx, rx) = tokio::sync::oneshot::channel();
                            handle.forward(xid, dst_host.clone(), dst_port, payload.clone(), tx)?;
                            let reply = match timeout(reply_timeout, rx).await {
                                Ok(inner) => inner,
                                Err(_) => {
                                    error!("udp mux: reply timeout for xid {xid}");
                                    return Ok(());
                                }
                            };
                            match reply {
                                Ok(Ok(socks_body)) => {
                                    udp.send_to(&socks_body, peer).await?;
                                    return Ok(());
                                }
                                Ok(Err(e)) => {
                                    if e.to_string().contains("udp_mux_xid_collision")
                                        && collision_retries < 8
                                    {
                                        collision_retries = collision_retries.saturating_add(1);
                                        continue;
                                    }
                                    error!("udp mux: {e:#}");
                                    return Ok(());
                                }
                                Err(_) => {
                                    error!("udp mux driver dropped channel");
                                    return Ok(());
                                }
                            }
                        }
                    }
                    .await;
                    if let Err(e) = res {
                        error!("socks udp worker: {e:#}");
                    }
                });
            }
        }
    }

    // No replies may be emitted after the control connection is gone, and in-flight
    // requests must not outlive the association.
    worker_tasks.abort_all();
    while worker_tasks.join_next().await.is_some() {}
    Ok(())
}

async fn handle_http_peer(
    mut local: TcpStream,
    cfg: Arc<ClientCfg>,
    tcp_mux_slot: TcpMuxSlot,
    session: SessionGuard,
) -> anyhow::Result<()> {
    if http_connect::try_serve_health_check(&mut local).await? {
        return Ok(());
    }
    match http_connect::http_proxy_handshake(&mut local).await {
        Ok(http_connect::HttpProxyHandshake::Connect {
            host,
            port,
            client_prefetch,
        }) => {
            // Same split-tunnel check as SOCKS CONNECT. Linux system proxy (GSettings /
            // http_proxy) sends HTTPS here, so skipping this made domain bypass a no-op.
            // `resolve_domain_split_route` starts with the plain `should_bypass(host)`
            // test, then adds the SNI peek for bare-IP CONNECTs (Android full-TUN).
            let bypass =
                resolve_domain_split_route(&cfg, &host, port, &mut local, client_prefetch, false).await;
            if bypass.direct {
                http_connect::reply_connect_ok(&mut local).await?;
                return direct_bypass_relay(local, &host, port, &bypass.prefetch).await;
            }

            let needs_sni_peek = !cfg.force_tunnel && crate::domain_route::bypass_domains_active()
                && port == 443
                && host.parse::<IpAddr>().is_ok();
            let (split, connect_replied) = if needs_sni_peek {
                http_connect::reply_connect_ok(&mut local).await?;
                let split =
                    resolve_domain_split_route(&cfg, &host, port, &mut local, bypass.prefetch, true)
                        .await;
                (split, true)
            } else {
                (
                    DomainSplitRoute {
                        direct: false,
                        prefetch: bypass.prefetch,
                    },
                    false,
                )
            };
            if split.direct {
                return direct_bypass_relay(local, &host, port, &split.prefetch).await;
            }
            if cfg.use_tcp_mux {
                if let Err(e) = ensure_tcp_mux_ready(&cfg, &tcp_mux_slot, &session).await {
                    if !connect_replied {
                        let _ =
                            http_connect::reply_connect_error(&mut local, 502, "Bad Gateway").await;
                    }
                    return Err(e);
                }
                if !connect_replied {
                    http_connect::reply_connect_ok(&mut local).await?;
                }
                tcp_mux_open_stream_with_retry(
                    local,
                    host,
                    port,
                    split.prefetch,
                    cfg,
                    tcp_mux_slot,
                    &session,
                )
                .await
            } else {
                let (ws, crypto, prefetched_ws_messages) =
                    match open_legacy_biba_channel(&cfg, &host, port).await {
                        Ok(x) => x,
                        Err(e) => {
                            if !connect_replied {
                                let _ = http_connect::reply_connect_error(
                                    &mut local,
                                    502,
                                    "Bad Gateway",
                                )
                                .await;
                            }
                            return Err(e);
                        }
                    };
                if !connect_replied {
                    http_connect::reply_connect_ok(&mut local).await?;
                }
                ws_bridge::bridge_ws_tcp_padded(
                    ws,
                    prefetched_ws_messages,
                    local,
                    split.prefetch,
                    cfg.max_pad,
                    cfg.decoy_max,
                    Some(crypto),
                    cfg.max_ws_binary,
                    cfg.ws_ping_secs,
                    cfg.ws_ping_jitter_percent,
                    cfg.ws_binary_send_jitter_ms,
                    cfg.ws_jitter_min_ms,
                    cfg.ws_jitter_max_ms,
                    TunnelEnd::Client,
                    cfg.pad_mode,
                    cfg.dummy_interval_secs,
                    ServerWsOutTiming::default(),
                )
                .await
            }
        }
        Ok(http_connect::HttpProxyHandshake::ForwardHttp {
            host,
            port,
            to_origin,
        }) => {
            if !cfg.force_tunnel && crate::domain_route::should_bypass(&host) {
                return direct_bypass_relay_preface(local, &host, port, to_origin).await;
            }
            if cfg.use_tcp_mux {
                if let Err(e) = ensure_tcp_mux_ready(&cfg, &tcp_mux_slot, &session).await {
                    let _ = http_connect::reply_connect_error(&mut local, 502, "Bad Gateway").await;
                    return Err(e);
                }
                tcp_mux_open_stream_with_retry(
                    local,
                    host,
                    port,
                    to_origin,
                    cfg,
                    tcp_mux_slot,
                    &session,
                )
                .await
            } else {
                tunnel_to_biba(local, host, port, cfg, to_origin).await
            }
        }
        Err(e) => {
            if http_connect::is_benign_handshake_abort(&e) {
                debug!("http: client closed before HTTP request line");
                return Ok(());
            }
            let _ = http_connect::reply_connect_error(&mut local, 400, "Bad Request").await;
            Err(e)
        }
    }
}

fn junk_upper_bound(max_ws_binary: usize) -> usize {
    max_ws_binary.saturating_sub(1).clamp(32, 512)
}

async fn send_noise_binaries<S>(
    ws: &mut WebSocketStream<S>,
    count: u32,
    max_ws_binary: usize,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if count == 0 {
        return Ok(());
    }
    let hi = junk_upper_bound(max_ws_binary);
    for _ in 0..count {
        let n: usize = {
            let mut r = rand::thread_rng();
            r.gen_range(32..=hi)
        };
        let mut v = vec![0u8; n];
        OsRng.fill_bytes(&mut v);
        if v.len() > max_ws_binary {
            anyhow::bail!("noise frame exceeds --max-ws-binary");
        }
        ws.send(Message::Binary(Bytes::from(v))).await?;
    }
    Ok(())
}

async fn tunnel_to_biba(
    local: TcpStream,
    host: String,
    port: u16,
    cfg: Arc<ClientCfg>,
    tcp_uplink_prefix: Vec<u8>,
) -> anyhow::Result<()> {
    let (ws, crypto, prefetched_ws_messages) = open_legacy_biba_channel(&cfg, &host, port).await?;
    ws_bridge::bridge_ws_tcp_padded(
        ws,
        prefetched_ws_messages,
        local,
        tcp_uplink_prefix,
        cfg.max_pad,
        cfg.decoy_max,
        Some(crypto),
        cfg.max_ws_binary,
        cfg.ws_ping_secs,
        cfg.ws_ping_jitter_percent,
        cfg.ws_binary_send_jitter_ms,
        cfg.ws_jitter_min_ms,
        cfg.ws_jitter_max_ms,
        TunnelEnd::Client,
        cfg.pad_mode,
        cfg.dummy_interval_secs,
        ServerWsOutTiming::default(),
    )
    .await
}

/// Default `max_ws_binary` for clients (BibaV2.1 MTU cap).
pub const DEFAULT_CLIENT_MAX_WS_BINARY: usize = DEFAULT_MAX_WS_BINARY;

/// Default SOCKS UDP-mux reply wait (seconds). Server embeds this in `biba://` invites for clients.
pub const DEFAULT_UDP_MUX_REPLY_TIMEOUT_SECS: u64 = 130;

#[cfg(test)]
mod open_wait_tests {
    use super::*;
    use crate::crypto_layer::{build_ack, build_hello_v3, SessionCrypto};
    use crate::frame::write_padded_frame;
    use crate::protocol::{encode_v3_open_err, encode_v3_open_ok};
    use std::sync::Arc;

    fn session() -> Arc<SessionCrypto> {
        let (c, _hello) = build_hello_v3();
        let psk = "open-wait-psk";
        let dom = "open.wait";
        let (_ack, s) = build_ack(psk, dom, &c).unwrap();
        Arc::new(SessionCrypto::new(psk, dom, &c, &s, 8))
    }

    fn seal_server_payload(crypto: &SessionCrypto, inner: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        write_padded_frame(&mut wire, inner, 8).unwrap();
        crypto.seal_server_to_client(&wire).unwrap()
    }

    fn open_and_classify(crypto: &SessionCrypto, sealed: &[u8]) -> OpenWait {
        let raw = crypto.open_server_to_client(sealed).unwrap();
        let inner = read_padded_frame_into(raw).unwrap();
        classify_open_wait_inner(&inner)
    }

    #[test]
    fn open_ok_then_data_classify() {
        let crypto = session();
        let open_ok = encode_v3_open_ok();
        let sealed_ok = seal_server_payload(&crypto, &open_ok);
        assert_eq!(open_and_classify(&crypto, &sealed_ok), OpenWait::Ok);

        let data = b"chunk";
        let sealed_data = seal_server_payload(&crypto, data);
        assert_eq!(
            open_and_classify(&crypto, &sealed_data),
            OpenWait::Payload(data.to_vec())
        );
        // Plaintext from classify must not decrypt again (documents the prefetch handoff).
        assert!(crypto.open_server_to_client(data).is_err());
    }

    #[test]
    fn early_payload_without_open_ok() {
        let crypto = session();
        let early = b"early";
        let sealed = seal_server_payload(&crypto, early);
        match open_and_classify(&crypto, &sealed) {
            OpenWait::Payload(p) => assert_eq!(p, early),
            other => panic!("expected payload, got {other:?}"),
        }
        assert!(crypto.open_server_to_client(early).is_err());
    }

    #[test]
    fn open_err_classifies_as_error() {
        let crypto = session();
        let err_inner = encode_v3_open_err("host unreachable").unwrap();
        let sealed = seal_server_payload(&crypto, &err_inner);
        match open_and_classify(&crypto, &sealed) {
            OpenWait::Err(msg) => assert_eq!(msg, "host unreachable"),
            other => panic!("expected err, got {other:?}"),
        }
    }

    #[test]
    fn prefetch_opened_payload_is_not_reopened() {
        let crypto = session();
        let data = b"handoff";
        let sealed = seal_server_payload(&crypto, data);
        let OpenWait::Payload(opened) = open_and_classify(&crypto, &sealed) else {
            panic!("expected payload");
        };
        let prefetch = vec![WsBridgePrefetch::OpenedPayload(opened.clone())];
        assert!(matches!(
            &prefetch[0],
            WsBridgePrefetch::OpenedPayload(p) if p == data
        ));
        assert!(crypto.open_server_to_client(&opened).is_err());
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn normalize_ws_path_defaults_and_prefix() {
        assert_eq!(normalize_ws_path(""), "/ws");
        assert_eq!(normalize_ws_path("  "), "/ws");
        assert_eq!(normalize_ws_path("/custom"), "/custom");
        assert_eq!(normalize_ws_path("no-slash"), "/no-slash");
    }

    #[test]
    fn parse_host_port_ipv4_and_bracket_ipv6() {
        let (h, p) = parse_host_port("203.0.113.7:8443").unwrap();
        assert_eq!(h, "203.0.113.7");
        assert_eq!(p, 8443);
        let (h6, p6) = parse_host_port("[2001:db8::1]:443").unwrap();
        assert_eq!(h6, "2001:db8::1");
        assert_eq!(p6, 443);
        // Unbracketed IPv6 keeps its last group as the port.
        let (h6b, p6b) = parse_host_port("2001:db8::1:8443").unwrap();
        assert_eq!(h6b, "2001:db8::1");
        assert_eq!(p6b, 8443);
    }

    #[test]
    fn parse_host_port_rejects_missing_port() {
        assert!(parse_host_port("example.com").is_err());
        assert!(parse_host_port("").is_err());
        assert!(parse_host_port(":443").is_err());
    }

    #[test]
    fn parse_ws_header_splits_name_value() {
        let (k, v) = parse_ws_header("X-Custom: hello world").unwrap();
        assert_eq!(k, "X-Custom");
        assert_eq!(v, "hello world");
    }

    #[test]
    fn parse_ws_header_requires_colon() {
        assert!(parse_ws_header("BadHeader").is_err());
    }
}

#[cfg(test)]
mod socks_udp_relay_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn relay_bind_follows_socks_listener_ip() {
        let fallback = v4(203, 0, 113, 9);
        assert_eq!(
            socks_udp_relay_bind("127.0.0.1:1080", fallback),
            SocketAddr::new(v4(127, 0, 0, 1), 0)
        );
        assert_eq!(
            socks_udp_relay_bind("192.168.1.5:1080", fallback),
            SocketAddr::new(v4(192, 168, 1, 5), 0)
        );
    }

    #[test]
    fn relay_bind_handles_ipv6_and_unspecified() {
        let fallback = v4(203, 0, 113, 9);
        assert_eq!(
            socks_udp_relay_bind("[::1]:1080", fallback),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        );
        // Unspecified binds stay unspecified (container deployments).
        assert_eq!(
            socks_udp_relay_bind("0.0.0.0:1080", fallback),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
        assert_eq!(
            socks_udp_relay_bind("[::]:1080", fallback),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }

    #[test]
    fn relay_bind_falls_back_for_hostname_or_garbage() {
        let fallback = v4(127, 0, 0, 1);
        assert_eq!(
            socks_udp_relay_bind("localhost:1080", fallback),
            SocketAddr::new(fallback, 0)
        );
        assert_eq!(
            socks_udp_relay_bind("not-a-bind", fallback),
            SocketAddr::new(fallback, 0)
        );
    }

    #[test]
    fn udp_source_same_ip_accepted_other_ip_rejected() {
        let owner = v4(127, 0, 0, 1);
        // Same IP, any source port before latching.
        assert!(socks_udp_source_allowed(
            owner,
            None,
            SocketAddr::new(v4(127, 0, 0, 1), 40000)
        ));
        // Different IP is never accepted.
        assert!(!socks_udp_source_allowed(
            owner,
            None,
            SocketAddr::new(v4(192, 168, 1, 9), 40000)
        ));
        assert!(!socks_udp_source_allowed(
            owner,
            Some(40000),
            SocketAddr::new(v4(192, 168, 1, 9), 40000)
        ));
    }

    #[test]
    fn udp_source_port_is_latched_after_first_datagram() {
        let owner = v4(10, 0, 0, 2);
        assert!(socks_udp_source_allowed(
            owner,
            Some(51234),
            SocketAddr::new(v4(10, 0, 0, 2), 51234)
        ));
        assert!(!socks_udp_source_allowed(
            owner,
            Some(51234),
            SocketAddr::new(v4(10, 0, 0, 2), 51235)
        ));
    }

    #[test]
    fn udp_source_matches_ipv4_mapped_control_peer() {
        let mapped = IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped());
        assert!(socks_udp_source_allowed(
            mapped,
            None,
            SocketAddr::new(v4(127, 0, 0, 1), 40000)
        ));
        assert!(!socks_udp_source_allowed(
            mapped,
            None,
            SocketAddr::new(v4(127, 0, 0, 2), 40000)
        ));
    }
}

#[cfg(test)]
mod session_shutdown_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn local_client_test_options(
        socks_bind: SocketAddr,
        http_bind: SocketAddr,
    ) -> LocalClientOptions {
        LocalClientOptions {
            yb_mesh_endpoint: None,
            yb_mesh_peer: String::new(),
            server_host: "127.0.0.1".into(),
            server_port: 1,
            sni: "localhost".into(),
            token: "test".into(),
            socks_bind: socks_bind.to_string(),
            socks_auth: None,
            http_proxy_bind: Some(http_bind.to_string()),
            insecure_tls: true,
            max_pad: 0,
            junk_frames: 0,
            early_ws_frames: 0,
            psk: None,
            decoy_max: 0,
            ws_host: None,
            ws_origin: None,
            ws_user_agent: None,
            ws_accept_language: None,
            ws_extra_headers: Arc::new(Vec::new()),
            max_ws_binary: 65535,
            ws_ping_secs: 0,
            ws_ping_jitter_percent: 0,
            ws_binary_send_jitter_ms: 0,
            ws_jitter_min_ms: 0,
            ws_jitter_max_ms: 0,
            udp_max_pad: None,
            udp_max_ws_binary: None,
            udp_mux_reply_timeout_secs: 1,
            tls_profile: TlsClientProfile::Default,
            pinned_certs_pem: None,
            ws_path: "/ws".into(),
            use_tcp_mux: false,
            pad_mode: PadMode::Adaptive,
            dummy_interval_secs: 0,
            decoy_gets: false,
            decoy_gets_interval_secs: 0,
            decoy_gets_paths: Vec::new(),
            proto: 3,
            proto_domain: String::new(),
            reality_target: None,
            reality_public_key: None,
            reality_short_id: None,
            decoy_mode: DecoyMode::default(),
            desync_mode: DesyncMode::default(),
            tcp_fooling: TcpFooling::default(),
            tls_fragment: false,
            ws_parallel: 1,
            mux_window_mib: tcp_mux::MuxWindow::default(),
            idle_decoy_secs: 0,
            stealth_profile: None,
            tls_stack: TlsStack::Rustls,
        }
    }

    #[tokio::test]
    async fn session_guard_aborts_tracked_tasks() {
        let (tx, rx) = watch::channel(false);
        let session = SessionGuard::new(rx);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = hits.clone();
        session.push_task(tokio::spawn(async move {
            loop {
                hits_task.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(hits.load(Ordering::Relaxed) > 0);
        let _ = tx.send(true);
        session.abort_all().await;
        let after = hits.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(Ordering::Relaxed), after);
    }

    #[tokio::test]
    async fn session_guard_owner_aborts_on_drop_without_shutdown() {
        let (_tx, rx) = watch::channel(false);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = hits.clone();
        {
            let (owner, session) = SessionGuardOwner::new(rx);
            session.push_task(tokio::spawn(async move {
                loop {
                    hits_task.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }));
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(hits.load(Ordering::Relaxed) > 0);
            drop(owner);
        }
        let after = hits.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(Ordering::Relaxed), after);
    }

    #[tokio::test]
    async fn session_guard_does_not_register_tasks_after_abort() {
        let (_tx, rx) = watch::channel(false);
        let session = SessionGuard::new(rx);
        session.abort_all().await;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = hits.clone();
        session.push_task(tokio::spawn(async move {
            hits_task.fetch_add(1, Ordering::Relaxed);
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;

        assert_eq!(hits.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn accepted_http_and_socks_peers_abort_on_client_shutdown() {
        let socks_probe = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("socks probe bind");
        let socks_bind = socks_probe.local_addr().expect("socks probe addr");
        drop(socks_probe);
        let http_probe = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("http probe bind");
        let http_bind = http_probe.local_addr().expect("http probe addr");
        drop(http_probe);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let client = tokio::spawn(run_local_client(
            local_client_test_options(socks_bind, http_bind),
            shutdown_rx,
            Some(ready_tx),
        ));
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || ready_rx.recv_timeout(Duration::from_secs(1))),
        )
        .await
        .expect("local listeners ready timeout")
        .expect("ready waiter join")
        .expect("local listeners ready");

        let mut socks = TcpStream::connect(socks_bind).await.expect("socks connect");
        socks.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut socks_method = [0u8; 2];
        timeout(Duration::from_secs(1), socks.read_exact(&mut socks_method))
            .await
            .expect("socks handshake timeout")
            .expect("socks method response");
        assert_eq!(socks_method, [5, 0]);

        let mut http = TcpStream::connect(http_bind).await.expect("http connect");
        http.write_all(b"CONNECT")
            .await
            .expect("partial http request");
        tokio::time::sleep(Duration::from_millis(50)).await;

        shutdown_tx.send(true).expect("shutdown send");
        timeout(Duration::from_secs(2), client)
            .await
            .expect("local client shutdown timeout")
            .expect("local client join")
            .expect("local client result");

        let mut buf = [0u8; 1];
        let socks_read = timeout(Duration::from_secs(1), socks.read(&mut buf))
            .await
            .expect("socks peer shutdown timeout")
            .expect("socks peer read");
        let http_read = timeout(Duration::from_secs(1), http.read(&mut buf))
            .await
            .expect("http peer shutdown timeout")
            .expect("http peer read");
        assert_eq!(socks_read, 0, "SOCKS peer remained open after shutdown");
        assert_eq!(http_read, 0, "HTTP peer remained open after shutdown");
    }

    #[tokio::test]
    async fn udp_associate_control_closed_on_shutdown() {
        let socks_probe = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("socks probe bind");
        let socks_bind = socks_probe.local_addr().expect("socks probe addr");
        drop(socks_probe);
        let http_probe = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("http probe bind");
        let http_bind = http_probe.local_addr().expect("http probe addr");
        drop(http_probe);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let client = tokio::spawn(run_local_client(
            local_client_test_options(socks_bind, http_bind),
            shutdown_rx,
            Some(ready_tx),
        ));
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || ready_rx.recv_timeout(Duration::from_secs(1))),
        )
        .await
        .expect("local listeners ready timeout")
        .expect("ready waiter join")
        .expect("local listeners ready");

        let mut socks = TcpStream::connect(socks_bind).await.expect("socks connect");
        socks.write_all(&[5, 1, 0]).await.expect("socks greeting");
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);

        // UDP ASSOCIATE with an all-zero address; the reply hands us the relay port.
        socks
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("udp associate");
        let mut head = [0u8; 4];
        socks
            .read_exact(&mut head)
            .await
            .expect("associate reply head");
        assert_eq!(&head[..2], &[5, 0]);
        let tail_len = match head[3] {
            1 => 6,
            4 => 18,
            other => panic!("unexpected ATYP {other}"),
        };
        let mut tail = vec![0u8; tail_len];
        socks
            .read_exact(&mut tail)
            .await
            .expect("associate reply tail");

        // Let run_socks_udp_assoc take ownership of the control stream.
        tokio::time::sleep(Duration::from_millis(50)).await;

        shutdown_tx.send(true).expect("shutdown send");
        timeout(Duration::from_secs(2), client)
            .await
            .expect("local client shutdown timeout")
            .expect("local client join")
            .expect("local client result");

        let mut buf = [0u8; 1];
        let n = timeout(Duration::from_secs(1), socks.read(&mut buf))
            .await
            .expect("UDP association control connection must close on shutdown")
            .expect("socks read");
        assert_eq!(n, 0, "SOCKS control connection outlived shutdown");
    }

    #[tokio::test]
    async fn session_guard_clone_drop_does_not_abort_tasks() {
        let (_tx, rx) = watch::channel(false);
        let session = SessionGuard::new(rx);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = hits.clone();
        session.push_task(tokio::spawn(async move {
            loop {
                hits_task.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }));
        let clone = session.clone();
        drop(clone);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(hits.load(Ordering::Relaxed) > 0);
        session.abort_all().await;
    }

    #[test]
    fn socks_accept_emfile_is_transient_not_fatal() {
        let e = std::io::Error::from_raw_os_error(24);
        let recovery = crate::accept::classify_accept_error(&e);
        assert!(recovery.is_exhaustion());
        assert_eq!(recovery.backoff(), Some(crate::accept::ACCEPT_BACKOFF));
        assert!(local_accept_error_is_transient(&e));
    }
}

/// Linux (and any desktop) system proxy sends HTTPS through the local HTTP CONNECT
/// port, not SOCKS. Split-tunnel must therefore fire on this path, not only SOCKS.
#[cfg(test)]
mod http_split_bypass_tests {
    use super::*;
    use crate::tls_util::{client_tls_config, ClientTlsParams, TlsClientProfile, TlsStack};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Mutex;

    pub(super) fn dummy_http_cfg() -> Arc<ClientCfg> {
        let tls = client_tls_config(&ClientTlsParams {
            insecure: true,
            profile: TlsClientProfile::Default,
            pinned_certs_pem: None,
        })
        .expect("tls");
        Arc::new(ClientCfg {
            route: crate::yb_mesh::ServerRoute::Direct,
            force_tunnel: false,
            server_host: "127.0.0.1".into(),
            server_port: 1,
            sni: "localhost".into(),
            token: "t".into(),
            insecure_tls: true,
            tls,
            max_pad: 0,
            junk_frames: 0,
            early_ws_frames: 0,
            psk: None,
            decoy_max: 0,
            ws_host: None,
            ws_origin: None,
            ws_user_agent: None,
            ws_accept_language: None,
            ws_extra_headers: Arc::new(Vec::new()),
            max_ws_binary: 65535,
            ws_ping_secs: 0,
            ws_ping_jitter_percent: 0,
            ws_binary_send_jitter_ms: 0,
            ws_jitter_min_ms: 0,
            ws_jitter_max_ms: 0,
            udp_mux_max_pad: 0,
            udp_mux_max_ws_binary: 65535,
            udp_mux_reply_timeout_secs: 1,
            tls_profile: TlsClientProfile::Default,
            ws_path: "/ws".into(),
            use_tcp_mux: true,
            pad_mode: PadMode::Adaptive,
            dummy_interval_secs: 0,
            decoy_gets: false,
            decoy_gets_interval_secs: 0,
            decoy_gets_paths: Vec::new(),
            proto: 3,
            proto_domain: String::new(),
            reality_target: None,
            reality_public_key: None,
            reality_short_id: None,
            decoy_mode: DecoyMode::default(),
            desync_mode: DesyncMode::default(),
            tcp_fooling: TcpFooling::default(),
            tls_fragment: false,
            ws_parallel: 1,
            mux_window_mib: tcp_mux::MuxWindow::default(),
            idle_decoy_secs: 0,
            activity: None,
            socks_auth: None,
            socks_bind: "127.0.0.1:0".into(),
            tls_stack: TlsStack::Rustls,
            pinned_certs_pem: None,
        })
    }

    #[tokio::test]
    async fn profile_probe_forces_tunnel_even_for_bypassed_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (_client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut stream, _) = accepted.unwrap();
        let mut cfg = dummy_http_cfg();
        let normal = resolve_domain_split_route(&cfg, "127.0.0.1", 80, &mut stream, vec![1, 2], false).await;
        assert!(normal.direct);
        Arc::make_mut(&mut cfg).force_tunnel = true;
        let probe = resolve_domain_split_route(&cfg, "127.0.0.1", 80, &mut stream, vec![1, 2], false).await;
        assert!(!probe.direct);
        assert_eq!(probe.prefetch, vec![1, 2]);
    }

    #[tokio::test]
    async fn http_connect_empty_bypass_list_localhost_direct() {
        crate::domain_route::set_bypass_domains(&[]);

        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin addr");
        let proxy = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = proxy.local_addr().expect("proxy addr");

        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.expect("origin accept");
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.expect("origin read");
            assert_eq!(&buf[..n], b"ping");
            s.write_all(b"pong").await.expect("origin write");
        });

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(proxy_addr)
                .await
                .expect("client connect");
            let req = format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin_addr.port(),
                origin_addr.port()
            );
            s.write_all(req.as_bytes()).await.expect("client CONNECT");
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).await.expect("client read 200");
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(
                resp.contains("200"),
                "HTTP CONNECT to 127.0.0.1 should reply 200, got {resp:?}"
            );
            s.write_all(b"ping").await.expect("client ping");
            let n = s.read(&mut buf).await.expect("client pong");
            assert_eq!(&buf[..n], b"pong");
        });

        let (local, _) = proxy.accept().await.expect("proxy accept");
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let session = SessionGuard::new(shutdown_rx);
        let mux: TcpMuxSlot = Arc::new(Mutex::new(None));
        let handled = tokio::time::timeout(
            Duration::from_secs(3),
            handle_http_peer(local, dummy_http_cfg(), mux, session),
        )
        .await;
        crate::domain_route::set_bypass_domains(&[]);
        handled
            .expect("timed out — HTTP CONNECT to 127.0.0.1 waited on mux with empty bypass list")
            .expect("handle_http_peer");
        client.await.expect("client");
        origin_task.await.expect("origin");
    }

    #[tokio::test]
    async fn http_connect_split_bypass_reaches_origin_directly() {
        crate::domain_route::set_bypass_domains(&["localhost".into()]);

        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin addr");
        let proxy = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = proxy.local_addr().expect("proxy addr");

        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.expect("origin accept");
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.expect("origin read");
            assert_eq!(&buf[..n], b"ping");
            s.write_all(b"pong").await.expect("origin write");
        });

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(proxy_addr)
                .await
                .expect("client connect");
            let req = format!(
                "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
                origin_addr.port(),
                origin_addr.port()
            );
            s.write_all(req.as_bytes()).await.expect("client CONNECT");
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).await.expect("client read 200");
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(
                resp.contains("200"),
                "HTTP CONNECT bypass should reply 200, got {resp:?}"
            );
            s.write_all(b"ping").await.expect("client ping");
            let n = s.read(&mut buf).await.expect("client pong");
            assert_eq!(&buf[..n], b"pong");
        });

        let (local, _) = proxy.accept().await.expect("proxy accept");
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let session = SessionGuard::new(shutdown_rx);
        let mux: TcpMuxSlot = Arc::new(Mutex::new(None));
        let handled = tokio::time::timeout(
            Duration::from_secs(3),
            handle_http_peer(local, dummy_http_cfg(), mux, session),
        )
        .await;
        crate::domain_route::set_bypass_domains(&[]);
        handled
            .expect("timed out — HTTP CONNECT stayed on the tunnel instead of bypassing")
            .expect("handle_http_peer");
        client.await.expect("client");
        origin_task.await.expect("origin");
    }

    #[tokio::test]
    async fn http_forward_split_bypass_reaches_origin_directly() {
        crate::domain_route::set_bypass_domains(&["localhost".into()]);

        let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
        let origin_addr = origin.local_addr().expect("origin addr");
        let proxy = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let proxy_addr = proxy.local_addr().expect("proxy addr");

        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.expect("origin accept");
            let mut buf = vec![0u8; 256];
            let n = s.read(&mut buf).await.expect("origin read");
            let got = String::from_utf8_lossy(&buf[..n]);
            assert!(got.starts_with("GET /x HTTP/1.1"), "got {got:?}");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("origin write");
        });

        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(proxy_addr)
                .await
                .expect("client connect");
            let req = format!(
                "GET http://localhost:{}/x HTTP/1.1\r\nHost: localhost\r\n\r\n",
                origin_addr.port()
            );
            s.write_all(req.as_bytes()).await.expect("client GET");
            let mut buf = vec![0u8; 256];
            let n = s.read(&mut buf).await.expect("client read");
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200") && resp.contains("ok"), "got {resp:?}");
        });

        let (local, _) = proxy.accept().await.expect("proxy accept");
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let session = SessionGuard::new(shutdown_rx);
        let mux: TcpMuxSlot = Arc::new(Mutex::new(None));
        let handled = tokio::time::timeout(
            Duration::from_secs(3),
            handle_http_peer(local, dummy_http_cfg(), mux, session),
        )
        .await;
        crate::domain_route::set_bypass_domains(&[]);
        handled
            .expect("timed out — HTTP forward stayed on the tunnel instead of bypassing")
            .expect("handle_http_peer");
        client.await.expect("client");
        origin_task.await.expect("origin");
    }
}

#[cfg(test)]
mod mux_startup_tests {
    use super::*;
    use futures_util::stream::FuturesUnordered;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Dropped(Arc<AtomicUsize>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn profile_probe_mux_connect_does_not_block_another_client() {
        let (_stop, shutdown) = watch::channel(false);
        let active = SessionGuard::new(shutdown.clone());
        let probe = SessionGuard::new(shutdown.clone());
        let _active_connect = active.mux_connect_serial.lock().await;
        let slot: TcpMuxSlot = Arc::new(Mutex::new(None));
        let mut shutdown = shutdown;
        let guard = timeout(Duration::from_secs(1), wait_for_mux_connect(&probe, &slot, &mut shutdown))
            .await.expect("separate client connect must not wait for active client").unwrap();
        assert!(guard.is_some());
    }

    #[tokio::test]
    async fn mux_startup_waiter_observes_first_ready_while_fill_holds_serial() {
        let slot: TcpMuxSlot = Arc::new(Mutex::new(None));
        let (_stop, shutdown) = watch::channel(false);
        let session = SessionGuard::new(shutdown.clone());
        let serial = session.mux_connect_serial.clone().lock_owned().await;
        let task_session = session.clone();
        let task_slot = slot.clone();
        let task = tokio::spawn(async move {
            let mut shutdown = shutdown;
            wait_for_mux_connect(&task_session, &task_slot, &mut shutdown)
                .await
                .unwrap()
                .is_none()
        });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        let (client, _server) = tokio::io::duplex(4096);
        let ws = WebSocketStream::from_raw_socket(
            client,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let cfg = MuxClientConfig {
            mux_window_mib: tcp_mux::MuxWindow::default(),
            max_pad: 0,
            decoy_max: 0,
            max_ws_binary: 65536,
            ws_ping_secs: 0,
            ws_ping_jitter_percent: 0,
            ws_binary_send_jitter_ms: 0,
            ws_jitter_min_ms: 0,
            ws_jitter_max_ms: 0,
            transport_v2: false,
            pad_mode: PadMode::Random,
            dummy_interval_secs: 0,
            activity: None,
        };
        let (_session_stop, session_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut current = slot.lock().await;
        let connected =
            tcp_mux::spawn_tcp_mux_client(ws, None, cfg, slot.clone(), session_rx, &mut tasks);
        *current = Some(TcpMuxSessionPool::from_sessions(vec![connected]));
        drop(current);
        session.mux_ready.notify_waiters();
        let result = timeout(Duration::from_secs(1), task).await;
        for task in tasks {
            task.abort();
        }
        // The secondary connection group still owns the lock throughout this assertion.
        assert!(result.unwrap().unwrap());
        drop(serial);
    }

    #[tokio::test]
    async fn mux_fill_rejects_stale_generation_and_drops_ready_resource() {
        let original = TcpMuxSessionPool::new_empty();
        let expected = original.sessions.clone();
        let mut ended = original.ended.subscribe();
        let slot = Arc::new(Mutex::new(Some(TcpMuxSessionPool::new_empty())));
        let (_stop, mut shutdown) = watch::channel(false);
        let drops = Arc::new(AtomicUsize::new(0));
        let resource = Dropped(drops.clone());
        let mut pending = FuturesUnordered::new();
        pending.push(async move { Ok(resource) });
        assert!(
            next_pool_mux_ready(&mut pending, &mut shutdown, &mut ended, &slot, &expected)
                .await
                .is_none()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!Arc::ptr_eq(
            &slot.lock().await.as_ref().unwrap().sessions,
            &expected
        ));
    }

    #[tokio::test]
    async fn mux_fill_last_session_end_cancels_stalled_attempt_and_releases_serial() {
        let pool = TcpMuxSessionPool::new_empty();
        let expected = pool.sessions.clone();
        let mut ended = pool.ended.subscribe();
        let slot = Arc::new(Mutex::new(Some(pool)));
        let (_stop, mut shutdown) = watch::channel(false);
        let drops = Arc::new(AtomicUsize::new(0));
        let resource = Dropped(drops.clone());
        let task_slot = slot.clone();
        let serial = Arc::new(Mutex::new(()));
        let guard = serial.clone().lock_owned().await;
        let task = tokio::spawn(async move {
            let _guard = guard;
            let mut pending = FuturesUnordered::new();
            pending.push(async move {
                let _resource = resource;
                std::future::pending::<anyhow::Result<usize>>().await
            });
            assert!(next_pool_mux_ready(
                &mut pending,
                &mut shutdown,
                &mut ended,
                &task_slot,
                &expected
            )
            .await
            .is_none());
        });
        tokio::task::yield_now().await;
        // Real removal/clear path signals the fill task even without another handshake result.
        tcp_mux::remove_mux_session(&slot, 1).await;
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(serial.try_lock().is_ok());
        assert!(slot.lock().await.is_none());
    }

    #[tokio::test]
    async fn mux_batch_first_ready_partial_failure_and_cancellation() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut senders = Vec::new();
        let mut pending = FuturesUnordered::new();
        for _ in 0..4 {
            let (tx, rx) = tokio::sync::oneshot::channel::<anyhow::Result<usize>>();
            senders.push(tx);
            let resource = Dropped(drops.clone());
            pending.push(async move {
                let _resource = resource;
                rx.await.unwrap()
            });
        }
        let (_stop, mut shutdown) = watch::channel(false);
        // First-created attempt is stalled; later successes must become usable.
        senders.remove(2).send(Ok(2)).unwrap();
        assert_eq!(
            timeout(
                Duration::from_secs(1),
                next_mux_ready(&mut pending, &mut shutdown)
            )
            .await
            .unwrap()
            .unwrap(),
            2
        );
        assert_eq!(pending.len(), 3);
        senders
            .remove(0)
            .send(Err(anyhow::anyhow!("failed peer")))
            .unwrap();
        senders.remove(1).send(Ok(3)).unwrap();
        assert_eq!(
            next_mux_ready(&mut pending, &mut shutdown).await.unwrap(),
            3
        );
        drop(pending);
        assert_eq!(drops.load(Ordering::SeqCst), 4);
        assert!(senders.pop().unwrap().is_closed());
    }

    #[tokio::test]
    async fn mux_batch_shutdown_and_cancelled_first_caller_drop_pending() {
        for shutdown_first in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let (stop, mut shutdown) = watch::channel(false);
            let resource = Dropped(drops.clone());
            let task = tokio::spawn(async move {
                let mut pending = FuturesUnordered::new();
                pending.push(async move {
                    let _resource = resource;
                    std::future::pending::<anyhow::Result<usize>>().await
                });
                next_mux_ready(&mut pending, &mut shutdown).await
            });
            tokio::task::yield_now().await;
            if shutdown_first {
                stop.send(true).unwrap();
                assert!(timeout(Duration::from_secs(1), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_err());
            } else {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            }
            assert_eq!(drops.load(Ordering::SeqCst), 1);
        }
    }
}
