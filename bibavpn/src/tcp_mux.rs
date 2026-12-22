//! Multiplex many TCP streams over one WebSocket (after `MUX_OPEN_MAGIC`).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Duration;
use tokio_tungstenite::WebSocketStream;
use tracing::info;

use crate::crypto_layer::SessionCrypto;
use crate::frame::PadMode;
use crate::protocol::encode_atyp_host_port;
use crate::retry::{ServerWsOutTiming, WsSendJitter};

#[path = "tcp_mux_flow.rs"]
mod flow;

pub type SharedCrypto = Arc<SessionCrypto>;

pub const MUX_OPEN_MAGIC: &[u8] = b"BIBA\x01MUXO\x00";

pub const MUX_FLAG_OPEN: u8 = 0x01;
pub const MUX_FLAG_DATA: u8 = 0x02;
pub const MUX_FLAG_CLOSE: u8 = 0x04;
pub const MUX_FLAG_RST: u8 = 0x08;
pub const MUX_FLAG_WIN: u8 = 0x10;

const MIB: u32 = 1024 * 1024;
pub const MUX_INITIAL_WINDOW: u32 = 2 * MIB;
const MAX_ADAPTIVE_WINDOW: u32 = 4 * MIB;

/// Omitted windows start at 2 MiB and may grow to 4 MiB. Explicit values are fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(try_from = "u8")]
pub struct MuxWindow {
    initial: u32,
    adaptive: bool,
}

impl Default for MuxWindow {
    fn default() -> Self {
        Self {
            initial: MUX_INITIAL_WINDOW,
            adaptive: true,
        }
    }
}

impl TryFrom<u8> for MuxWindow {
    type Error = String;
    fn try_from(mib: u8) -> Result<Self, Self::Error> {
        if (1..=4).contains(&mib) {
            Ok(Self {
                initial: u32::from(mib) * MIB,
                adaptive: false,
            })
        } else {
            Err("mux-window-mib must be between 1 and 4".into())
        }
    }
}

impl std::str::FromStr for MuxWindow {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .parse::<u8>()
            .map_err(|_| "mux-window-mib must be between 1 and 4".to_owned())?
            .try_into()
    }
}

impl MuxWindow {
    pub fn bytes(self) -> u32 {
        self.initial
    }
}

/// Returned when the mux WebSocket writer task stopped (e.g. reconnect).
#[derive(Debug)]
pub struct MuxWriterStopped;

impl std::fmt::Display for MuxWriterStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("tcp mux writer stopped")
    }
}

impl std::error::Error for MuxWriterStopped {}

/// The live session cannot reserve another stream; existing streams are healthy.
#[derive(Debug, thiserror::Error)]
#[error("mux session admission capacity exhausted")]
pub struct MuxSessionFull;

/// No OPEN was sent. The caller can use a dedicated tunnel with OPEN_STATUS.
#[derive(Debug, thiserror::Error)]
#[error("mux peer does not support TCP connect confirmation")]
pub(crate) struct MuxConfirmationUnsupported;

pub fn is_mux_open(data: &[u8]) -> bool {
    data == MUX_OPEN_MAGIC
}

pub fn encode_mux_open() -> Vec<u8> {
    MUX_OPEN_MAGIC.to_vec()
}

pub fn encode_mux_record(stream_id: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + 1 + 4 + payload.len());
    write_mux_record_to(&mut v, stream_id, flags, payload);
    v
}

/// Append a mux record header + payload into an existing buffer (avoids extra allocation).
pub fn write_mux_record_to(buf: &mut Vec<u8>, stream_id: u32, flags: u8, payload: &[u8]) {
    buf.extend_from_slice(&stream_id.to_be_bytes());
    buf.push(flags);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
}

fn mux_record_header(data: &[u8]) -> anyhow::Result<(u32, u8)> {
    if data.len() < 9 {
        anyhow::bail!("short mux record");
    }
    let stream_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let flags = data[4];
    let plen = u32::from_be_bytes([data[5], data[6], data[7], data[8]]) as usize;
    let total = 9usize.saturating_add(plen);
    if data.len() < total {
        anyhow::bail!("truncated mux payload");
    }
    if data.len() != total {
        anyhow::bail!("mux record length mismatch (trailing bytes)");
    }
    Ok((stream_id, flags))
}

pub fn decode_mux_record(data: &[u8]) -> anyhow::Result<(u32, u8, Vec<u8>)> {
    let (sid, flags) = mux_record_header(data)?;
    Ok((sid, flags, data[9..].to_vec()))
}

/// Slice a validated mux record; its payload retains the complete backing allocation.
pub fn decode_mux_record_bytes(data: bytes::Bytes) -> anyhow::Result<(u32, u8, bytes::Bytes)> {
    let (sid, flags) = mux_record_header(&data)?;
    Ok((sid, flags, data.slice(9..)))
}

pub fn decode_mux_open_target(payload: &[u8]) -> anyhow::Result<(String, u16)> {
    let (h, p, n) = crate::protocol::decode_atyp_host_port(payload)?;
    if n != payload.len() {
        anyhow::bail!("trailing junk in mux open target");
    }
    Ok((h, p))
}

pub fn encode_mux_open_target(host: &str, port: u16) -> anyhow::Result<Vec<u8>> {
    let mut v = Vec::new();
    encode_atyp_host_port(host, port, &mut v)?;
    Ok(v)
}

#[derive(Clone)]
pub struct MuxClientConfig {
    pub mux_window_mib: MuxWindow,
    pub max_pad: u8,
    pub decoy_max: u8,
    pub max_ws_binary: usize,
    pub ws_ping_secs: u64,
    pub ws_ping_jitter_percent: u8,
    pub ws_binary_send_jitter_ms: u8,
    /// Outbound delay range in ms; when both 0, only `ws_binary_send_jitter_ms` is used.
    pub ws_jitter_min_ms: u8,
    pub ws_jitter_max_ms: u8,
    /// BibaV2 AEAD outer framing (set from `spawn_tcp_mux_client`).
    pub transport_v2: bool,
    pub pad_mode: PadMode,
    /// Idle empty padded frames on the shared mux WSS (0 = off).
    pub dummy_interval_secs: u64,
    /// When set, update on each mux read/write of payload (for idle decoy, etc.).
    pub activity: Option<Arc<crate::activity::ActivityTracker>>,
}

impl MuxClientConfig {
    fn send_jitter(&self) -> WsSendJitter {
        WsSendJitter {
            min_ms: self.ws_jitter_min_ms,
            max_ms: self.ws_jitter_max_ms,
            legacy_0_to_max: self.ws_binary_send_jitter_ms,
        }
    }
}

/// The bridge did not take ownership of the socket. Only retry pre-OPEN failures.
pub struct MuxOpenStreamDropped<S = TcpStream> {
    pub local: S,
    pub err: anyhow::Error,
}

/// A shared, byte-bounded mux session.
#[derive(Clone)]
pub struct TcpMuxClientHandle {
    endpoint: Arc<flow::Endpoint>,
}

impl TcpMuxClientHandle {
    pub async fn open_stream<S>(
        &self,
        local: S,
        host: String,
        port: u16,
        mut tcp_uplink_prefix: Vec<u8>,
    ) -> Result<(), MuxOpenStreamDropped<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.endpoint
            .open_stream(local, &host, port, &mut tcp_uplink_prefix, None)
            .await
    }

    /// Reply to the local proxy handshake after the peer connects, before either pump starts.
    pub(crate) async fn open_confirmed<S>(
        &self,
        local: S,
        host: &str,
        port: u16,
        prefix: &mut Vec<u8>,
        reply: crate::local_client::ConnectReply,
    ) -> Result<(), MuxOpenStreamDropped<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.endpoint
            .open_stream(
                local,
                host,
                port,
                prefix,
                Some((reply, crate::local_client::OPEN_STATUS_WAIT)),
            )
            .await
    }
}

static TCP_MUX_SESSION_GEN: AtomicU64 = AtomicU64::new(1);

/// One or more parallel client→server WSS links, each a full `MUX_OPEN` session.
pub struct TcpMuxSessionPool {
    pub sessions: Arc<Mutex<Vec<(u64, TcpMuxClientHandle)>>>,
    next: AtomicUsize,
    /// Updated under the slot lock. Zero after publication ends this pool's lifetime.
    pub(crate) size: watch::Sender<usize>,
}

impl TcpMuxSessionPool {
    pub fn new_empty() -> Self {
        Self::from_sessions(Vec::new())
    }

    pub fn from_sessions(sessions: Vec<(u64, TcpMuxClientHandle)>) -> Self {
        Self {
            size: watch::channel(sessions.len()).0,
            sessions: Arc::new(Mutex::new(sessions)),
            next: AtomicUsize::new(0),
        }
    }

    /// Prefer admissible sessions, then fewer reserved streams and less queued output.
    /// Ties rotate. A full healthy fallback keeps admission errors distinct from a dead pool.
    /// This snapshot does not reserve capacity; `open_stream` remains the admission authority.
    pub async fn pick(&self) -> Option<TcpMuxClientHandle> {
        self.pick_excluding(&[]).await.map(|(_, handle)| handle)
    }

    pub(crate) async fn pick_excluding(&self, excluded: &[u64]) -> Option<(u64, TcpMuxClientHandle)> {
        let g = self.sessions.lock().await;
        let n = g.len();
        if n == 0 {
            return None;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        (0..n)
            .map(|offset| &g[(start + offset) % n])
            .filter(|(id, _)| !excluded.contains(id))
            .filter_map(|entry| entry.1.endpoint.load().map(|load| (load, entry)))
            .min_by_key(|(load, _)| *load)
            .map(|(_, entry)| entry.clone())
    }
}

pub type TcpMuxClientSlot = Arc<tokio::sync::Mutex<Option<TcpMuxSessionPool>>>;

/// Prune only stopped endpoints: a failed OPEN must not discard healthy siblings.
pub(crate) async fn prune_stopped_mux_sessions(slot: &TcpMuxClientSlot) {
    let mut current = slot.lock().await;
    let Some(pool) = current.as_ref() else { return };
    let mut sessions = pool.sessions.lock().await;
    let before = sessions.len();
    sessions.retain(|(_, handle)| handle.endpoint.load().is_some());
    if sessions.len() != before {
        pool.size.send_replace(sessions.len());
    }
    if sessions.is_empty() {
        drop(sessions);
        *current = None;
    }
}

/// Remove one dead outer WSS; clear slot if that was the last session.
pub async fn remove_mux_session(slot: &TcpMuxClientSlot, session_id: u64) {
    let mut g = slot.lock().await;
    let Some(pool) = g.as_mut() else {
        return;
    };
    let mut v = pool.sessions.lock().await;
    let before = v.len();
    v.retain(|(id, _)| *id != session_id);
    if v.len() != before {
        pool.size.send_replace(v.len());
    }
    if v.is_empty() {
        drop(v);
        *g = None;
        info!("tcp mux: all {before} session(s) ended; slot cleared for reconnect");
    } else {
        info!(
            "tcp mux session {session_id} closed; {} session(s) remain",
            v.len()
        );
    }
}

/// Server: after `MUX_OPEN`, dispatch logical streams.
#[allow(clippy::too_many_arguments)]
pub async fn bridge_ws_tcp_mux_server<S>(
    ws: WebSocketStream<S>,
    max_pad: u8,
    decoy_max: u8,
    crypto: Option<SharedCrypto>,
    max_ws_binary: usize,
    ws_ping_secs: u64,
    ws_ping_jitter_percent: u8,
    ws_binary_send_jitter_ms: u8,
    ws_jitter_min_ms: u8,
    ws_jitter_max_ms: u8,
    pad_mode: PadMode,
    dummy_interval_secs: u64,
    server_out_timing: ServerWsOutTiming,
    mux_connect_timeout: Duration,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    bridge_ws_tcp_mux_server_with_window(
        ws,
        max_pad,
        decoy_max,
        crypto,
        max_ws_binary,
        ws_ping_secs,
        ws_ping_jitter_percent,
        ws_binary_send_jitter_ms,
        ws_jitter_min_ms,
        ws_jitter_max_ms,
        pad_mode,
        dummy_interval_secs,
        server_out_timing,
        mux_connect_timeout,
        MuxWindow::default(),
    )
    .await
}

/// Server bridge with an explicitly bounded local receive window.
#[allow(clippy::too_many_arguments)]
pub async fn bridge_ws_tcp_mux_server_with_window<S>(
    ws: WebSocketStream<S>,
    max_pad: u8,
    decoy_max: u8,
    crypto: Option<SharedCrypto>,
    max_ws_binary: usize,
    ws_ping_secs: u64,
    ws_ping_jitter_percent: u8,
    ws_binary_send_jitter_ms: u8,
    ws_jitter_min_ms: u8,
    ws_jitter_max_ms: u8,
    pad_mode: PadMode,
    dummy_interval_secs: u64,
    server_out_timing: ServerWsOutTiming,
    mux_connect_timeout: Duration,
    mux_window_mib: MuxWindow,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let cfg = MuxClientConfig {
        mux_window_mib,
        max_pad,
        decoy_max,
        max_ws_binary,
        ws_ping_secs,
        ws_ping_jitter_percent,
        ws_binary_send_jitter_ms,
        ws_jitter_min_ms,
        ws_jitter_max_ms,
        transport_v2: crypto.is_some(),
        pad_mode,
        dummy_interval_secs,
        activity: None,
    };
    let endpoint = flow::Endpoint::new(false, cfg, server_out_timing);
    endpoint.run(ws, crypto, None, mux_connect_timeout).await
}

/// After `MUX_OPEN`, start the reader/writer and negotiate flow control once per session.
pub fn spawn_tcp_mux_client<S>(
    ws: WebSocketStream<S>,
    crypto: Option<SharedCrypto>,
    mut cfg: MuxClientConfig,
    tcp_mux_slot: TcpMuxClientSlot,
    shutdown: watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> (u64, TcpMuxClientHandle)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let session_id = TCP_MUX_SESSION_GEN.fetch_add(1, Ordering::Relaxed);
    cfg.transport_v2 = crypto.is_some();
    let endpoint = flow::Endpoint::new(true, cfg, ServerWsOutTiming::default());
    let running = endpoint.clone();
    tasks.push(tokio::spawn(async move {
        if let Err(e) = running
            .run(ws, crypto, Some(shutdown), Duration::from_secs(10))
            .await
        {
            tracing::debug!(target: "bibavpn_mux", session_id, "mux session ended: {e:#}");
        }
        remove_mux_session(&tcp_mux_slot, session_id).await;
    }));
    (session_id, TcpMuxClientHandle { endpoint })
}

#[cfg(test)]
mod decode_tests {
    use super::*;

    #[test]
    fn bytes_mux_decoder_preserves_backing_and_validates_lengths() {
        let wire = bytes::Bytes::from(encode_mux_record(7, MUX_FLAG_DATA, b"payload"));
        let start = wire.as_ptr().wrapping_add(9);
        let (sid, flags, payload) = decode_mux_record_bytes(wire.clone()).unwrap();
        assert_eq!((sid, flags), (7, MUX_FLAG_DATA));
        assert_eq!(payload.as_ref(), b"payload");
        assert_eq!(payload.as_ptr(), start);
        assert!(decode_mux_record_bytes(wire.slice(..wire.len() - 1)).is_err());
        assert!(decode_mux_record_bytes(bytes::Bytes::from_static(&[0; 8])).is_err());
        let empty = bytes::Bytes::from(encode_mux_record(1, MUX_FLAG_CLOSE, b""));
        assert!(decode_mux_record_bytes(empty).unwrap().2.is_empty());
        let mut extra = wire.to_vec();
        extra.push(0);
        assert!(decode_mux_record_bytes(extra.into()).is_err());
    }

    #[test]
    fn mux_record_rejects_trailing() {
        let mut v = encode_mux_record(3, MUX_FLAG_DATA, b"abc");
        v.push(9);
        assert!(decode_mux_record(&v).is_err());
    }

    #[test]
    fn mux_record_roundtrip() {
        let v = encode_mux_record(9, MUX_FLAG_OPEN, b"");
        let (sid, f, pl) = decode_mux_record(&v).unwrap();
        assert_eq!(sid, 9);
        assert_eq!(f, MUX_FLAG_OPEN);
        assert!(pl.is_empty());
    }
}

#[cfg(test)]
mod open_target_tests {
    use super::*;

    #[test]
    fn mux_open_target_domain_ipv4_ipv6() {
        for (host, port) in [
            ("example.com", 443u16),
            ("127.0.0.1", 8080),
            ("::1", 8443),
            ("2001:db8::53", 53),
        ] {
            let pl = encode_mux_open_target(host, port).unwrap();
            let (h, p) = decode_mux_open_target(&pl).unwrap();
            assert_eq!(h, host, "host {host}");
            assert_eq!(p, port, "port for {host}");
        }
    }

    #[test]
    fn mux_open_target_rejects_trailing() {
        let mut pl = encode_mux_open_target("h", 1).unwrap();
        pl.push(0);
        assert!(decode_mux_open_target(&pl).is_err());
    }

    #[test]
    fn mux_record_rejects_huge_declared_length_without_allocating() {
        let mut wire = encode_mux_record(1, MUX_FLAG_DATA, b"x");
        wire[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_mux_record(&wire).is_err());
        assert!(decode_mux_record_bytes(wire.into()).is_err());
    }

    #[test]
    fn mux_open_target_rejects_malformed_atyp() {
        assert!(decode_mux_open_target(&[]).is_err());
        assert!(decode_mux_open_target(&[3, 0xff, 0, 1]).is_err());
        assert!(decode_mux_open_target(&[1, 1, 2, 3]).is_err());
        assert!(decode_mux_open_target(&[4, 0, 0]).is_err());
        assert!(decode_mux_open_target(&[9, 0, 0]).is_err());
    }

    #[test]
    fn mux_record_large_payload_roundtrip() {
        let payload = vec![0xABu8; 4096];
        let wire = encode_mux_record(99, MUX_FLAG_DATA, &payload);
        let (sid, flags, out) = decode_mux_record(&wire).unwrap();
        assert_eq!(sid, 99);
        assert_eq!(flags, MUX_FLAG_DATA);
        assert_eq!(out, payload);
    }
}
