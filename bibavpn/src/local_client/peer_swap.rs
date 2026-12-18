//! Manual throughput trials. Every candidate owns one isolated mesh identity and
//! its authenticated mux; promotion transfers that exact generation to listeners.
use super::*;
use crate::yb_mesh::{MeshNode, MeshPeerSwapResult, ServerRoute};
use std::net::SocketAddrV6;
use std::sync::{LazyLock, RwLock, Weak};
use tokio::io::AsyncWriteExt;

const CANDIDATE_BUDGET: Duration = Duration::from_secs(22);
const SCAN_BUDGET: Duration = Duration::from_secs(110);
const DOWNLOAD_BUDGET: Duration = Duration::from_secs(6);
const DRAIN_BUDGET: Duration = Duration::from_secs(15);
const MIN_GAIN: f64 = 0.15;
const PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
const MIN_PAYLOAD_BYTES: usize = 128 * 1024;
const TEST_HOST: &str = "speed.cloudflare.com";

type UdpSlot = Arc<Mutex<Option<UdpMuxHandle>>>;
static ACTIVE: LazyLock<StdMutex<Weak<ActiveClient>>> = LazyLock::new(|| StdMutex::new(Weak::new()));

pub(super) struct Generation {
    pub cfg: Arc<ClientCfg>,
    pub tcp: TcpMuxSlot,
    pub udp: UdpSlot,
    pub session: SessionGuard,
    stop: watch::Sender<bool>,
    peer: String,
}

impl Generation {
    pub fn new(cfg: Arc<ClientCfg>, peer: String) -> Arc<Self> {
        let (stop, shutdown) = watch::channel(false);
        Arc::new(Self {
            cfg, peer, stop,
            tcp: Arc::new(Mutex::new(None)),
            udp: Arc::new(Mutex::new(None)),
            session: SessionGuard::new(shutdown),
        })
    }

    fn stop(&self) {
        self.stop.send_replace(true);
        abort_session_tasks_sync(&self.session);
    }

    async fn close(&self) {
        self.stop();
        if let ServerRoute::Mesh { node, .. } = &self.cfg.route {
            node.shutdown().await;
        }
    }
}

impl Drop for Generation {
    fn drop(&mut self) { self.stop(); }
}

pub(super) struct ActiveClient {
    endpoint: Option<SocketAddrV6>,
    current: RwLock<Arc<Generation>>,
    decoy_route: Arc<RwLock<ServerRoute>>,
    shutdown: watch::Receiver<bool>,
    cancel: watch::Sender<bool>,
    stopped: AtomicBool,
    serial: Mutex<()>,
    // Keep at most three cores (current, best candidate, trial). A new scan
    // must wait for the previous generation's full drain period.
    retiring: Mutex<Option<Arc<Generation>>>,
    root: SessionGuard,
}

pub(super) struct Registration(pub Arc<ActiveClient>);

impl ActiveClient {
    pub fn new(
        current: Arc<Generation>,
        decoy_route: Arc<RwLock<ServerRoute>>,
        shutdown: watch::Receiver<bool>,
        root: SessionGuard,
        register: bool,
    ) -> Registration {
        let endpoint = match &current.cfg.route {
            ServerRoute::Mesh { endpoint, .. } => Some(*endpoint),
            _ => None,
        };
        let (cancel, _) = watch::channel(false);
        let client = Arc::new(Self {
            endpoint, current: RwLock::new(current), decoy_route, shutdown, cancel,
            stopped: AtomicBool::new(false), serial: Mutex::new(()),
            retiring: Mutex::new(None), root,
        });
        if register && endpoint.is_some() {
            *ACTIVE.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&client);
        }
        Registration(client)
    }

    pub fn snapshot(&self) -> Arc<Generation> {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn ensure_running(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.stopped.load(Ordering::Acquire) && !*self.shutdown.borrow()
            && !self.root.stopped.load(Ordering::SeqCst), "mesh peer scan cancelled: VPN stopped");
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.0.stopped.store(true, Ordering::Release);
        self.0.cancel.send_replace(true);
        self.0.snapshot().stop();
        if let Ok(mut retiring) = self.0.retiring.try_lock() {
            if let Some(old) = retiring.take() { old.stop(); }
        }
    }
}

pub(crate) async fn swap_active_mesh_peer(endpoint: &str) -> anyhow::Result<MeshPeerSwapResult> {
    let endpoint = crate::yb_mesh::parse_endpoint(endpoint)?;
    let active = ACTIVE.lock().ok().and_then(|active| active.upgrade())
        .context("no active mesh VPN session")?;
    anyhow::ensure!(active.endpoint == Some(endpoint), "mesh VPN exit changed");
    active.ensure_running()?;
    // Reject concurrent manual scans instead of queueing a second scan that could
    // outlive the UI request or make an already returned selection stale.
    let _serial = active.serial.try_lock().map_err(|_| anyhow::anyhow!("mesh peer scan already running"))?;
    let mut shutdown = active.shutdown.clone();
    let mut cancelled = active.cancel.subscribe();
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stop| *stop) => anyhow::bail!("mesh peer scan cancelled: VPN stopped"),
        _ = cancelled.wait_for(|stop| *stop) => anyhow::bail!("mesh peer scan cancelled: VPN stopped"),
        result = timeout(SCAN_BUDGET, scan(&active, endpoint)) => {
            result.context("mesh peer scan timed out; current route retained")?
        }
    }
}

/// A saved peer is isolated during normal startup. If it is unavailable, release
/// that core before trying the bootstrap mesh pool; the public VPN IP is never
/// used as a fallback. The caller also selects against the VPN stop signal.
pub(super) async fn connect_preferred_or_bootstrap(initial: Arc<Generation>) -> anyhow::Result<Arc<Generation>> {
    let preferred = timeout(Duration::from_secs(6), connect_tcp_mux_handle_attempts(
        &initial.cfg, &initial.tcp, 1, &initial.session,
    )).await;
    if matches!(preferred, Ok(Ok(()))) { return Ok(initial); }
    initial.close().await;
    let endpoint = match &initial.cfg.route {
        ServerRoute::Mesh { endpoint, .. } => *endpoint,
        _ => anyhow::bail!("preferred peer recovery requires a mesh exit"),
    };
    let node = Arc::new(MeshNode::start(crate::yb_mesh::bootstrap_peers(), vec![]).await?);
    let mut cfg = (*initial.cfg).clone();
    cfg.route = ServerRoute::Mesh { node: node.clone(), endpoint };
    let fallback = Generation::new(Arc::new(cfg), String::new());
    timeout(Duration::from_secs(12), connect_tcp_mux_handle_attempts(
        &fallback.cfg, &fallback.tcp, 1, &fallback.session,
    )).await.context("preferred peer and bootstrap mesh startup timed out")??;
    Ok(fallback)
}

async fn measure_current(active: &ActiveClient, baseline: &Generation) -> anyhow::Result<f64> {
    let attempt = || timeout(Duration::from_secs(8), async {
        if !tcp_mux_slot_has_sessions(&baseline.tcp).await {
            connect_tcp_mux_handle_attempts(&baseline.cfg, &baseline.tcp, 1, &baseline.session).await?;
        }
        measure(baseline).await
    });
    if let Ok(Ok(speed)) = attempt().await {
        return Ok(speed);
    }
    active.ensure_running()?;
    attempt().await.context("current mesh route measurement timed out")?
}

async fn scan(active: &Arc<ActiveClient>, endpoint: SocketAddrV6) -> anyhow::Result<MeshPeerSwapResult> {
    anyhow::ensure!(active.retiring.lock().await.is_none(),
        "previous mesh connections are still draining; try again shortly");
    let baseline = active.snapshot();
    let baseline_mbps = measure_current(active, &baseline).await
        .context("could not measure the current mesh route; current route retained")?;
    let mut best: Option<(Arc<Generation>, f64)> = None;
    let mut peers = crate::yb_mesh::bootstrap_peers();
    peers.sort();
    peers.dedup();
    // Startup always honors a persisted peer even if it is absent from the
    // current bootstrap list. Its baseline already represents that exact route.
    peers.retain(|peer| peer != &baseline.peer);
    for peer in peers {
        active.ensure_running()?;
        match trial(&baseline.cfg, endpoint, peer.clone()).await {
            Ok((generation, mbps)) if beats_baseline(mbps, baseline_mbps)
                && best.as_ref().is_none_or(|(_, speed)| mbps > *speed) => {
                if let Some((previous, _)) = best.replace((generation, mbps)) {
                    previous.close().await;
                }
            }
            Ok((generation, _)) => generation.close().await,
            Err(error) => debug!(target: "bibavpn_mesh", %peer, "peer trial failed: {error:#}"),
        }
    }
    let (winner, mbps) = best.context("no peer improved download speed by at least 15%; current route retained")?;
    promote(active, &baseline, winner, mbps).await
}

fn beats_baseline(measured: f64, baseline: f64) -> bool {
    baseline.is_finite() && baseline > 0.0 && measured.is_finite()
        && measured >= baseline + baseline * MIN_GAIN
}

async fn trial(cfg: &Arc<ClientCfg>, endpoint: SocketAddrV6, peer: String) -> anyhow::Result<(Arc<Generation>, f64)> {
    let deadline = tokio::time::Instant::now() + CANDIDATE_BUDGET;
    let node = Arc::new(tokio::time::timeout_at(deadline, MeshNode::start_trial(peer.clone())).await.context("peer registration timed out")??);
    let mut cfg = (**cfg).clone();
    cfg.route = ServerRoute::Mesh { node, endpoint };
    let generation = Generation::new(Arc::new(cfg), peer);
    let result = tokio::time::timeout_at(deadline, async {
        let ready = prepare_mux_connection(&generation.cfg).await?;
        {
            let mut slot = generation.tcp.lock().await;
            let pool = TcpMuxSessionPool::new_empty();
            publish_mux_connection(ready, &generation.cfg, &generation.tcp, &generation.session, &pool).await;
            *slot = Some(pool);
        }
        let mbps = measure(&generation).await?;
        Ok::<_, anyhow::Error>(mbps)
    }).await.context("peer trial timed out").and_then(|result| result);
    match result {
        Ok(mbps) => Ok((generation, mbps)),
        Err(error) => { generation.close().await; Err(error) }
    }
}

async fn promote(
    active: &Arc<ActiveClient>,
    baseline: &Arc<Generation>,
    winner: Arc<Generation>,
    mbps: f64,
) -> anyhow::Result<MeshPeerSwapResult> {
    // The trial owns exactly one tested session. Keep it alive while publishing
    // the route and only start secondary handshakes for the winning generation.
    let _serial = winner.session.mux_connect_serial.lock().await;
    let slot = winner.tcp.lock().await;
    let pool = slot.as_ref().context("measured peer mux stopped before promotion")?;
    anyhow::ensure!(pool.pick().await.is_some(), "measured peer mux stopped before promotion");
    // Take all async locks before the final synchronous generation/cancel check.
    let old_slot = baseline.tcp.lock().await;
    let mut retiring = active.retiring.lock().await;
    let mut current = active.current.write().unwrap_or_else(|e| e.into_inner());
    active.ensure_running()?;
    anyhow::ensure!(Arc::ptr_eq(&current, baseline), "mesh VPN generation changed");
    let registered = ACTIVE.lock().ok().and_then(|active| active.upgrade());
    anyhow::ensure!(registered.as_ref().is_some_and(|registered| Arc::ptr_eq(registered, active)), "mesh VPN session changed");
    anyhow::ensure!(!winner.session.stopped.load(Ordering::SeqCst), "measured peer stopped");
    if let ServerRoute::Mesh { node, endpoint } = &winner.cfg.route {
        crate::yb_mesh::register_active(node, *endpoint);
        node.promote_trial();
    }
    *active.decoy_route.write().unwrap_or_else(|e| e.into_inner()) = winner.cfg.route.clone();
    // Exclude publication on the old slot until the switch is visible. Its
    // established streams keep the full drain period without any more dials.
    baseline.session.mux_retired.send_replace(true);
    *current = winner.clone();
    *retiring = Some(baseline.clone());
    let result = MeshPeerSwapResult { peer_uri: winner.peer.clone(), download_mbps: mbps };
    drop(current);
    drop(retiring);
    drop(old_slot);
    if winner.cfg.use_tcp_mux && winner.cfg.ws_parallel > 1 {
        let pending = mux_handshakes(&winner.cfg, usize::from(winner.cfg.ws_parallel.min(4) - 1));
        fill_mux_pool(&winner.cfg, &winner.tcp, &winner.session, pool, pending);
    }
    drop(slot);
    let old = baseline.clone();
    let client = Arc::downgrade(active);
    active.root.push_task(tokio::spawn(async move {
        tokio::time::sleep(DRAIN_BUDGET).await;
        if let Some(client) = client.upgrade() {
            let mut retiring = client.retiring.lock().await;
            if retiring.as_ref().is_some_and(|generation| Arc::ptr_eq(generation, &old)) {
                old.close().await;
                *retiring = None;
            }
        }
    }));
    Ok(result)
}

/// The TLS payload can only enter through an authenticated mux OPEN to the test
/// origin; it never consults split routing, proxy environment, or local bypass.
async fn measure(generation: &Generation) -> anyhow::Result<f64> {
    let handle = {
        let slot = generation.tcp.lock().await;
        slot.as_ref().context("peer has no prepared mux")?.pick().await.context("peer mux stopped")?
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (client, accepted) = tokio::try_join!(TcpStream::connect(address), listener.accept())?;
    let (local, _) = accepted;
    handle.open_stream(local, TEST_HOST.to_owned(), 443, vec![]).await.map_err(|error| error.err)?;
    // Origin trust is independent of the VPN server's lab/insecure/pinned leaf.
    // Keep normal public HTTPS verification and force HTTP/1.1 for this parser.
    let tls = client_tls_config(&ClientTlsParams {
        insecure: false, profile: generation.cfg.tls_profile, pinned_certs_pem: None,
    })?;
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let domain = ServerName::try_from(TEST_HOST.to_owned())?;
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(domain, client).await?;
    let request = format!("GET /__down?bytes={PAYLOAD_BYTES} HTTP/1.1\r\nHost: {TEST_HOST}\r\nAccept: application/octet-stream\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    receive_measurement(&mut stream, PAYLOAD_BYTES, MIN_PAYLOAD_BYTES, DOWNLOAD_BUDGET).await
}

async fn receive_measurement<R: AsyncRead + Unpin>(
    stream: &mut R, expected: usize, minimum: usize, budget: Duration,
) -> anyhow::Result<f64> {
    // Read a bounded header without consuming payload: the timed interval starts
    // with useful bytes, excluding mesh bootstrap, TLS and HTTP setup latency.
    let mut header = Vec::with_capacity(1024);
    while !header.ends_with(b"\r\n\r\n") {
        anyhow::ensure!(header.len() < 16 * 1024, "throughput response headers too large");
        header.push(stream.read_u8().await?);
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    anyhow::ensure!(response.parse(&header)?.is_complete() && response.code == Some(200), "throughput origin did not return HTTP 200");
    let length = response.headers.iter().find(|h| h.name.eq_ignore_ascii_case("content-length"))
        .context("throughput origin omitted content length")?;
    let length: usize = std::str::from_utf8(length.value)?.trim().parse()?;
    anyhow::ensure!(length == expected, "throughput origin returned an unexpected payload length");
    anyhow::ensure!(!response.headers.iter().any(|h| h.name.eq_ignore_ascii_case("transfer-encoding")
        || (h.name.eq_ignore_ascii_case("content-encoding") && h.value != b"identity")), "encoded throughput response is unsupported");
    let started = tokio::time::Instant::now();
    let deadline = started + budget;
    let mut received = 0;
    let mut buffer = [0u8; 32 * 1024];
    while received < expected {
        let capacity = buffer.len().min(expected - received);
        let bytes = match tokio::time::timeout_at(deadline, stream.read(&mut buffer[..capacity])).await {
            Ok(result) => result?,
            Err(_) => break,
        };
        anyhow::ensure!(bytes != 0, "throughput origin truncated payload");
        received += bytes;
    }
    anyhow::ensure!(received >= minimum, "throughput trial received insufficient useful payload");
    Ok(received as f64 * 8.0 / started.elapsed().as_secs_f64().max(0.000_001) / 1_000_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::protocol::Role;

    static REGISTRY_TEST: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

    #[test]
    fn only_a_useful_faster_measurement_can_replace_a_route() {
        for value in [0.0, -1.0, f64::NAN, f64::INFINITY, 2.0, 3.0] {
            assert!(!beats_baseline(value, 3.0));
        }
        assert!(beats_baseline(30.0, 3.0));
        assert!(!beats_baseline(100.0, 0.0));
        assert!(!beats_baseline(114.9, 100.0));
        assert!(beats_baseline(115.0, 100.0));
        assert!(beats_baseline(1.15, 1.0));
        assert_eq!(crate::yb_mesh::connection_peers(" tcp://selected:1234 "), vec!["tcp://selected:1234"]);
    }

    #[tokio::test]
    async fn two_failed_baseline_handshakes_return_an_error_instead_of_zero_speed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = super::super::http_split_bypass_tests::dummy_http_cfg();
        let client = Arc::make_mut(&mut cfg);
        client.server_port = listener.local_addr().unwrap().port();
        client.psk = Some("test-psk".into());
        let baseline = Generation::new(cfg, String::new());
        let (_stop, shutdown) = watch::channel(false);
        let root = SessionGuard::new(shutdown.clone());
        let decoy = Arc::new(RwLock::new(baseline.cfg.route.clone()));
        let registration = ActiveClient::new(baseline.clone(), decoy, shutdown, root, false);
        let reject = async {
            for _ in 0..2 {
                drop(listener.accept().await.unwrap());
            }
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(measure_current(&registration.0, &baseline), reject)
        }).await.expect("expected exactly two attempts against the local endpoint");
        assert!(result.is_err());
    }

    async fn response(wire: &[u8], expected: usize, minimum: usize) -> anyhow::Result<f64> {
        let (mut output, mut input) = tokio::io::duplex(8192);
        output.write_all(wire).await?;
        drop(output);
        receive_measurement(&mut input, expected, minimum, Duration::from_secs(1)).await
    }

    #[tokio::test]
    async fn throughput_parser_rejects_error_bodies_truncation_and_encoded_payloads() {
        assert!(response(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope", 4, 4).await.is_err());
        assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nshort", 8, 4).await.is_err());
        assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Encoding: gzip\r\n\r\ndata", 4, 4).await.is_err());
        assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\ndata", 4, 4).await.is_err());
        assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata", 8, 4).await.is_err());
        assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata", 4, 4).await.unwrap() > 0.0);
    }

    #[tokio::test]
    async fn a_stalled_response_requires_useful_payload_before_the_deadline() {
        for payload in [b"".as_slice(), b"useful".as_slice()] {
            let (mut output, mut input) = tokio::io::duplex(8192);
            output.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n").await.unwrap();
            output.write_all(payload).await.unwrap();
            let result = receive_measurement(&mut input, 100, 4, Duration::from_millis(20)).await;
            assert_eq!(result.is_ok(), payload.len() >= 4);
        }
    }

    fn port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    // This fixture runs real single-peer mesh transport and mux flow control.
    // The WSS authentication path itself remains covered by yb_mesh_e2e; raw
    // WebSockets here let the test remain local without public HTTPS or secrets.
    async fn prepared_generation(peer: String, endpoint: SocketAddrV6) -> Arc<Generation> {
        let node = Arc::new(MeshNode::start_trial(peer.clone()).await.unwrap());
        let mut cfg = super::super::http_split_bypass_tests::dummy_http_cfg();
        Arc::make_mut(&mut cfg).route = ServerRoute::Mesh { node: node.clone(), endpoint };
        let generation = Generation::new(cfg, peer);
        let stream = timeout(Duration::from_secs(20), generation.cfg.route.connect("203.0.113.1", 1)).await.unwrap().unwrap();
        assert_eq!(node.connected_peers().await, 1, "trial must never add bootstrap peers");
        let ws = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
        let mcfg = MuxClientConfig {
            mux_window_mib: tcp_mux::MuxWindow::default(), max_pad: 0, decoy_max: 0,
            max_ws_binary: 65535, ws_ping_secs: 0, ws_ping_jitter_percent: 0,
            ws_binary_send_jitter_ms: 0, ws_jitter_min_ms: 0, ws_jitter_max_ms: 0,
            transport_v2: false, pad_mode: PadMode::Adaptive, dummy_interval_secs: 0, activity: None,
        };
        let session = generation.session.with_tasks(|tasks| tcp_mux::spawn_tcp_mux_client(
            ws, None, mcfg, generation.tcp.clone(), generation.session.shutdown_rx(), tasks,
        ));
        *generation.tcp.lock().await = Some(TcpMuxSessionPool::from_sessions(vec![session]));
        generation
    }

    async fn open_echo(generation: &Generation, destination: u16) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::try_join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept()).unwrap();
        let handle = generation.tcp.lock().await.as_ref().unwrap().pick().await.unwrap();
        handle.open_stream(accepted.0, "127.0.0.1".into(), destination, vec![]).await.map_err(|error| error.err).unwrap();
        client
    }

    async fn echo(stream: &mut TcpStream, payload: &[u8]) {
        stream.write_all(payload).await.unwrap();
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn promotion_keeps_the_tested_identity_and_mux_and_stop_rejects_stale_results() {
        let _registry = REGISTRY_TEST.lock().await;
        timeout(Duration::from_secs(50), async {
            let peers = [format!("tcp://127.0.0.1:{}", port()), format!("tcp://127.0.0.1:{}", port())];
            let exit = MeshNode::start(vec![], peers.to_vec()).await.unwrap();
            let listener = exit.netstack.listen_tcp(18448).unwrap();
            let endpoint = SocketAddrV6::new(exit.netstack.our_addr, 18448, 0, 0);
            let server = tokio::spawn(async move {
                let mut sessions = JoinSet::new();
                loop {
                    tokio::select! {
                        stream = listener.accept() => {
                            let ws = WebSocketStream::from_raw_socket(stream.unwrap(), Role::Server, None).await;
                            sessions.spawn(tcp_mux::bridge_ws_tcp_mux_server(
                                ws, 0, 0, None, 65535, 0, 0, 0, 0, 0, PadMode::Adaptive, 0,
                                ServerWsOutTiming::default(), Duration::from_secs(2),
                            ));
                        }
                        _ = sessions.join_next(), if !sessions.is_empty() => {},
                    }
                }
            });
            let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let destination = echo_listener.local_addr().unwrap().port();
            let echoes = tokio::spawn(async move {
                let mut sessions = JoinSet::new();
                loop {
                    tokio::select! {
                        stream = echo_listener.accept() => {
                            let (mut stream, _) = stream.unwrap();
                            sessions.spawn(async move {
                                let mut bytes = [0; 1024];
                                while let Ok(count) = stream.read(&mut bytes).await {
                                    if count == 0 { break; }
                                    if stream.write_all(&bytes[..count]).await.is_err() { break; }
                                }
                            });
                        }
                        _ = sessions.join_next(), if !sessions.is_empty() => {},
                    }
                }
            });
            let baseline = prepared_generation(peers[0].clone(), endpoint).await;
            if let ServerRoute::Mesh { node, .. } = &baseline.cfg.route { node.promote_trial(); }
            let winner = prepared_generation(peers[1].clone(), endpoint).await;
            let mut existing = open_echo(&baseline, destination).await;
            echo(&mut existing, b"working baseline").await;
            let mut tested = open_echo(&winner, destination).await;
            echo(&mut tested, b"tested candidate").await;
            let (stop, shutdown) = watch::channel(false);
            let root = SessionGuard::new(shutdown.clone());
            let decoy = Arc::new(RwLock::new(baseline.cfg.route.clone()));
            let registration = ActiveClient::new(baseline.clone(), decoy, shutdown, root.clone(), true);
            let client = &registration.0;
            let result = promote(client, &baseline, winner.clone(), 65.0).await.unwrap();
            assert_eq!(result.peer_uri, peers[1]);
            assert!(Arc::ptr_eq(&client.snapshot(), &winner));
            if let (ServerRoute::Mesh { node: tested, .. }, ServerRoute::Mesh { node: selected, .. }) = (&winner.cfg.route, &client.snapshot().cfg.route) {
                assert!(Arc::ptr_eq(tested, selected), "promotion recreated the mesh identity");
            } else { panic!("mesh route was lost"); }
            echo(&mut tested, b"same tested mux after promotion").await;
            let mut fresh = open_echo(&client.snapshot(), destination).await;
            echo(&mut fresh, b"new flow through winner").await;
            // A second scan must leave the previous generation and its streams intact.
            assert!(swap_active_mesh_peer(&endpoint.to_string()).await.is_err());
            echo(&mut existing, b"old flow drains during promotion").await;
            assert!(promote(client, &baseline, winner.clone(), 66.0).await.is_err());
            assert!(Arc::ptr_eq(&client.snapshot(), &winner));
            stop.send_replace(true);
            assert!(promote(client, &winner, baseline.clone(), 99.0).await.is_err());
            assert!(Arc::ptr_eq(&client.snapshot(), &winner));
            drop(registration);
            root.abort_all().await;
            baseline.close().await;
            winner.close().await;
            server.abort();
            echoes.abort();
            exit.shutdown().await;
        }).await.expect("local mesh promotion regression timed out");
    }

    async fn accept_mux_peer<S: AsyncRead + AsyncWrite + Unpin>(
        tls: &tokio_rustls::TlsAcceptor,
        stream: S,
    ) -> WebSocketStream<tokio_rustls::server::TlsStream<S>> {
        let stream = tls.accept(stream).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let hello = ws.next().await.unwrap().unwrap().into_data();
        let random = crypto_layer::parse_hello_v3(&hello).unwrap();
        let (ack, _) = crypto_layer::build_ack("test-psk", "default", &random).unwrap();
        ws.send(Message::Binary(ack.into())).await.unwrap();
        ws
    }

    #[tokio::test]
    async fn failed_startup_handshake_is_replaced_while_another_is_stalled() {
        timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(crate::tls_util::server_self_signed("localhost").unwrap());
            let mut cfg = super::super::http_split_bypass_tests::dummy_http_cfg();
            let client = Arc::make_mut(&mut cfg);
            client.server_port = listener.local_addr().unwrap().port();
            client.psk = Some("test-psk".into());
            client.ws_parallel = 3;
            let generation = Generation::new(cfg, String::new());
            let accept = async {
                drop(listener.accept().await.unwrap());
                let stalled = listener.accept().await.unwrap().0;
                let first = accept_mux_peer(&tls, listener.accept().await.unwrap().0).await;
                (stalled, first)
            };
            let (connected, (stalled, _first)) = tokio::join!(
                connect_tcp_mux_handle_attempts(&generation.cfg, &generation.tcp, 1, &generation.session),
                accept,
            );
            connected.unwrap();
            assert!(generation.session.mux_connect_serial.try_lock().is_ok());
            let mut size = generation.tcp.lock().await.as_ref().unwrap().size.subscribe();
            assert_eq!(*size.borrow(), 1);
            let second = accept_mux_peer(&tls, listener.accept().await.unwrap().0).await;
            drop(size.wait_for(|count| *count == 2).await.unwrap());
            drop(stalled);
            let _third = accept_mux_peer(&tls, listener.accept().await.unwrap().0).await;
            drop(size.wait_for(|count| *count == 3).await.unwrap());

            // Retirement cancels an already-started replacement without ending
            // either live session during the drain period.
            drop(second);
            let _replacement = listener.accept().await.unwrap();
            generation.session.mux_retired.send_replace(true);
            generation.session.mux_retired.closed().await;
            assert_eq!(*size.borrow(), 2);
            generation.stop();
        }).await.expect("pool stalled during startup, refill, or retirement");
    }

    #[tokio::test]
    async fn promotion_fills_parallel_sessions_without_replacing_the_trial() {
        let _registry = REGISTRY_TEST.lock().await;
        timeout(Duration::from_secs(30), async {
            let peer = format!("tcp://127.0.0.1:{}", port());
            let exit = MeshNode::start(vec![], vec![peer.clone()]).await.unwrap();
            let listener = exit.netstack.listen_tcp(18449).unwrap();
            let endpoint = SocketAddrV6::new(exit.netstack.our_addr, 18449, 0, 0);
            let (mut winner, first) = tokio::join!(prepared_generation(peer, endpoint), listener.accept());
            let _tested_stream = first.unwrap();
            let cfg = Arc::make_mut(&mut Arc::get_mut(&mut winner).unwrap().cfg);
            cfg.ws_parallel = 3;
            cfg.psk = Some("test-psk".into());
            let sessions = winner.tcp.lock().await.as_ref().unwrap().sessions.clone();
            let tested_id = sessions.lock().await[0].0;
            let mut initial = super::super::http_split_bypass_tests::dummy_http_cfg();
            let node = Arc::new(MeshNode::start(vec![], vec![]).await.unwrap());
            Arc::make_mut(&mut initial).route = ServerRoute::Mesh { node, endpoint };
            let baseline = Generation::new(initial, String::new());
            let (_stop, shutdown) = watch::channel(false);
            let root = SessionGuard::new(shutdown.clone());
            let decoy = Arc::new(RwLock::new(baseline.cfg.route.clone()));
            let registration = ActiveClient::new(baseline.clone(), decoy, shutdown, root.clone(), true);
            promote(&registration.0, &baseline, winner.clone(), 42.0).await.unwrap();
            assert!(*baseline.session.mux_retired.borrow());
            let mut size = winner.tcp.lock().await.as_ref().unwrap().size.subscribe();

            // Secondary connections go through the winner's mesh, TLS and v3 handshake.
            let tls = tokio_rustls::TlsAcceptor::from(crate::tls_util::server_self_signed("localhost").unwrap());
            let mut peers = Vec::new();
            let mut surviving = Vec::new();
            for index in 0..3 {
                if index == 2 {
                    // Lose a secondary after the initial fill has completed. No
                    // foreground OPEN should be needed to restore the pool.
                    drop(size.wait_for(|count| *count == 3).await.unwrap());
                    drop(peers.pop().unwrap());
                    drop(size.wait_for(|count| *count == 2).await.unwrap());
                    surviving = sessions.lock().await.iter().map(|(id, _)| *id).collect();
                    assert!(surviving.contains(&tested_id));
                }
                peers.push(accept_mux_peer(&tls, listener.accept().await.unwrap()).await);
            }
            drop(size.wait_for(|count| *count == 3).await.unwrap());
            let ids: Vec<_> = sessions.lock().await.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids.len(), 3);
            assert_eq!(surviving.len(), 2);
            assert!(surviving.iter().all(|id| ids.contains(id)));
            drop(registration);
            root.abort_all().await;
            baseline.close().await;
            winner.close().await;
            exit.shutdown().await;
        }).await.expect("parallel sessions did not join the promoted pool");
    }

    #[tokio::test]
    async fn failed_trial_and_cancelled_scan_leave_current_generation_intact() {
        let _registry = REGISTRY_TEST.lock().await;
        let cfg = super::super::http_split_bypass_tests::dummy_http_cfg();
        let endpoint = crate::yb_mesh::parse_endpoint("[201:db8::42]:18448").unwrap();
        let node = Arc::new(MeshNode::start(vec![], vec![]).await.unwrap());
        let mut cfg = (*cfg).clone();
        cfg.route = ServerRoute::Mesh { node, endpoint };
        let baseline = Generation::new(Arc::new(cfg), String::new());
        let (stop, shutdown) = watch::channel(false);
        let root = SessionGuard::new(shutdown.clone());
        let registration = ActiveClient::new(baseline.clone(), Arc::new(RwLock::new(baseline.cfg.route.clone())), shutdown, root.clone(), true);
        assert!(trial(&baseline.cfg, endpoint, "invalid://peer".into()).await.is_err());
        assert!(Arc::ptr_eq(&registration.0.snapshot(), &baseline));
        // Hold the generation's connect lock so neither cancellation exercise
        // can dial a public peer or depend on external network access.
        let _connecting = baseline.session.mux_connect_serial.lock().await;
        let endpoint_string = endpoint.to_string();
        let aborted = tokio::spawn(async move { swap_active_mesh_peer(&endpoint_string).await });
        tokio::task::yield_now().await;
        aborted.abort();
        assert!(aborted.await.unwrap_err().is_cancelled());
        assert!(Arc::ptr_eq(&registration.0.snapshot(), &baseline));
        let endpoint_string = endpoint.to_string();
        let scan = tokio::spawn(async move { swap_active_mesh_peer(&endpoint_string).await });
        tokio::task::yield_now().await;
        stop.send_replace(true);
        assert!(timeout(Duration::from_secs(1), scan).await.unwrap().unwrap().is_err());
        assert!(Arc::ptr_eq(&registration.0.snapshot(), &baseline));
        drop(registration);
        root.abort_all().await;
        baseline.close().await;
    }

    async fn udp_association(generation: &Generation) -> (TcpStream, JoinHandle<anyhow::Result<()>>, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, accepted) = tokio::try_join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept()).unwrap();
        let cfg = generation.cfg.clone();
        let udp = generation.udp.clone();
        let tcp = generation.tcp.clone();
        let session = generation.session.clone();
        // The listener owns this handler, just as it does in the running client;
        // retiring a generation must make the handler finish by itself.
        let association = tokio::spawn(handle_socks_peer(accepted.0, cfg, udp, tcp, session));
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        (client, association, u16::from_be_bytes([reply[8], reply[9]]))
    }

    #[tokio::test]
    async fn retired_generation_closes_udp_control_and_releases_relay_for_reconnect() {
        timeout(Duration::from_secs(3), async {
            let cfg = super::super::http_split_bypass_tests::dummy_http_cfg();
            let old = Generation::new(cfg.clone(), String::new());
            let (mut control, association, relay_port) = udp_association(&old).await;
            // Ensure the association has acquired its old driver before retiring
            // it, rather than exercising only the pre-start cancellation check.
            while old.udp.lock().await.is_none() { tokio::task::yield_now().await; }
            old.close().await;
            assert_eq!(control.read(&mut [0; 1]).await.unwrap(), 0, "retired UDP control socket stayed open");
            association.await.unwrap().unwrap();
            let released = UdpSocket::bind(("127.0.0.1", relay_port)).await.unwrap();
            drop(released);

            let replacement = Generation::new(cfg, String::new());
            let (mut control, association, _) = udp_association(&replacement).await;
            replacement.stop();
            assert_eq!(control.read(&mut [0; 1]).await.unwrap(), 0);
            association.await.unwrap().unwrap();
        }).await.expect("UDP association did not close when its generation retired");
    }

    #[tokio::test]
    async fn stopping_generation_cancels_udp_association_waiting_for_driver_slot() {
        timeout(Duration::from_secs(3), async {
            let generation = Generation::new(super::super::http_split_bypass_tests::dummy_http_cfg(), String::new());
            let _slot = generation.udp.lock().await;
            let (mut control, association, _) = udp_association(&generation).await;
            generation.stop();
            assert_eq!(control.read(&mut [0; 1]).await.unwrap(), 0);
            association.await.unwrap().unwrap();
        }).await.expect("UDP driver slot wait ignored generation cancellation");
    }
}
