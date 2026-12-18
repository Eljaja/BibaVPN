pub mod device;
pub mod frag;
mod liveness;

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities};
use smoltcp::socket::{icmp, tcp, udp, Socket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv6Address, Ipv6Cidr,
};
#[cfg(feature = "ckr")]
use smoltcp::wire::{Ipv4Address, Ipv4Cidr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use yggdrasil::ipv6rwc::ReadWriteCloser;

use self::device::YggDevice;
use self::frag::FragReassembler;
use self::liveness::TcpLiveness;

// ── Time helper ───────────────────────────────────────────────────────────────

fn smoltcp_now() -> SmolInstant {
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    SmolInstant::from_micros(START.elapsed().as_micros() as i64)
}

// ── Pending connect command ───────────────────────────────────────────────────

struct PendingConnect {
    handle: SocketHandle,
    remote: IpEndpoint,
    local_port: u16,
    result_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
}

// ── Listener state ────────────────────────────────────────────────────────────

/// Number of sockets kept in LISTEN state per listener. A smoltcp socket can
/// run only one TCP handshake at a time: while it sits in SYN-RECEIVED a
/// second SYN matches no listening socket and the interface answers RST,
/// which the dialing side sees as an instant "connection refused". A pool
/// lets concurrent handshakes proceed in parallel; every established socket
/// moves to the accept queue and is replaced with a fresh listener.
/// Cost: each socket preallocates two TCP buffers (32 MiB per listener).
const LISTEN_POOL: usize = 8;

// Allow more in-flight data over higher-latency mesh paths while keeping the
// memory used by each socket and the listener pool bounded.
const TCP_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// Reap a listen-pool socket whose handshake never completed after this long.
const SYN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A dropped TcpStream closes with FIN and is reaped once the socket reaches
/// Closed. If the peer never answers the FIN the socket is removed after
/// this grace period instead of lingering in FIN-WAIT forever.
const CLOSE_GRACE: Duration = Duration::from_secs(60);

// Keep reachable idle tunnels alive; bound silence when an overlay peer disappears.
const TCP_KEEP_ALIVE: Duration = Duration::from_secs(30);
const TCP_TIMEOUT: Duration = Duration::from_secs(120);

/// Tracks a listener's socket pool and its accept queue.
struct TcpListenerEntry {
    listen_ep: IpListenEndpoint,
    /// Pool of listening sockets. `syn_since` records when a socket left
    /// LISTEN state (SYN received) so stuck half-handshakes can be reaped.
    listen_pool: Vec<(SocketHandle, Option<SmolInstant>)>,
    /// Fully-established sockets waiting to be accepted.
    accept_queue: VecDeque<SocketHandle>,
    /// Wakers for tasks blocked on accept().
    accept_wakers: Vec<Waker>,
}

// ── Netstack shared state ─────────────────────────────────────────────────────

/// Lock the netstack state, tolerating a poisoned mutex — a panicking task
/// must not turn later teardown (Drop paths, shutdown) into a process abort.
fn lock_state(state: &Mutex<NetstackState>) -> std::sync::MutexGuard<'_, NetstackState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

struct NetstackState {
    iface: Interface,
    device: YggDevice,
    sockets: SocketSet<'static>,
    tcp_liveness: TcpLiveness,
    /// All tasks that are waiting on any socket event.
    wakers: Vec<Waker>,
    /// Pending TCP connect commands.
    pending_connects: Vec<PendingConnect>,
    /// Active TCP listeners.
    listeners: Vec<TcpListenerEntry>,
    /// Sockets whose TcpStream was dropped: closed with FIN, removed once
    /// the close handshake completes (or CLOSE_GRACE passes).
    closing: Vec<(SocketHandle, SmolInstant)>,
    /// Set by YggNetstack::shutdown(): the poll loop exits and every
    /// in-flight socket operation fails instead of pending.
    closed: bool,
}

impl NetstackState {
    /// Return the number of milliseconds until the next mandatory poll.
    fn poll_delay_ms(&mut self) -> u64 {
        match self.iface.poll_delay(smoltcp_now(), &self.sockets) {
            Some(d) => d.total_millis().min(50),
            None => 50,
        }
    }

    /// Run one smoltcp poll cycle and return any outgoing raw IPv6 packets.
    /// Also services listeners and drains wakers (caller must fire them after
    /// releasing the lock).
    fn run_poll(&mut self, now: SmolInstant) -> (Vec<Vec<u8>>, Vec<Waker>) {
        static POLL_COUNT: AtomicU64 = AtomicU64::new(0);
        self.tcp_liveness.expire(&mut self.sockets, now);
        loop {
            // smoltcp drains its Device within one poll. Service listeners
            // between packets so a SYN batch cannot exhaust the listen pool.
            let incoming = match self.device.rx_queue.front() {
                Some(packet) => self.tcp_liveness.observe(packet, &self.sockets, now),
                None => None,
            };
            self.iface.poll(
                now,
                &mut SinglePacketDevice { device: &mut self.device, received: false },
                &mut self.sockets,
            );
            if let Some(incoming) = incoming {
                incoming.confirm(&self.sockets, now);
            }
            self.service_listeners(now);
            if self.device.rx_queue.is_empty() {
                break;
            }
        }
        self.reap_closing_sockets(now);
        let tx: Vec<Vec<u8>> = self.device.tx_queue.drain(..).collect();
        let wakers: Vec<Waker> = std::mem::take(&mut self.wakers);
        // Periodic stats: every 500 polls (~5 sec)
        if POLL_COUNT
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(500)
        {
            let mut tcp_count = 0u32;
            let mut udp_count = 0u32;
            for (_, socket) in self.sockets.iter() {
                match socket {
                    Socket::Tcp(_) => tcp_count += 1,
                    Socket::Udp(_) => udp_count += 1,
                    _ => {}
                }
            }
            // Read RSS from /proc/self/statm (pages, page_size=4096)
            let rss_mb = std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
                .map(|pages| pages * 4096 / 1024 / 1024)
                .unwrap_or(0);
            tracing::info!(
                "[b{}] netstack: rss={}MB tcp={} udp={} rx_q={} tx_q={} wakers={}",
                crate::BUILD_NUM,
                rss_mb,
                tcp_count,
                udp_count,
                self.device.rx_queue.len(),
                tx.len(),
                wakers.len(),
            );
        }
        (tx, wakers)
    }

    /// Process pending TCP connect commands (must be called before poll()).
    fn process_connects(&mut self) {
        let connects: Vec<PendingConnect> = std::mem::take(&mut self.pending_connects);
        for cmd in connects {
            let cx = self.iface.context();
            let socket = self.sockets.get_mut::<tcp::Socket>(cmd.handle);
            let result = socket
                .connect(cx, cmd.remote, cmd.local_port)
                .map_err(|e| format!("{:?}", e));
            if result.is_ok() {
                self.tcp_liveness.track(cmd.handle, socket, None);
            }
            let _ = cmd.result_tx.send(result);
        }
    }

    /// Create a new TCP socket with standard buffers.
    fn new_tcp_socket(&mut self) -> SocketHandle {
        let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
        let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
        let mut socket = tcp::Socket::new(rx, tx);
        // Interactive tunneled requests should not wait for previous ACKs.
        socket.set_nagle_enabled(false);
        socket.set_keep_alive(Some(TCP_KEEP_ALIVE.into()));
        socket.set_timeout(Some(TCP_TIMEOUT.into()));
        self.sockets.add(socket)
    }

    /// Create a new UDP socket with standard buffers.
    fn new_udp_socket(&mut self) -> SocketHandle {
        let rx_meta = vec![udp::PacketMetadata::EMPTY; 64];
        let tx_meta = vec![udp::PacketMetadata::EMPTY; 64];
        let rx_data = vec![0u8; 65536];
        let tx_data = vec![0u8; 65536];
        self.sockets.add(udp::Socket::new(
            udp::PacketBuffer::new(rx_meta, rx_data),
            udp::PacketBuffer::new(tx_meta, tx_data),
        ))
    }

    /// Service all listeners: move sockets whose handshake completed to the
    /// accept queue, reap half-handshakes stuck in SYN-RECEIVED, and keep the
    /// pool topped up so a concurrent SYN always finds a LISTEN socket.
    fn service_listeners(&mut self, now: SmolInstant) {
        for entry in &mut self.listeners {
            // Move established sockets to the accept queue.
            let mut queued = false;
            let mut i = 0;
            while i < entry.listen_pool.len() {
                let handle = entry.listen_pool[i].0;
                let socket = self.sockets.get::<tcp::Socket>(handle);
                if socket.may_recv() && socket.may_send() {
                    tracing::debug!(
                        "listener {}: established -> accept queue",
                        entry.listen_ep.port
                    );
                    entry.listen_pool.swap_remove(i);
                    self.tcp_liveness.track(handle, socket, Some(now));
                    entry.accept_queue.push_back(handle);
                    queued = true;
                } else {
                    i += 1;
                }
            }
            if queued {
                // Wake tasks waiting for accept().
                for w in entry.accept_wakers.drain(..) {
                    w.wake();
                }
            }
            // Track and reap half-open handshakes: a SYN whose ACK never
            // arrives would otherwise hold its pool slot forever.
            let mut i = 0;
            while i < entry.listen_pool.len() {
                let handle = entry.listen_pool[i].0;
                let listening =
                    self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen;
                if listening {
                    entry.listen_pool[i].1 = None;
                    i += 1;
                    continue;
                }
                match entry.listen_pool[i].1 {
                    None => {
                        entry.listen_pool[i].1 = Some(now);
                        i += 1;
                    }
                    Some(t) => {
                        if now - t > SYN_HANDSHAKE_TIMEOUT.into() {
                            tracing::debug!(
                                "listener {}: reaping stuck handshake",
                                entry.listen_ep.port
                            );
                            self.sockets.get_mut::<tcp::Socket>(handle).abort();
                            self.sockets.remove(handle);
                            entry.listen_pool.swap_remove(i);
                        } else {
                            i += 1;
                        }
                    }
                }
            }
            // Top the pool back up so LISTEN_POOL sockets are in LISTEN.
            let mut in_listen = entry
                .listen_pool
                .iter()
                .filter(|(_, since)| since.is_none())
                .count();
            while in_listen < LISTEN_POOL {
                entry
                    .listen_pool
                    .push((new_listen_socket(&mut self.sockets, entry.listen_ep), None));
                in_listen += 1;
            }
        }
    }

    /// Remove sockets queued for closing once their FIN handshake completes
    /// (State::Closed), or force-abort them after CLOSE_GRACE so a peer that
    /// never answers the FIN cannot leak sockets.
    fn reap_closing_sockets(&mut self, now: SmolInstant) {
        let mut i = 0;
        while i < self.closing.len() {
            let (handle, since) = self.closing[i];
            let done = self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Closed;
            let expired = now - since > CLOSE_GRACE.into();
            if done || expired {
                if !done {
                    self.sockets.get_mut::<tcp::Socket>(handle).abort();
                }
                self.tcp_liveness.remove(handle);
                self.sockets.remove(handle);
                self.closing.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }

    /// Accepted streams have left the queue and own their sockets independently.
    fn release_listener(&mut self, listener: TcpListenerEntry) {
        for (handle, _) in listener.listen_pool {
            self.sockets.remove(handle);
        }
        // Liveness tracking starts when a handshake enters the accept queue.
        for handle in listener.accept_queue {
            self.tcp_liveness.remove(handle);
            self.sockets.remove(handle);
        }
    }

    /// Stop accepting work and release sockets without a live stream owner.
    /// Live streams keep their handles until Drop, even across shutdown.
    fn close(&mut self) -> Vec<Waker> {
        self.closed = true;
        self.pending_connects.clear();
        self.tcp_liveness = TcpLiveness::default();
        let mut wakers = std::mem::take(&mut self.wakers);
        for (_, socket) in self.sockets.iter_mut() {
            if let Socket::Tcp(socket) = socket {
                socket.abort();
            }
        }
        for mut listener in std::mem::take(&mut self.listeners) {
            wakers.append(&mut listener.accept_wakers);
            self.release_listener(listener);
        }
        for (handle, _) in self.closing.drain(..) {
            self.sockets.remove(handle);
        }
        wakers
    }
}

// ── YggNetstack ───────────────────────────────────────────────────────────────

/// Maximum time to wait for a dialed TCP connection to become ESTABLISHED.
/// Matches the Go yggstack, which bounds every dial (forwards and SOCKS)
/// with a 10-second timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct YggNetstack {
    state: Arc<Mutex<NetstackState>>,
    /// Signal the poll loop to run immediately.
    poll_wakeup: Arc<Notify>,
    /// Background task handles, joined by [YggNetstack::shutdown].
    tasks: Mutex<Option<Vec<tokio::task::JoinHandle<()>>>>,
    pub our_addr: Ipv6Addr,
    pub mtu: usize,
}

impl YggNetstack {
    /// Create a netstack backed by the given `ReadWriteCloser` and start
    /// background tasks.  `our_addr` is our Yggdrasil IPv6 address and `mtu`
    /// is the transport MTU (from `Core::mtu()`).
    pub fn new(
        rwc: Arc<ReadWriteCloser>,
        our_addr: Ipv6Addr,
        mtu: u64,
        #[cfg(feature = "ckr")] ckr_config: Option<&yggdrasil::config::TunnelRoutingConfig>,
    ) -> Arc<Self> {
        let mtu = (mtu as usize).min(65535);

        let mut device = YggDevice::new(mtu);

        // Configure smoltcp interface.
        let mut cfg = SmolConfig::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();

        let now = smoltcp_now();
        let mut iface = Interface::new(cfg, &mut device, now);

        // Assign our Yggdrasil address.
        let ip6 = Ipv6Address::from_bytes(&our_addr.octets());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(ip6, 128)));
        });

        // Default IPv6 route so smoltcp routes outgoing packets through our device.
        iface
            .routes_mut()
            .add_default_ipv6_route(ip6)
            .expect("failed to add default route");

        // CKR: if an IPv4 address is configured, assign it and add a default route.
        #[cfg(feature = "ckr")]
        if let Some(ckr) = ckr_config.filter(|c| c.enable && !c.ipv4_address.is_empty()) {
            if let Some((ip4, prefix)) = parse_ipv4_cidr(&ckr.ipv4_address) {
                iface.update_ip_addrs(|addrs| {
                    let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(ip4, prefix)));
                });
                iface
                    .routes_mut()
                    .add_default_ipv4_route(ip4)
                    .expect("failed to add default IPv4 route");
                tracing::info!("CKR: assigned IPv4 address {}", ckr.ipv4_address);
            } else {
                tracing::warn!("CKR: could not parse ipv4_address '{}'", ckr.ipv4_address);
            }
        }

        let state = Arc::new(Mutex::new(NetstackState {
            iface,
            device,
            sockets: SocketSet::new(vec![]),
            tcp_liveness: TcpLiveness::default(),
            wakers: Vec::new(),
            pending_connects: Vec::new(),
            listeners: Vec::new(),
            closing: Vec::new(),
            closed: false,
        }));

        let poll_wakeup = Arc::new(Notify::new());

        let ns = Arc::new(Self {
            state: state.clone(),
            poll_wakeup: poll_wakeup.clone(),
            tasks: Mutex::new(None),
            our_addr,
            mtu,
        });

        ns.spawn_tasks(rwc);
        ns
    }

    fn spawn_tasks(self: &Arc<Self>, rwc: Arc<ReadWriteCloser>) {
        // Task 1: continuously read from RWC → queue packets for smoltcp.
        let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let reader = {
            let rwc2 = rwc.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    // The poller drops pkt_rx on shutdown, even on an idle link.
                    let result = tokio::select! {
                        _ = pkt_tx.closed() => break,
                        result = rwc2.read(&mut buf) => result,
                    };
                    let Ok(data) = result else { break };
                    if !data.is_empty() && pkt_tx.send(data.to_vec()).await.is_err() {
                        break;
                    }
                }
            })
        };

        // Task 2: smoltcp poll loop.
        let state = self.state.clone();
        let poll_wakeup = self.poll_wakeup.clone();
        let mut frag_reassembler = FragReassembler::new();

        let poller = tokio::spawn(async move {
            loop {
                // Determine how long to sleep before the next forced poll.
                // Exit promptly once the netstack is shut down.
                let (closed, delay_ms) = {
                    let mut s = lock_state(&state);
                    (s.closed, s.poll_delay_ms())
                };
                if closed {
                    break;
                }

                // Wait for a new packet, the timeout, or an explicit wakeup.
                tokio::select! {
                    maybe = pkt_rx.recv() => {
                        match maybe {
                            Some(pkt) => {
                                if let Some(reassembled) = frag_reassembler.feed(pkt) {
                                    let mut s = lock_state(&state);
                                    s.device.rx_queue.push_back(reassembled);
                                }
                            }
                            None => break, // RWC reader task closed
                        }
                    }
                    _ = tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)) => {}
                    _ = poll_wakeup.notified() => {}
                }

                // Drain any additional packets that arrived concurrently.
                while let Ok(pkt) = pkt_rx.try_recv() {
                    if let Some(reassembled) = frag_reassembler.feed(pkt) {
                        let mut s = lock_state(&state);
                        s.device.rx_queue.push_back(reassembled);
                    }
                }

                // Run smoltcp, collect outgoing packets and wakers.
                let (tx_pkts, wakers) = {
                    let mut s = lock_state(&state);
                    s.process_connects();
                    s.run_poll(smoltcp_now())
                };

                // Fire wakers outside the lock.
                for w in wakers {
                    w.wake();
                }

                // Send outgoing packets to Yggdrasil (outside lock).
                for pkt in tx_pkts {
                    let _ = rwc.write(&pkt).await;
                }
            }
            let wakers = lock_state(&state).close();
            for waker in wakers {
                waker.wake();
            }
        });

        *self.tasks.lock().unwrap_or_else(|e| e.into_inner()) = Some(vec![reader, poller]);
    }

    /// Shut the netstack down: every in-flight socket operation fails, dial
    /// stragglers are released instead of living out their connect timeout,
    /// and the background tasks are joined. Idempotent; called from engine
    /// stop() so nothing from an old engine generation keeps running.
    pub async fn shutdown(&self) {
        let wakers = lock_state(&self.state).close();
        for w in wakers {
            w.wake();
        }
        self.poll_wakeup.notify_one();

        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(tasks) = tasks {
            for mut task in tasks {
                join_with_grace(&mut task).await;
            }
        }
    }

    // ── Public dial / listen API ──────────────────────────────────────────────

    /// Dial a TCP connection to a remote address.
    /// For Yggdrasil-only builds accepts IPv6 only; with the `ckr` feature
    /// also accepts IPv4 (routed via Crypto-Key Routing).
    pub async fn dial_tcp(&self, remote: SocketAddr) -> io::Result<TcpStream> {
        let remote_ep = match remote {
            SocketAddr::V6(a) => {
                let ip6 = Ipv6Address::from_bytes(&a.ip().octets());
                IpEndpoint::new(IpAddress::Ipv6(ip6), a.port())
            }
            #[cfg(feature = "ckr")]
            SocketAddr::V4(a) => {
                let ip4 = Ipv4Address::from_bytes(&a.ip().octets());
                IpEndpoint::new(IpAddress::Ipv4(ip4), a.port())
            }
            #[cfg(not(feature = "ckr"))]
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected IPv6 address",
                ))
            }
        };

        // Pick a random local ephemeral port.
        let local_port: u16 = rand::random::<u16>() % 16384 + 49152;

        // Own the socket before the first await. Cancellation removes its
        // queued command under the same lock before releasing the handle.
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let mut stream = {
            let mut s = lock_state(&self.state);
            if s.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "netstack closed"));
            }
            let handle = s.new_tcp_socket();
            s.pending_connects.push(PendingConnect {
                handle,
                remote: remote_ep,
                local_port,
                result_tx,
            });
            TcpStream {
                handle,
                state: self.state.clone(),
                poll_wakeup: self.poll_wakeup.clone(),
                graceful_close: false,
            }
        };
        self.poll_wakeup.notify_one();

        // Wait for the connect() call to be processed.
        result_rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "netstack closed"))?
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e))?;

        // Bound the handshake wait: with no working overlay route (e.g.
        // right after a node restart, before the first peer link is up) the
        // SYN would be retransmitted forever and callers would pile up
        // instead of failing fast and retrying once links are healthy.
        // Dropping the stream on timeout aborts and removes the socket.
        match tokio::time::timeout(CONNECT_TIMEOUT, stream.wait_connected()).await {
            Ok(result) => {
                result?;
                stream.graceful_close = true;
                Ok(stream)
            }
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "netstack connect timed out",
            )),
        }
    }

    /// Dial a generic connection (network can be "tcp", "tcp6").
    pub async fn dial_context(&self, network: &str, address: &str) -> io::Result<TcpStream> {
        let addr: SocketAddr = address
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{}", e)))?;
        match network {
            "tcp" | "tcp6" => self.dial_tcp(addr).await,
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported network {}", network),
            )),
        }
    }

    /// Start a TCP listener on the given Yggdrasil address/port.
    pub fn listen_tcp(&self, port: u16) -> io::Result<TcpListener> {
        let ip6 = Ipv6Address::from_bytes(&self.our_addr.octets());
        let listen_ep = IpListenEndpoint {
            addr: Some(IpAddress::Ipv6(ip6)),
            port,
        };

        {
            let mut s = lock_state(&self.state);
            if s.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "netstack closed"));
            }
            if s.listeners.iter().any(|entry| entry.listen_ep.port == port) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "TCP port already in use"));
            }
            // Validate the endpoint on the first socket so listen() errors
            // surface as before, then fill out the pool.
            let first = s.new_tcp_socket();
            if let Err(error) = s.sockets.get_mut::<tcp::Socket>(first).listen(listen_ep) {
                s.sockets.remove(first);
                return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("{:?}", error)));
            }
            let mut listen_pool = vec![(first, None)];
            for _ in 1..LISTEN_POOL {
                listen_pool.push((new_listen_socket(&mut s.sockets, listen_ep), None));
            }
            s.listeners.push(TcpListenerEntry {
                listen_ep,
                listen_pool,
                accept_queue: VecDeque::new(),
                accept_wakers: Vec::new(),
            });
        }

        Ok(TcpListener {
            port,
            state: self.state.clone(),
            poll_wakeup: self.poll_wakeup.clone(),
        })
    }

    /// Bind a UDP socket on the given Yggdrasil address/port.
    pub fn bind_udp(&self, port: u16) -> io::Result<UdpSocket> {
        let ip6 = Ipv6Address::from_bytes(&self.our_addr.octets());
        let listen_ep = IpListenEndpoint {
            addr: Some(IpAddress::Ipv6(ip6)),
            port,
        };

        let handle = {
            let mut s = lock_state(&self.state);
            let h = s.new_udp_socket();
            s.sockets
                .get_mut::<udp::Socket>(h)
                .bind(listen_ep)
                .map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, format!("{:?}", e)))?;
            h
        };

        Ok(UdpSocket {
            handle,
            state: self.state.clone(),
            poll_wakeup: self.poll_wakeup.clone(),
        })
    }

    /// Create a UDP socket bound to an ephemeral local port, suitable for
    /// sending to a remote Yggdrasil address and receiving replies.
    pub fn open_udp(&self) -> io::Result<UdpSocket> {
        let handle = {
            let mut s = lock_state(&self.state);
            let h = s.new_udp_socket();
            // smoltcp requires a socket to be bound before it can send; pick a
            // random ephemeral local port (bind addr = None means any interface).
            let local_port: u16 = rand::random::<u16>() % 16384 + 49152;
            let listen_ep = IpListenEndpoint {
                addr: None,
                port: local_port,
            };
            s.sockets
                .get_mut::<udp::Socket>(h)
                .bind(listen_ep)
                .map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, format!("{:?}", e)))?;
            h
        };
        Ok(UdpSocket {
            handle,
            state: self.state.clone(),
            poll_wakeup: self.poll_wakeup.clone(),
        })
    }

    /// Open an ICMPv6 echo socket bound to a random identifier, suitable
    /// for pinging remote Yggdrasil addresses. Replies are matched to the
    /// bound identifier by smoltcp's ICMP socket layer.
    pub fn open_icmp(&self) -> io::Result<PingSocket> {
        let ident: u16 = rand::random();
        let handle = {
            let mut s = lock_state(&self.state);
            let rx_meta = vec![icmp::PacketMetadata::EMPTY; 8];
            let tx_meta = vec![icmp::PacketMetadata::EMPTY; 8];
            let rx_data = vec![0u8; 2048];
            let tx_data = vec![0u8; 2048];
            let h = s.sockets.add(icmp::Socket::new(
                icmp::PacketBuffer::new(rx_meta, rx_data),
                icmp::PacketBuffer::new(tx_meta, tx_data),
            ));
            s.sockets
                .get_mut::<icmp::Socket>(h)
                .bind(icmp::Endpoint::Ident(ident))
                .map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, format!("{:?}", e)))?;
            h
        };
        self.poll_wakeup.notify_one();
        Ok(PingSocket {
            handle,
            ident,
            our_addr: self.our_addr,
            state: self.state.clone(),
            poll_wakeup: self.poll_wakeup.clone(),
        })
    }
}

// ── TcpStream ─────────────────────────────────────────────────────────────────

pub struct TcpStream {
    handle: SocketHandle,
    state: Arc<Mutex<NetstackState>>,
    poll_wakeup: Arc<Notify>,
    /// Only streams handed to callers close gracefully; unfinished dials abort.
    graceful_close: bool,
}

impl TcpStream {
    /// Wait until the socket reaches ESTABLISHED state.
    async fn wait_connected(&self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            let mut s = lock_state(&self.state);
            if s.closed {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "netstack closed")));
            }
            let sock = s.sockets.get::<tcp::Socket>(self.handle);
            match sock.state() {
                tcp::State::Established => Poll::Ready(Ok(())),
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::CloseWait => {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "connection refused",
                    )))
                }
                _ => {
                    s.wakers.push(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        {
            let mut s = lock_state(&self.state);
            s.pending_connects.retain(|command| command.handle != self.handle);
            let sock = s.sockets.get_mut::<tcp::Socket>(self.handle);
            let state = sock.state();
            if !self.graceful_close || s.closed || state == tcp::State::Closed {
                s.sockets.get_mut::<tcp::Socket>(self.handle).abort();
                s.tcp_liveness.remove(self.handle);
                s.sockets.remove(self.handle);
            } else {
                // Preserve queued data: FIN must follow it instead of an RST
                // overtaking the last response when a relay drops its stream.
                s.sockets.get_mut::<tcp::Socket>(self.handle).close();
                s.closing.push((self.handle, smoltcp_now()));
            }
        }
        self.poll_wakeup.notify_one();
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut s = lock_state(&self.state);
        let sock = s.sockets.get_mut::<tcp::Socket>(self.handle);

        if sock.can_recv() {
            let filled = buf.initialize_unfilled();
            match sock.recv_slice(filled) {
                Ok(0) => {}
                Ok(n) => {
                    buf.advance(n);
                    // Reading frees receive-window space; let the poller
                    // advertise it promptly instead of waiting for a timer.
                    drop(s);
                    self.poll_wakeup.notify_one();
                    return Poll::Ready(Ok(()));
                }
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("{:?}", e),
                    )))
                }
            }
        }

        if !sock.may_recv() {
            tracing::debug!("tcp read EOF: state={:?}", sock.state());
            return Poll::Ready(Ok(())); // EOF — covers all closing/closed states
        }

        s.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = lock_state(&self.state);
        let sock = s.sockets.get_mut::<tcp::Socket>(self.handle);

        if !sock.may_send() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "socket closed",
            )));
        }

        if sock.can_send() {
            match sock.send_slice(data) {
                Ok(n) => {
                    drop(s);
                    self.poll_wakeup.notify_one();
                    return Poll::Ready(Ok(n));
                }
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("{:?}", e),
                    )))
                }
            }
        }

        s.wakers.push(cx.waker().clone());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_wakeup.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut s = lock_state(&self.state);
        s.sockets.get_mut::<tcp::Socket>(self.handle).close();
        drop(s);
        self.poll_wakeup.notify_one();
        Poll::Ready(Ok(()))
    }
}

// ── TcpListener ───────────────────────────────────────────────────────────────

pub struct TcpListener {
    port: u16,
    state: Arc<Mutex<NetstackState>>,
    poll_wakeup: Arc<Notify>,
}

impl TcpListener {
    pub async fn accept(&self) -> io::Result<TcpStream> {
        let port = self.port;
        let state = self.state.clone();
        let poll_wakeup = self.poll_wakeup.clone();
        std::future::poll_fn(move |cx| {
            let mut s = lock_state(&state);
            if s.closed {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "netstack closed")));
            }
            let idx = s.listeners.iter().position(|e| e.listen_ep.port == port);
            if let Some(i) = idx {
                if let Some(handle) = s.listeners[i].accept_queue.pop_front() {
                    return Poll::Ready(Ok(TcpStream {
                        handle,
                        state: state.clone(),
                        poll_wakeup: poll_wakeup.clone(),
                        graceful_close: true,
                    }));
                }
                // Register waker so service_listeners() can wake us.
                s.listeners[i].accept_wakers.push(cx.waker().clone());
            } else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed")));
            }
            Poll::Pending
        })
        .await
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        let mut s = lock_state(&self.state);
        // Shutdown may already have removed the entry and released its sockets.
        if let Some(i) = s.listeners.iter().position(|e| e.listen_ep.port == self.port) {
            let listener = s.listeners.swap_remove(i);
            s.release_listener(listener);
        }
    }
}

// ── UdpSocket ─────────────────────────────────────────────────────────────────

pub struct UdpSocket {
    handle: SocketHandle,
    state: Arc<Mutex<NetstackState>>,
    poll_wakeup: Arc<Notify>,
}

impl UdpSocket {
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::poll_fn(|cx| {
            let mut s = lock_state(&self.state);
            let sock = s.sockets.get_mut::<udp::Socket>(self.handle);
            if sock.can_recv() {
                return Poll::Ready(match sock.recv_slice(buf) {
                    Ok((n, meta)) => {
                        let addr = match meta.endpoint.addr {
                            IpAddress::Ipv6(a) => {
                                let octets: [u8; 16] = a.as_bytes().try_into().unwrap();
                                SocketAddr::V6(SocketAddrV6::new(
                                    Ipv6Addr::from(octets),
                                    meta.endpoint.port,
                                    0,
                                    0,
                                ))
                            }
                            _ => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "non-IPv6 source",
                                )))
                            }
                        };
                        Ok((n, addr))
                    }
                    Err(e) => Err(io::Error::other(format!("{:?}", e))),
                });
            }
            // Register waker so we're woken after the next smoltcp poll.
            s.wakers.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let target_ip = match target {
            SocketAddr::V6(a) => Ipv6Address::from_bytes(&a.ip().octets()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected IPv6 address",
                ))
            }
        };
        let endpoint = IpEndpoint::new(IpAddress::Ipv6(target_ip), target.port());

        std::future::poll_fn(|cx| {
            let mut s = lock_state(&self.state);
            let sock = s.sockets.get_mut::<udp::Socket>(self.handle);
            if sock.can_send() {
                return Poll::Ready(match sock.send_slice(buf, endpoint) {
                    Ok(()) => {
                        drop(s);
                        self.poll_wakeup.notify_one();
                        Ok(buf.len())
                    }
                    Err(e) => Err(io::Error::other(format!("{:?}", e))),
                });
            }
            s.wakers.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        lock_state(&self.state).sockets.remove(self.handle);
    }
}

// ── PingSocket ────────────────────────────────────────────────────────────────

/// ICMPv6 echo socket over the netstack. Sends echo requests to arbitrary
/// Yggdrasil addresses and receives the matching echo replies (matched by
/// the bound identifier), mirroring [UdpSocket]'s lock/wake pattern.
pub struct PingSocket {
    handle: SocketHandle,
    /// The identifier bound into every request/reply of this socket.
    pub ident: u16,
    our_addr: Ipv6Addr,
    state: Arc<Mutex<NetstackState>>,
    poll_wakeup: Arc<Notify>,
}

impl PingSocket {
    /// Queue one echo request with the given sequence number and payload.
    /// The packet is built with smoltcp's wire types; checksums are computed
    /// on dispatch by the interface.
    pub async fn send_echo(&self, dst: Ipv6Addr, seq: u16, payload: &[u8]) -> io::Result<()> {
        let repr = smoltcp::wire::Icmpv6Repr::EchoRequest {
            ident: self.ident,
            seq_no: seq,
            data: payload,
        };
        let mut packet = vec![0u8; repr.buffer_len()];
        repr.emit(
            &IpAddress::Ipv6(Ipv6Address::from_bytes(&self.our_addr.octets())),
            &IpAddress::Ipv6(Ipv6Address::from_bytes(&dst.octets())),
            &mut smoltcp::wire::Icmpv6Packet::new_unchecked(&mut packet),
            &ChecksumCapabilities::ignored(),
        );

        std::future::poll_fn(|cx| {
            let mut s = lock_state(&self.state);
            if s.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "netstack closed",
                )));
            }
            let sock = s.sockets.get_mut::<icmp::Socket>(self.handle);
            if sock.can_send() {
                return Poll::Ready(
                    match sock.send_slice(
                        &packet,
                        IpAddress::Ipv6(Ipv6Address::from_bytes(&dst.octets())),
                    ) {
                        Ok(()) => {
                            drop(s);
                            self.poll_wakeup.notify_one();
                            Ok(())
                        }
                        Err(e) => Err(io::Error::other(format!("{:?}", e))),
                    },
                );
            }
            s.wakers.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Wait for the next queued echo reply. Returns the reply's sequence
    /// number and source address; replies for other sequence numbers can
    /// arrive late and must be drained by the caller.
    pub async fn recv_reply(&self, buf: &mut [u8]) -> io::Result<(u16, Ipv6Addr)> {
        let (n, src) = std::future::poll_fn(|cx| {
            let mut s = lock_state(&self.state);
            if s.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "netstack closed",
                )));
            }
            let sock = s.sockets.get_mut::<icmp::Socket>(self.handle);
            if sock.can_recv() {
                return Poll::Ready(match sock.recv_slice(buf) {
                    Ok((n, src)) => Ok((n, src)),
                    Err(e) => Err(io::Error::other(format!("{:?}", e))),
                });
            }
            s.wakers.push(cx.waker().clone());
            Poll::Pending
        })
        .await?;

        let src_ip = match src {
            IpAddress::Ipv6(a) => {
                let octets: [u8; 16] = a.as_bytes().try_into().unwrap();
                Ipv6Addr::from(octets)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-IPv6 echo reply",
                ))
            }
        };
        let packet = smoltcp::wire::Icmpv6Packet::new_unchecked(&buf[..n]);
        let seq = packet.echo_seq_no();
        Ok((seq, src_ip))
    }
}

impl Drop for PingSocket {
    fn drop(&mut self) {
        lock_state(&self.state).sockets.remove(self.handle);
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Wait for a background task to finish with a grace period, then abort it.
async fn join_with_grace(handle: &mut tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(Duration::from_secs(2), &mut *handle)
        .await
        .is_err()
    {
        handle.abort();
        let _ = handle.await;
    }
}

/// Create a socket in LISTEN state on the given endpoint.
fn new_listen_socket(sockets: &mut SocketSet, ep: IpListenEndpoint) -> SocketHandle {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_nagle_enabled(false);
    sock.set_keep_alive(Some(TCP_KEEP_ALIVE.into()));
    sock.set_timeout(Some(TCP_TIMEOUT.into()));
    let _ = sock.listen(ep);
    sockets.add(sock)
}

/// Limit smoltcp's ingress drain to one packet without moving or copying queues.
struct SinglePacketDevice<'a> {
    device: &'a mut YggDevice,
    received: bool,
}

impl Device for SinglePacketDevice<'_> {
    type RxToken<'a> = device::YggRxToken where Self: 'a;
    type TxToken<'a> = device::YggTxToken<'a> where Self: 'a;

    fn receive(&mut self, timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.received {
            return None;
        }
        self.received = true;
        self.device.receive(timestamp)
    }

    fn transmit(&mut self, timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        self.device.transmit(timestamp)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.device.capabilities()
    }
}

/// Parse an IPv4 CIDR string like "10.99.0.1/24" into a smoltcp address +
/// prefix length.  Returns `None` on any parse error.
#[cfg(feature = "ckr")]
fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Address, u8)> {
    let (addr_str, prefix_str) = cidr.split_once('/')?;
    let addr: std::net::Ipv4Addr = addr_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    Some((Ipv4Address::from_bytes(&addr.octets()), prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use yggdrasil::core::Core;

    // No overlay tasks: each test controls exactly when commands and packets run.
    fn isolated_netstack(host: u16) -> YggNetstack {
        let our_addr = Ipv6Addr::new(0x200, 0, 0, 0, 0, 0, 0, host);
        let mut device = YggDevice::new(1500);
        let mut cfg = SmolConfig::new(HardwareAddress::Ip);
        cfg.random_seed = u64::from(host);
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
        let ip = Ipv6Address::from_bytes(&our_addr.octets());
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(ip, 128))).unwrap();
        });
        iface.routes_mut().add_default_ipv6_route(ip).unwrap();
        YggNetstack {
            state: Arc::new(Mutex::new(NetstackState {
                iface,
                device,
                sockets: SocketSet::new(vec![]),
                tcp_liveness: TcpLiveness::default(),
                wakers: Vec::new(),
                pending_connects: Vec::new(),
                listeners: Vec::new(),
                closing: Vec::new(),
                closed: false,
            })),
            poll_wakeup: Arc::new(Notify::new()),
            tasks: Mutex::new(None),
            our_addr,
            mtu: 1500,
        }
    }

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut TaskContext::from_waker(Waker::noop()))
    }

    #[derive(Default)]
    struct WakeCounter(AtomicU64);

    impl std::task::Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn packets_at(netstack: &YggNetstack, millis: i64) -> Vec<Vec<u8>> {
        let (packets, wakers) = {
            let mut state = lock_state(&netstack.state);
            state.process_connects();
            state.run_poll(SmolInstant::from_millis(millis))
        };
        for waker in wakers {
            waker.wake();
        }
        packets
    }

    fn exchange_at(client: &YggNetstack, server: &YggNetstack, millis: i64) -> usize {
        let mut count = 0;
        for _ in 0..4 {
            let packets = packets_at(client, millis);
            count += packets.len();
            lock_state(&server.state).device.rx_queue.extend(packets);
            let packets = packets_at(server, millis);
            count += packets.len();
            lock_state(&client.state).device.rx_queue.extend(packets);
        }
        count
    }

    #[tokio::test]
    async fn cancelled_dial_releases_socket_at_every_handoff() {
        for stage in 0..4 {
            let client = isolated_netstack(1);
            let server = isolated_netstack(2);
            let _listener = server.listen_tcp(18185).unwrap();
            let mut dial = Box::pin(client.dial_tcp(SocketAddr::new(server.our_addr.into(), 18185)));
            assert!(poll_once(dial.as_mut()).is_pending());
            assert_eq!(lock_state(&client.state).sockets.iter().count(), 1);
            if stage >= 1 {
                lock_state(&client.state).process_connects();
            }
            if stage >= 2 {
                assert!(poll_once(dial.as_mut()).is_pending());
            }
            if stage >= 3 {
                exchange_at(&client, &server, 0);
                let state = lock_state(&client.state);
                assert!(state.sockets.iter().any(|(_, socket)| {
                    matches!(socket, Socket::Tcp(tcp) if tcp.state() == tcp::State::Established)
                }));
            }
            drop(dial);
            {
                let state = lock_state(&client.state);
                assert!(state.pending_connects.is_empty(), "cancelled command retained");
                assert_eq!(state.sockets.iter().count(), 0, "cancelled socket retained at stage {stage}");
                assert!(state.closing.is_empty());
            }
            // Reuse the vacant SocketHandle: stale commands must not connect it.
            let mut state = lock_state(&client.state);
            let replacement = state.new_tcp_socket();
            state.process_connects();
            assert_eq!(state.sockets.get::<tcp::Socket>(replacement).state(), tcp::State::Closed);
        }
    }

    #[tokio::test]
    async fn connect_error_and_shutdown_release_dial_ownership() {
        let client = isolated_netstack(1);
        let remote = SocketAddr::new(isolated_netstack(2).our_addr.into(), 0);
        let mut dial = Box::pin(client.dial_tcp(remote));
        assert!(poll_once(dial.as_mut()).is_pending());
        lock_state(&client.state).process_connects();
        assert!(matches!(poll_once(dial.as_mut()), Poll::Ready(Err(_))));
        drop(dial);
        assert_eq!(lock_state(&client.state).sockets.iter().count(), 0);

        for processed in [false, true] {
            let client = isolated_netstack(1);
            let remote = SocketAddr::new(isolated_netstack(2).our_addr.into(), 18185);
            let mut dial = Box::pin(client.dial_tcp(remote));
            assert!(poll_once(dial.as_mut()).is_pending());
            if processed {
                lock_state(&client.state).process_connects();
                assert!(poll_once(dial.as_mut()).is_pending());
            }
            client.shutdown().await;
            assert!(matches!(poll_once(dial.as_mut()), Poll::Ready(Err(_))));
            drop(dial);
            assert_eq!(lock_state(&client.state).sockets.iter().count(), 0);
            let mut late_dial = Box::pin(client.dial_tcp(remote));
            assert!(matches!(poll_once(late_dial.as_mut()), Poll::Ready(Err(_))));
            assert_eq!(lock_state(&client.state).sockets.iter().count(), 0);
        }
    }

    #[tokio::test]
    async fn refused_connection_frees_socket_and_shutdown_preserves_live_handles() {
        let client = isolated_netstack(1);
        let server = isolated_netstack(2);
        let remote = SocketAddr::new(server.our_addr.into(), 18185);
        let mut refused = Box::pin(client.dial_tcp(remote));
        assert!(poll_once(refused.as_mut()).is_pending());
        exchange_at(&client, &server, 0);
        assert!(matches!(poll_once(refused.as_mut()), Poll::Ready(Err(_))));
        drop(refused);
        assert_eq!(lock_state(&client.state).sockets.iter().count(), 0);

        let listener = server.listen_tcp(18185).unwrap();
        let mut dial = Box::pin(client.dial_tcp(remote));
        assert!(poll_once(dial.as_mut()).is_pending());
        exchange_at(&client, &server, 0);
        let outgoing = match poll_once(dial.as_mut()) {
            Poll::Ready(Ok(stream)) => stream,
            _ => panic!("dial did not establish"),
        };
        let mut accept = Box::pin(listener.accept());
        let incoming = match poll_once(accept.as_mut()) {
            Poll::Ready(Ok(stream)) => stream,
            _ => panic!("connection was not accepted"),
        };
        client.shutdown().await;
        server.shutdown().await;
        server.shutdown().await;
        for stream in [&outgoing, &incoming] {
            let state = lock_state(&stream.state);
            assert_eq!(state.sockets.iter().count(), 1);
            assert_eq!(state.sockets.get::<tcp::Socket>(stream.handle).state(), tcp::State::Closed);
        }
        drop(outgoing);
        drop(incoming);
        assert_eq!(lock_state(&client.state).sockets.iter().count(), 0);
        assert_eq!(lock_state(&server.state).sockets.iter().count(), 0);
    }

    #[test]
    fn tcp_listener_reserves_port_until_dropped() {
        let server = isolated_netstack(2);
        let listener = server.listen_tcp(18185).unwrap();
        assert!(matches!(
            server.listen_tcp(18185),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse
        ));
        assert_eq!(lock_state(&server.state).sockets.iter().count(), LISTEN_POOL);
        drop(listener);
        assert!(lock_state(&server.state).listeners.is_empty());
        assert_eq!(lock_state(&server.state).sockets.iter().count(), 0);
        let _rebound = server.listen_tcp(18185).unwrap();
        assert_eq!(lock_state(&server.state).sockets.iter().count(), LISTEN_POOL);
    }

    #[tokio::test]
    async fn listener_drop_releases_queued_connections_and_preserves_accepted_streams() {
        let client = isolated_netstack(1);
        let server = isolated_netstack(2);
        let listener = server.listen_tcp(18185).unwrap();
        let remote = SocketAddr::new(server.our_addr.into(), 18185);
        let mut outgoing = Vec::new();
        for port in [49152, 49153] {
            let mut dial = Box::pin(client.dial_tcp(remote));
            assert!(poll_once(dial.as_mut()).is_pending());
            lock_state(&client.state).pending_connects[0].local_port = port;
            exchange_at(&client, &server, 0);
            let Poll::Ready(Ok(stream)) = poll_once(dial.as_mut()) else {
                panic!("dial did not establish");
            };
            outgoing.push(stream);
        }
        assert_eq!(lock_state(&server.state).listeners[0].accept_queue.len(), 2);
        let incoming = listener.accept().await.unwrap();
        drop(listener);
        assert_eq!(lock_state(&server.state).sockets.iter().count(), 1);

        // Reuse the queued socket's handle. Its old deadline must not abort
        // a new listening socket or cause the pool to grow a replacement.
        let rebound = server.listen_tcp(18185).unwrap();
        outgoing[0].write_all(b"kept").await.unwrap();
        exchange_at(&client, &server, 100);
        packets_at(&server, TCP_TIMEOUT.as_millis() as i64);
        {
            let state = lock_state(&server.state);
            assert_eq!(state.sockets.iter().count(), LISTEN_POOL + 1);
            let socket = state.sockets.get::<tcp::Socket>(incoming.handle);
            assert_eq!(socket.state(), tcp::State::Established);
            assert_eq!(socket.recv_queue(), 4);
        }
        server.shutdown().await;
        drop(rebound);
        drop(incoming);
        assert_eq!(lock_state(&server.state).sockets.iter().count(), 0);
    }

    #[tokio::test]
    async fn shutdown_wakes_accept_and_rejects_late_accept_and_listen() {
        let server = isolated_netstack(2);
        let listener = server.listen_tcp(18185).unwrap();
        let mut accept = Box::pin(listener.accept());
        let wakes = Arc::new(WakeCounter::default());
        let waker = Waker::from(wakes.clone());
        assert!(accept.as_mut().poll(&mut TaskContext::from_waker(&waker)).is_pending());
        server.shutdown().await;
        assert!(wakes.0.load(Ordering::Relaxed) > 0, "shutdown did not wake accept");
        assert!(matches!(poll_once(accept.as_mut()), Poll::Ready(Err(_))));
        let mut late_accept = Box::pin(listener.accept());
        assert!(matches!(poll_once(late_accept.as_mut()), Poll::Ready(Err(_))));
        assert!(server.listen_tcp(18186).is_err());
        assert_eq!(lock_state(&server.state).sockets.iter().count(), 0);
    }

    #[tokio::test]
    async fn syn_batch_larger_than_listen_pool_completes_without_refusal() {
        let client = isolated_netstack(1);
        let server = isolated_netstack(2);
        let listener = server.listen_tcp(18185).unwrap();
        let remote = SocketAddr::new(server.our_addr.into(), 18185);
        let mut dials: Vec<_> = (0..16).map(|_| Box::pin(client.dial_tcp(remote))).collect();
        for (index, dial) in dials.iter_mut().enumerate() {
            assert!(poll_once(dial.as_mut()).is_pending());
            lock_state(&client.state).pending_connects.last_mut().unwrap().local_port = 49152 + index as u16;
        }
        let syns = packets_at(&client, 0);
        assert_eq!(syns.len(), 16);
        lock_state(&server.state).device.rx_queue.extend(syns);
        exchange_at(&client, &server, 0);
        let mut streams = Vec::new();
        for mut dial in dials {
            match poll_once(dial.as_mut()) {
                Poll::Ready(Ok(stream)) => streams.push(stream),
                _ => panic!("batched SYN failed to establish"),
            }
            let mut accept = Box::pin(listener.accept());
            match poll_once(accept.as_mut()) {
                Poll::Ready(Ok(stream)) => streams.push(stream),
                _ => panic!("batched connection was not accepted"),
            }
        }
    }

    #[tokio::test]
    async fn outgoing_pings_do_not_extend_the_last_tcp_ack_deadline() {
        let client = isolated_netstack(1);
        let server = isolated_netstack(2);
        let listener = server.listen_tcp(18185).unwrap();
        let mut dial = Box::pin(client.dial_tcp(SocketAddr::new(server.our_addr.into(), 18185)));
        assert!(poll_once(dial.as_mut()).is_pending());
        exchange_at(&client, &server, 0);
        let mut outgoing = dial.await.unwrap();
        let mut incoming = listener.accept().await.unwrap();

        // Confirm the last server write with a pure ACK, well after the
        // handshake. The next write will find smoltcp's TX buffer empty.
        incoming.write_all(b"authenticated").await.unwrap();
        let data = packets_at(&server, 10_000);
        assert!(!data.is_empty());
        lock_state(&client.state).device.rx_queue.extend(data);
        let last_data = 10_000;
        let mut acks = packets_at(&client, last_data);
        acks.extend(packets_at(&client, 10_050));
        assert!(!acks.is_empty());
        lock_state(&server.state).device.rx_queue.extend(acks);
        let last_ack = 10_100;
        packets_at(&server, last_ack);
        let mut received = [0; 13];
        outgoing.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"authenticated");

        // Partition the peers. Each side must time out relative to its own
        // last input (data on the client and a pure ACK on the server).
        for (stack, stream, last_rx) in [
            (&server, &mut incoming, last_ack),
            (&client, &mut outgoing, last_data),
        ] {
            let handle = stream.handle;
            let socket_state = || {
                let state = lock_state(&stack.state);
                let socket = state.sockets.get::<tcp::Socket>(handle);
                (socket.state(), socket.send_queue())
            };
            assert_eq!(socket_state(), (tcp::State::Established, 0));
            for elapsed in (25_000..120_000).step_by(25_000) {
                stream.write_all(b"ping").await.unwrap();
                packets_at(stack, last_rx + elapsed);
            }
            packets_at(stack, last_rx + 119_999);
            assert_eq!(socket_state().0, tcp::State::Established);
            packets_at(stack, last_rx + 120_000);
            assert_eq!(socket_state().0, tcp::State::Closed);
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            assert!(stream.write_all(b"expired").await.is_err());
        }
    }

    #[tokio::test]
    async fn idle_peers_survive_keepalives_and_silent_peers_expire() {
        let client = isolated_netstack(1);
        let server = isolated_netstack(2);
        let listener = server.listen_tcp(18185).unwrap();
        let mut streams = Vec::new();
        // Two connections also exercise both listen-socket constructors.
        for _ in 0..2 {
            let mut dial = Box::pin(client.dial_tcp(SocketAddr::new(server.our_addr.into(), 18185)));
            assert!(poll_once(dial.as_mut()).is_pending());
            lock_state(&client.state).pending_connects.last_mut().unwrap().local_port = 49152 + streams.len() as u16;
            exchange_at(&client, &server, 0);
            match poll_once(dial.as_mut()) {
                Poll::Ready(Ok(stream)) => streams.push(stream),
                _ => panic!("dial did not establish"),
            }
            let mut accept = Box::pin(listener.accept());
            match poll_once(accept.as_mut()) {
                Poll::Ready(Ok(stream)) => streams.push(stream),
                _ => panic!("connection was not accepted"),
            }
        }
        let mut keepalive_packets = 0;
        for millis in (1000..=300_000).step_by(1000) {
            keepalive_packets += exchange_at(&client, &server, millis);
        }
        assert!(keepalive_packets > 0, "idle peers exchanged no probes");
        for stream in &streams {
            assert_eq!(lock_state(&stream.state).sockets.get::<tcp::Socket>(stream.handle).state(), tcp::State::Established);
        }
        // Drop every packet in both directions while advancing only network time.
        for millis in (301_000..=421_000).step_by(1000) {
            packets_at(&client, millis);
            packets_at(&server, millis);
        }
        for mut stream in streams {
            assert_eq!(lock_state(&stream.state).sockets.get::<tcp::Socket>(stream.handle).state(), tcp::State::Closed);
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
            assert!(stream.write_all(b"expired").await.is_err());
            let state = stream.state.clone();
            drop(stream);
            assert!(lock_state(&state).closing.is_empty(), "expired socket retained until grace timeout");
        }
    }

    async fn node() -> (Arc<Core>, Arc<YggNetstack>) {
        let mut cfg = crate::config::generate();
        cfg.peers.clear();
        cfg.multicast_interfaces.clear();
        let key = cfg.signing_key().unwrap();
        let addr = crate::config::addr_for_key(&key.verifying_key().to_bytes());
        let core = Core::new(key, cfg);
        core.init_links().await;
        core.start().await;
        let mtu = core.mtu();
        let rwc = ReadWriteCloser::new(
            core.clone(),
            mtu,
            #[cfg(feature = "ckr")]
            None,
            None,
        );
        core.set_path_notify(rwc.clone());
        let netstack = YggNetstack::new(
            rwc,
            addr,
            mtu,
            #[cfg(feature = "ckr")]
            None,
        );
        (core, netstack)
    }

    #[tokio::test]
    async fn idle_shutdown_does_not_wait_for_reader_abort_grace() {
        let (core, netstack) = node().await;
        tokio::task::yield_now().await;
        let start = std::time::Instant::now();
        netstack.shutdown().await;
        let elapsed = start.elapsed();
        let _ = core.close().await;
        assert!(elapsed < Duration::from_secs(1), "idle shutdown took {elapsed:?}");
    }

    #[tokio::test]
    async fn interactive_tcp_sockets_do_not_delay_small_writes() {
        let (core, netstack) = node().await;
        let listener = netstack.listen_tcp(18184).unwrap();
        let (outgoing_nagle, incoming_nagle) = {
            let mut state = lock_state(&netstack.state);
            let outgoing = state.new_tcp_socket();
            let outgoing_nagle = state.sockets.get::<tcp::Socket>(outgoing).nagle_enabled();
            state.sockets.remove(outgoing);
            let incoming_nagle = state.listeners[0]
                .listen_pool
                .iter()
                .any(|(handle, _)| state.sockets.get::<tcp::Socket>(*handle).nagle_enabled());
            (outgoing_nagle, incoming_nagle)
        };
        drop(listener);
        netstack.shutdown().await;
        let _ = core.close().await;
        assert!(!outgoing_nagle, "outgoing TCP delays small writes");
        assert!(!incoming_nagle, "listening TCP delays small writes");
    }

    #[tokio::test]
    async fn reading_received_data_wakes_network_poller() {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = format!("tcp://{}", reservation.local_addr().unwrap());
        drop(reservation);
        let (server_core, server) = node().await;
        server_core.listen(&peer).await.unwrap();
        let listener = server.listen_tcp(18183).unwrap();
        let (client_core, client) = node().await;
        client_core.add_peer(&peer).await.unwrap();
        let woke = tokio::time::timeout(Duration::from_secs(20), async {
            while !client_core.get_peers().await.iter().any(|peer| peer.up) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let mut outgoing = client
                .dial_tcp(SocketAddr::new(server.our_addr.into(), 18183))
                .await
                .unwrap();
            let mut incoming = listener.accept().await.unwrap();
            // Observe the receiver's wakeup independently of its poll task,
            // which would otherwise consume the notification concurrently.
            incoming.poll_wakeup = Arc::new(Notify::new());
            outgoing.write_all(b"data").await.unwrap();
            let mut bytes = [0; 4];
            incoming.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"data");
            tokio::time::timeout(Duration::from_millis(100), incoming.poll_wakeup.notified())
                .await
                .is_ok()
        })
        .await
        .expect("mesh transfer timed out");
        client.shutdown().await;
        server.shutdown().await;
        let _ = client_core.close().await;
        let _ = server_core.close().await;
        assert!(
            woke,
            "reading received data did not wake the network poller"
        );
    }
}
