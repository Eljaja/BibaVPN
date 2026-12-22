//! Yggdrasil transport for reaching a Biba server without its public IP.
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{io, pin::Pin, task::{Context, Poll}};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use yggdrasil::{core::Core, ipv6rwc::ReadWriteCloser};
use yggstack::{config, netstack::YggNetstack};

type ActiveMesh = Option<(std::sync::Weak<MeshNode>, SocketAddrV6)>;
static ACTIVE_MESH: std::sync::LazyLock<std::sync::Mutex<ActiveMesh>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));
static TRIAL_CORES: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));

/// A measured peer selected for the currently running VPN exit.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshPeerSwapResult {
    pub peer_uri: String,
    pub download_mbps: f64,
}

/// Scan isolated peers and promote the best measured live route.
/// Trials are sequential, isolated to one entry peer, and use authenticated VPN
/// streams to download bounded HTTPS payloads from speed.cloudflare.com. The
/// measurement includes VPN exit egress and test-origin conditions. The current
/// route stays active if its measurement fails twice or the gain is below 15%.
/// Success retains the tested node and mux, then fills parallel sessions in the
/// background. Existing flows have 15 seconds to drain before another scan.
/// This does not migrate TCP flows.
/// The caller must execute on the running client's Tokio runtime and persist
/// `peer_uri` only after this future succeeds. Stopping VPN cancels the scan.
pub async fn swap_active_mesh_peer(endpoint: &str) -> anyhow::Result<MeshPeerSwapResult> {
    crate::local_client::swap_active_mesh_peer(endpoint).await
}

pub(crate) fn connection_peers(selected: &str) -> Vec<String> {
    if selected.trim().is_empty() { bootstrap_peers() } else { vec![selected.trim().to_owned()] }
}

pub(crate) fn register_active(node: &Arc<MeshNode>, endpoint: SocketAddrV6) {
    *ACTIVE_MESH.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((Arc::downgrade(node), endpoint));
}

/// Measure a new TCP connection over the currently running mesh node.
pub async fn active_mesh_rtt(endpoint: &str) -> Option<u32> {
    let expected = parse_endpoint(endpoint).ok()?;
    let node = {
        let active = ACTIVE_MESH.lock().ok()?;
        let (node, address) = active.as_ref()?;
        if *address != expected { return None; }
        node.upgrade()?
    };
    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(5), node.netstack.dial_tcp(expected.into())).await.ok()?.ok()?;
    Some(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// Small, geographically diverse bootstrap pool. The core reconnects peers and
/// only treats a peer as up after the Yggdrasil handshake succeeds.
pub fn bootstrap_peers() -> Vec<String> {
    if let Ok(configured) = std::env::var("BIBA_YB_MESH_PEERS") {
        let peers: Vec<_> = configured.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
        if !peers.is_empty() {
            return peers;
        }
    }
    [
        "tls://yggno.de:18227",
        "tls://mskaeza.i113d.ru:12632",
        "tls://37.205.14.171:993?key=0009e16b9e3afe7b13c3612560410434d3dfc70c8a8a0a63e51e0470cb8124f6",
        "tls://ygg1.mk16.de:1338?key=0000000087ee9949eeab56bd430ee8f324cad55abf3993ed9b9be63ce693e18a",
    ].into_iter().map(str::to_owned).collect()
}

/// Accept only a nonzero TCP port on the Yggdrasil 200::/7 address range.
pub fn parse_endpoint(value: &str) -> anyhow::Result<SocketAddrV6> {
    match value.parse::<SocketAddr>()? {
        SocketAddr::V6(addr) if addr.ip().octets()[0] & 0xfe == 0x02 && addr.port() != 0 && addr.scope_id() == 0 => Ok(addr),
        _ => anyhow::bail!("yb-mesh endpoint must be a Yggdrasil IPv6 address and nonzero port"),
    }
}

/// A userspace IPv6 stack backed by one Yggdrasil node.
pub struct MeshNode {
    core: Arc<Core>,
    pub netstack: Arc<YggNetstack>,
    closed: AtomicBool,
    trial_permit: std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
}

// Core startup itself has await points before MeshNode can own the netstack.
// Keep cancellation cleanup and the trial permit alive through that window.
struct StartingCore {
    core: Option<Arc<Core>>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for StartingCore {
    fn drop(&mut self) {
        if let (Some(core), Ok(runtime)) = (self.core.take(), tokio::runtime::Handle::try_current()) {
            let permit = self.permit.take();
            runtime.spawn(async move {
                let _ = core.close().await;
                drop(permit);
            });
        }
    }
}

fn mesh_config(peers: Vec<String>) -> config::Config {
    let mut cfg = config::generate();
    cfg.peers = peers;
    // Core::start binds every generated listener, including the wildcard default.
    // Only the explicit, fallible listen loop in start_inner should bind sockets.
    cfg.listen.clear();
    cfg.multicast_interfaces.clear();
    cfg
}

impl MeshNode {
    /// Cleanup retains the permit, so cancelling a scan cannot overlap a new
    /// third trial core with two cores that are still shutting down.
    pub(crate) async fn start_trial(peer: String) -> anyhow::Result<Self> {
        let permit = TRIAL_CORES.clone().acquire_owned().await?;
        let node = Self::start_inner(vec![], vec![], Some(permit)).await?;
        node.core.add_peer(&peer).await.map_err(anyhow::Error::msg)?;
        Ok(node)
    }

    pub(crate) fn promote_trial(&self) {
        self.trial_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    pub async fn start(peers: Vec<String>, listen: Vec<String>) -> anyhow::Result<Self> {
        Self::start_inner(peers, listen, None).await
    }

    async fn start_inner(peers: Vec<String>, listen: Vec<String>, permit: Option<tokio::sync::OwnedSemaphorePermit>) -> anyhow::Result<Self> {
        let cfg = mesh_config(peers);
        let signing_key = cfg.signing_key().map_err(anyhow::Error::msg)?;
        let address = config::addr_for_key(&signing_key.verifying_key().to_bytes());
        let core = Core::new(signing_key, cfg);
        let mut startup = StartingCore { core: Some(core.clone()), permit };
        core.init_links().await;
        for uri in listen {
            core.listen(&uri).await.map_err(anyhow::Error::msg)?;
        }
        core.start().await;
        let mtu = core.mtu();
        let rwc = ReadWriteCloser::new(core.clone(), mtu, None);
        core.set_path_notify(rwc.clone());
        let netstack = YggNetstack::new(rwc, address, mtu);
        startup.core = None;
        Ok(Self { core, netstack, closed: AtomicBool::new(false), trial_permit: std::sync::Mutex::new(startup.permit.take()) })
    }

    pub async fn connected_peers(&self) -> usize {
        self.core.get_peers().await.into_iter().filter(|peer| peer.up).count()
    }

    pub async fn shutdown(&self) {
        if self.closed.load(Ordering::Acquire) { return; }
        self.netstack.shutdown().await;
        let _ = self.core.close().await;
        self.closed.store(true, Ordering::Release);
        self.trial_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

impl Drop for MeshNode {
    fn drop(&mut self) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let core = self.core.clone();
            let netstack = self.netstack.clone();
            let permit = self.trial_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
            runtime.spawn(async move {
                netstack.shutdown().await;
                let _ = core.close().await;
                drop(permit);
            });
        }
    }
}

#[derive(Clone)]
pub enum ServerRoute {
    Direct,
    Mesh { node: Arc<MeshNode>, endpoint: SocketAddrV6 },
    /// A decoy follows the selected route without retaining a retired mesh node.
    Shared(Arc<std::sync::RwLock<ServerRoute>>),
}

impl ServerRoute {
    pub fn mesh(node: Arc<MeshNode>, endpoint: &str) -> anyhow::Result<Self> {
        let endpoint = parse_endpoint(endpoint)?;
        register_active(&node, endpoint);
        Ok(Self::Mesh { node, endpoint })
    }

    pub async fn connect(&self, host: &str, port: u16) -> io::Result<ServerStream> {
        // Shared routes are only one level deep; snapshot before awaiting I/O.
        let route = match self {
            Self::Shared(route) => route.read().unwrap_or_else(|e| e.into_inner()).clone(),
            route => route.clone(),
        };
        match route {
            Self::Direct => crate::outbound_protect::tcp_connect_host_protected(host, port).await.map(ServerStream::Direct),
            Self::Mesh { node, endpoint } => node.netstack.dial_tcp(endpoint.into()).await.map(ServerStream::Mesh),
            Self::Shared(_) => Err(io::Error::other("nested shared mesh route")),
        }
    }
}

pub enum ServerStream {
    Direct(tokio::net::TcpStream),
    Mesh(yggstack::netstack::TcpStream),
}

impl AsyncRead for ServerStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_read(cx, buf),
            Self::Mesh(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_write(cx, buf),
            Self::Mesh(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_flush(cx),
            Self::Mesh(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_shutdown(cx),
            Self::Mesh(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_config_has_no_implicit_listeners() {
        let cfg = mesh_config(vec![]);
        assert!(cfg.listen.is_empty());
        assert!(cfg.multicast_interfaces.is_empty());
    }

    #[tokio::test]
    async fn explicit_listener_bind_failure_stops_startup() {
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("tcp://{}", busy.local_addr().unwrap());
        let result = MeshNode::start(vec![], vec![uri]).await;
        assert!(result.is_err(), "explicit listen address was ignored");
    }
}
