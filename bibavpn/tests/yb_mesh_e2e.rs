//! Real Biba SOCKS tunnel through two local mesh nodes; the configured public IP is unreachable.
use bibavpn::yb_mesh::MeshNode;
use std::{net::TcpListener as StdListener, process::{Child, Command, Stdio}, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream, UdpSocket}, time::{sleep, timeout}};
use yggstack::{forward::tcp::{spawn_local_tcp, spawn_remote_tcp}, mapping::TcpMapping, stats::ListenerStatsRegistry};

struct Process(Child);
impl Drop for Process { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
fn unused_port() -> u16 { StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() }

fn start_server(server_port: u16, metrics_port: Option<u16>) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bibavpn-server"));
    command.args(["--lab", "--listen", &format!("127.0.0.1:{server_port}"), "--self-signed-san", "localhost", "--psk", "0123456789abcdef0123456789abcdef"]);
    if let Some(port) = metrics_port { command.args(["--metrics-listen", &format!("127.0.0.1:{port}")]); }
    Process(command.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap())
}

fn start_client(peer_port: u16, endpoint: &str, socks_port: u16, no_mux: bool) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bibavpn-client"));
    if no_mux { command.arg("--no-mux"); }
    Process(command
        .env("BIBA_YB_MESH_PEERS", format!("tcp://127.0.0.1:{peer_port}"))
        .args(["--lab", "--server", "203.0.113.1:1", "--sni", "localhost", "--psk", "0123456789abcdef0123456789abcdef", "--insecure", "--yb-mesh", "--yb-mesh-endpoint", endpoint, "--socks5", &format!("127.0.0.1:{socks_port}")])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap())
}

async fn connect_socks(client: &mut Process, socks_port: u16, destination_port: u16) -> TcpStream {
    let mut socks = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", socks_port)).await { break s; }
        assert!(client.0.try_wait().unwrap().is_none(), "client exited during mesh startup");
        sleep(Duration::from_millis(100)).await;
    };
    socks.write_all(&[5, 1, 0]).await.unwrap();
    let mut hello = [0; 2]; socks.read_exact(&mut hello).await.unwrap(); assert_eq!(hello, [5, 0]);
    let port = destination_port.to_be_bytes();
    // This numeric hostname resolves locally at the server without taking
    // the client's literal-loopback bypass path.
    socks.write_all(&[5, 1, 0, 3, 5, b'1', b'2', b'7', b'.', b'1', port[0], port[1]]).await.unwrap();
    let mut reply = [0; 10]; socks.read_exact(&mut reply).await.unwrap(); assert_eq!(reply[1], 0);
    socks
}

async fn run_mesh_tunnel(no_mux: bool) {
    assert!(!bibavpn::domain_route::should_bypass("127.1"));
    // Reserve ports until their owners bind: otherwise the echo listener can
    // reuse the server port and the test ends up forwarding plaintext into TLS.
    let peer_reserved = StdListener::bind("127.0.0.1:0").unwrap();
    let server_reserved = StdListener::bind("127.0.0.1:0").unwrap();
    let socks_reserved = StdListener::bind("127.0.0.1:0").unwrap();
    let peer_port = peer_reserved.local_addr().unwrap().port();
    let server_port = server_reserved.local_addr().unwrap().port();
    let socks_port = socks_reserved.local_addr().unwrap().port();
    drop(peer_reserved);
    let node = MeshNode::start(vec![], vec![format!("tcp://127.0.0.1:{peer_port}")]).await.unwrap();
    let mapping = TcpMapping {
        listen: (node.netstack.our_addr, 18443).into(),
        target: ([127, 0, 0, 1], server_port).into(),
    };
    let endpoint = mapping.listen.to_string();
    let (stop, _) = tokio::sync::broadcast::channel(1);
    let (_, forward) = spawn_remote_tcp(node.netstack.clone(), mapping, stop.clone(), ListenerStatsRegistry::new());
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut b = [0; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
    });
    drop(server_reserved);
    let mut server = start_server(server_port, None);
    timeout(Duration::from_secs(10), async {
        loop {
            if TcpStream::connect(("127.0.0.1", server_port)).await.is_ok() { break; }
            assert!(server.0.try_wait().unwrap().is_none(), "server exited during startup");
            sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();
    drop(socks_reserved);
    let mut client = start_client(peer_port, &endpoint, socks_port, no_mux);
    timeout(Duration::from_secs(30), async {
        let mut socks = connect_socks(&mut client, socks_port, echo_port).await;
        socks.write_all(b"mesh").await.unwrap();
        let mut result = [0; 4]; socks.read_exact(&mut result).await.unwrap(); assert_eq!(&result, b"mesh");
    }).await.expect("mesh SOCKS tunnel timed out");
    // UDP ASSOCIATE also opens its server-side WSS through the mesh.
    timeout(Duration::from_secs(20), async {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut data = [0; 64];
            let (n, from) = udp_echo.recv_from(&mut data).await.unwrap();
            udp_echo.send_to(&data[..n], from).await.unwrap();
        });
        let mut control = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut hello = [0; 2]; control.read_exact(&mut hello).await.unwrap(); assert_eq!(hello, [5, 0]);
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0; 10]; control.read_exact(&mut reply).await.unwrap(); assert_eq!(reply[1], 0);
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp_port.to_be_bytes();
        udp.send_to(&[0, 0, 0, 1, 127, 0, 0, 1, port[0], port[1], b'u', b'd', b'p'], ("127.0.0.1", relay_port)).await.unwrap();
        let mut data = [0; 64];
        let (n, _) = udp.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[n-3..n], b"udp");
        echo_task.await.unwrap();
    }).await.expect("mesh UDP tunnel timed out");
    echo_task.await.unwrap();
    drop(client);
    stop.send(()).unwrap();
    timeout(Duration::from_secs(5), forward).await.expect("mesh forwarder did not stop").unwrap();
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mux_socks_uses_mesh_with_an_unreachable_public_server() { run_mesh_tunnel(false).await; }

#[tokio::test(flavor = "multi_thread")]
async fn nonmux_socks_uses_mesh_with_an_unreachable_public_server() { run_mesh_tunnel(true).await; }

#[tokio::test(flavor = "multi_thread")]
async fn mesh_tcp_forwarders_deliver_reply_after_client_half_close() {
    timeout(Duration::from_secs(30), async {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = format!("tcp://127.0.0.1:{}", unused_port());
        let server = MeshNode::start(vec![], vec![peer.clone()]).await.unwrap();
        let endpoint = (server.netstack.our_addr, 18445).into();
        let (stop, _) = tokio::sync::broadcast::channel(1);
        let stats = ListenerStatsRegistry::new();
        let (_, remote) = spawn_remote_tcp(
            server.netstack.clone(),
            TcpMapping { listen: endpoint, target: backend.local_addr().unwrap() },
            stop.clone(), stats.clone(),
        );
        let client = MeshNode::start(vec![peer], vec![]).await.unwrap();
        while client.connected_peers().await == 0 {
            sleep(Duration::from_millis(50)).await;
        }
        let listen = ([127, 0, 0, 1], unused_port()).into();
        let (_, local) = spawn_local_tcp(
            client.netstack.clone(),
            TcpMapping { listen, target: endpoint },
            stop.clone(), stats.clone(),
        );
        // Each listener subscribes to stop only after binding its socket.
        while stop.receiver_count() < 2 {
            assert!(!remote.is_finished() && !local.is_finished(), "mesh forwarder failed to bind");
            tokio::task::yield_now().await;
        }
        let mut outgoing = TcpStream::connect(listen).await.unwrap();
        let (mut incoming, _) = backend.accept().await.unwrap();
        let request = b"reply after EOF";
        outgoing.write_all(request).await.unwrap();
        outgoing.shutdown().await.unwrap();
        let mut received = Vec::new();
        incoming.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, request);

        // The reply spans multiple 64 KiB copies and must end with a FIN.
        let reply = vec![0x5a; 128 * 1024 + 17];
        let mut response = Vec::new();
        let (sent, read) = tokio::join!(
            async { incoming.write_all(&reply).await?; incoming.shutdown().await },
            outgoing.read_to_end(&mut response),
        );
        sent.unwrap();
        assert_eq!(read.unwrap(), reply.len());
        assert_eq!(response, reply);

        let listeners: Vec<serde_json::Value> = serde_json::from_str(&stats.to_json()).unwrap();
        assert_eq!(listeners.len(), 2);
        for listener in listeners {
            let (tx, rx) = match listener["Kind"].as_str().unwrap() {
                "local-tcp" => (request.len(), reply.len()),
                "remote-tcp" => (reply.len(), request.len()),
                kind => panic!("unexpected listener {kind}"),
            };
            assert_eq!(listener["TXBytes"], tx);
            assert_eq!(listener["RXBytes"], rx);
        }
        stop.send(()).unwrap();
        local.await.unwrap();
        remote.await.unwrap();
        client.shutdown().await;
        server.shutdown().await;
    }).await.expect("mesh TCP half-close timed out");
}

async fn active_server_sessions(metrics_port: u16) -> u64 {
    timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect(("127.0.0.1", metrics_port)).await.unwrap();
        stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "metrics request failed: {response}");
        response.lines().find_map(|line| line.strip_prefix("bibavpn_active_sessions "))
            .expect("active session metric missing").parse().unwrap()
    }).await.expect("metrics request timed out")
}

#[tokio::test(flavor = "multi_thread")]
async fn vanished_authenticated_mesh_client_releases_sessions_without_harming_idle_client() {
    timeout(Duration::from_secs(180), async {
        let peer_port = unused_port();
        let server_port = unused_port();
        let metrics_port = unused_port();
        let socks_ports = [unused_port(), unused_port()];
        let node = bibavpn::yb_mesh::MeshNode::start(vec![], vec![format!("tcp://127.0.0.1:{peer_port}")]).await.unwrap();
        let listener = node.netstack.listen_tcp(18444).unwrap();
        let (forward_count, forwards) = tokio::sync::watch::channel(0usize);
        let forward = tokio::spawn(async move {
            // Owning the children also ensures cancelling this task tears down
            // every local forward, including when an assertion fails.
            let mut sessions = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    incoming = listener.accept() => {
                        let mut incoming = incoming.unwrap();
                        sessions.spawn(async move {
                            let mut outgoing = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
                        });
                    }
                    result = sessions.join_next(), if !sessions.is_empty() => { result.unwrap().unwrap(); }
                }
                forward_count.send_replace(sessions.len());
            }
        });
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut sessions = tokio::task::JoinSet::new();
            for _ in 0..2 {
                let (mut stream, _) = echo.accept().await.unwrap();
                sessions.spawn(async move {
                    let mut data = [0; 1024];
                    loop {
                        let n = stream.read(&mut data).await.unwrap();
                        if n == 0 { break; }
                        stream.write_all(&data[..n]).await.unwrap();
                    }
                });
            }
            while let Some(result) = sessions.join_next().await { result.unwrap(); }
        });
        let mut server = start_server(server_port, Some(metrics_port));
        timeout(Duration::from_secs(10), async {
            loop {
                if TcpStream::connect(("127.0.0.1", server_port)).await.is_ok()
                    && TcpStream::connect(("127.0.0.1", metrics_port)).await.is_ok() { break; }
                assert!(server.0.try_wait().unwrap().is_none(), "server exited during startup");
                sleep(Duration::from_millis(50)).await;
            }
        }).await.expect("server did not start");
        let endpoint = format!("[{}]:18444", node.netstack.our_addr);
        let mut vanished = start_client(peer_port, &endpoint, socks_ports[0], true);
        let mut survivor = start_client(peer_port, &endpoint, socks_ports[1], true);
        let (vanished_socks, mut survivor_socks) = timeout(Duration::from_secs(30), async {
            let mut first = connect_socks(&mut vanished, socks_ports[0], echo_port).await;
            let mut second = connect_socks(&mut survivor, socks_ports[1], echo_port).await;
            for stream in [&mut first, &mut second] {
                stream.write_all(b"authenticated").await.unwrap();
                let mut reply = [0; 13];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"authenticated");
            }
            loop {
                let count = *forwards.borrow();
                if count == 2 && active_server_sessions(metrics_port).await == 2 { break; }
                sleep(Duration::from_millis(50)).await;
            }
            (first, second)
        }).await.expect("both clients did not authenticate and forward data");

        // SIGKILL drops the underlay connection without running the child's
        // userspace TCP shutdown, so the overlay receives no FIN.
        vanished.0.kill().unwrap();
        vanished.0.wait().unwrap();
        timeout(Duration::from_secs(125), async {
            loop {
                assert!(survivor.0.try_wait().unwrap().is_none(), "remaining client exited");
                let count = *forwards.borrow();
                if count == 1 && active_server_sessions(metrics_port).await == 1 { break; }
                sleep(Duration::from_millis(250)).await;
            }
        }).await.expect("vanished client's forward and server session survived the 120s liveness timeout plus 5s scheduling allowance");

        // Reuse the original idle session: a reconnect cannot hide accidental
        // retirement of the second client's established connection.
        timeout(Duration::from_secs(5), async {
            survivor_socks.write_all(b"still alive").await.unwrap();
            let mut reply = [0; 11];
            survivor_socks.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"still alive");
        }).await.expect("idle remaining client's established session stopped forwarding");
        assert_eq!(*forwards.borrow(), 1);
        assert_eq!(active_server_sessions(metrics_port).await, 1);
        drop(vanished_socks);
        drop(survivor_socks);
        timeout(Duration::from_secs(5), echo_task).await.expect("echo sessions were not released").unwrap();
        drop(survivor);
        forward.abort();
        let _ = forward.await;
        node.shutdown().await;
    }).await.expect("client disappearance regression exceeded its 180s deadline");
}
