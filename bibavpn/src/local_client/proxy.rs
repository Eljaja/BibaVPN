//! Local proxy handshakes and per-request HTTP/1 routing.
use super::*;
use http::{header, HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1::{handshake, SendRequest};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use tokio::io::{AsyncWriteExt, DuplexStream};

type ProxyBody = UnsyncBoxBody<Bytes, hyper::Error>;

struct HttpUpstream {
    host: String,
    port: u16,
    direct: bool,
    sender: SendRequest<Incoming>,
}

#[derive(Clone, Copy)]
pub(crate) enum ConnectReply {
    Socks5,
    Http,
    // The HTTP dispatcher or SNI router owns the downstream reply.
    None,
}

impl ConnectReply {
    pub(crate) async fn success(self, local: &mut (impl AsyncWrite + Unpin)) -> anyhow::Result<()> {
        match self {
            Self::Socks5 => socks5::socks5_reply_ok(local).await,
            Self::Http => http_connect::reply_connect_ok(local).await,
            Self::None => Ok(()),
        }
    }

    async fn reject(
        self,
        local: &mut (impl AsyncWrite + Unpin),
        error: anyhow::Error,
    ) -> anyhow::Result<()> {
        match self {
            Self::Socks5 => {
                let _ = socks5::socks5_reply_err(local).await;
            }
            Self::Http => {
                let _ = http_connect::reply_connect_error(local, 502, "Bad Gateway").await;
            }
            Self::None => {}
        }
        Err(error)
    }
}

#[derive(Clone)]
pub(super) struct Proxy {
    cfg: Arc<ClientCfg>,
    slot: TcpMuxSlot,
    session: SessionGuard,
}

impl ClientCfg {
    pub(super) fn direct(&self, host: &str) -> bool {
        !self.force_tunnel && crate::domain_route::should_bypass(host)
    }
}

impl Proxy {
    pub(super) fn new(cfg: Arc<ClientCfg>, slot: TcpMuxSlot, session: SessionGuard) -> Self {
        Self { cfg, slot, session }
    }

    async fn connect_tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut local: S,
        host: &str,
        port: u16,
        mut prefix: Vec<u8>,
        reply: ConnectReply,
    ) -> anyhow::Result<()> {
        if !self.cfg.use_tcp_mux {
            return self.dedicated(local, host, port, prefix, reply).await;
        }
        // Only retry a full session when the exit has not attempted TCP connect.
        // Never replay an ambiguous reset, lost confirmation or local reply failure.
        let mut full = [0u64; 4];
        let mut full_count = 0;
        for attempt in 0..TCP_MUX_SLOT_RETRIES {
            if self.slot.lock().await.is_none() {
                if let Err(e) = connect_tcp_mux_handle(&self.cfg, &self.slot, &self.session).await {
                    return reply.reject(&mut local, e).await;
                }
            }
            let handle = {
                let slot = self.slot.lock().await;
                let Some(pool) = slot.as_ref() else { continue };
                pool.pick_excluding(&full[..full_count]).await
            };
            if let Some((id, handle)) = handle {
                match handle
                    .open_confirmed(local, host, port, &mut prefix, reply)
                    .await
                {
                    Ok(()) => {
                        if !self.cfg.force_tunnel {
                            CONFIRMED_OPENS.fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(());
                    }
                    Err(MuxOpenStreamDropped { local: socket, err }) => {
                        local = socket;
                        if err.is::<tcp_mux::MuxSessionFull>() && full_count < full.len() {
                            full[full_count] = id;
                            full_count += 1;
                            if full_count < usize::from(self.cfg.ws_parallel) && attempt + 1 < TCP_MUX_SLOT_RETRIES {
                                continue;
                            }
                        }
                        if self.cfg.reality_target.is_none()
                            && (err.is::<tcp_mux::MuxSessionFull>()
                                || err.is::<tcp_mux::MuxConfirmationUnsupported>())
                        {
                            // Admission and capability failures leave the destination untouched.
                            return self.dedicated(local, host, port, prefix, reply).await;
                        }
                        if !tcp_mux_writer_gone(&err) || attempt + 1 == TCP_MUX_SLOT_RETRIES {
                            return reply.reject(&mut local, err).await;
                        }
                    }
                }
            } else if full_count != 0 {
                if self.cfg.reality_target.is_none() {
                    return self.dedicated(local, host, port, prefix, reply).await;
                }
                return reply.reject(&mut local, tcp_mux::MuxSessionFull.into()).await;
            }
            tcp_mux::prune_stopped_mux_sessions(&self.slot).await;
            sleep_mux_slot_retry(attempt).await;
        }
        reply
            .reject(
                &mut local,
                anyhow::anyhow!("tcp mux: open stream retries exhausted"),
            )
            .await
    }

    async fn dedicated<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut local: S,
        host: &str,
        port: u16,
        prefix: Vec<u8>,
        reply: ConnectReply,
    ) -> anyhow::Result<()> {
        let (ws, crypto, prefetched) = match open_legacy_biba_channel(&self.cfg, host, port).await {
            Ok(opened) => opened,
            Err(e) => return reply.reject(&mut local, e).await,
        };
        reply.success(&mut local).await?;
        let cfg = self.cfg.clone();
        self.session.push_task(tokio::spawn(async move {
            if let Err(e) = ws_bridge::bridge_ws_tcp_padded(
                ws,
                prefetched,
                local,
                prefix,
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
            {
                debug!("dedicated TCP bridge ended: {e:#}");
            }
        }));
        Ok(())
    }

    // Only framed HTTP and late SNI routing need an intermediate byte stream.
    async fn tunnel_socket(&self, host: &str, port: u16) -> anyhow::Result<DuplexStream> {
        let (client, bridge) = tokio::io::duplex(64 * 1024);
        self.connect_tunnel(bridge, host, port, Vec::new(), ConnectReply::None)
            .await?;
        Ok(client)
    }

    pub(super) async fn connect(
        &self,
        mut local: TcpStream,
        host: String,
        port: u16,
        prefix: Vec<u8>,
        reply: ConnectReply,
    ) -> anyhow::Result<()> {
        if self.cfg.direct(&host) {
            let remote = match direct_socket(&self.cfg, &host, port).await {
                Ok(socket) => socket,
                Err(e) => return reply.reject(&mut local, e).await,
            };
            reply.success(&mut local).await?;
            return relay(local, remote, &prefix).await;
        }
        if !self.cfg.force_tunnel
            && port == 443
            && host.parse::<IpAddr>().is_ok()
            && crate::domain_route::bypass_domains_active()
        {
            // ClientHello normally follows the proxy reply. Confirm a usable
            // route first and hold the payload until we know the SNI.
            let remote = match self.tunnel_socket(&host, port).await {
                Ok(socket) => socket,
                Err(e) => return reply.reject(&mut local, e).await,
            };
            reply.success(&mut local).await?;
            let prefix = peek_tls_client_hello_record(&mut local, prefix).await;
            if crate::domain_route::extract_client_hello_sni(&prefix)
                .is_some_and(|sni| crate::domain_route::matches_active_bypass(&sni))
            {
                drop(remote);
                return relay(local, direct_socket(&self.cfg, &host, port).await?, &prefix).await;
            }
            return relay(local, remote, &prefix).await;
        }
        self.connect_tunnel(local, &host, port, prefix, reply).await
    }

    pub(super) async fn serve_http(self, local: TcpStream, prefix: Vec<u8>) -> anyhow::Result<()> {
        let (reader, writer) = local.into_split();
        let stream = tokio::io::join(std::io::Cursor::new(prefix).chain(reader), writer);
        // HTTP/1 forwards one request at a time. Keep only the last origin on
        // this downstream socket. Dropping its sender closes the idle driver.
        let upstream = Arc::new(Mutex::new(None));
        let service = hyper::service::service_fn(move |request| {
            let proxy = self.clone();
            let upstream = upstream.clone();
            async move {
                let mut upstream = upstream.lock().await;
                let response = proxy
                    .forward(request, &mut upstream)
                    .await
                    .unwrap_or_else(|e| {
                        debug!("HTTP forward failed: {e:#}");
                        empty_response(StatusCode::BAD_GATEWAY)
                    });
                Ok::<_, Infallible>(response)
            }
        });
        hyper::server::conn::http1::Builder::new()
            .max_buf_size(64 * 1024)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await?;
        Ok(())
    }

    async fn forward(
        &self,
        mut req: Request<Incoming>,
        cached: &mut Option<HttpUpstream>,
    ) -> anyhow::Result<Response<ProxyBody>> {
        let uri = req.uri();
        let Some(authority) = uri.authority() else {
            return Ok(empty_response(StatusCode::BAD_REQUEST));
        };
        let connect = req.method() == Method::CONNECT;
        if (!connect && uri.scheme_str() != Some("http")) || authority.as_str().contains('@') {
            return Ok(empty_response(StatusCode::BAD_REQUEST));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = authority
            .port_u16()
            .unwrap_or(if connect { 443 } else { 80 });
        let direct = self.cfg.direct(host);
        if connect {
            // A persistent proxy connection can switch from plain HTTP to CONNECT.
            *cached = None;
            if direct {
                let stream = direct_socket(&self.cfg, host, port).await?;
                return Ok(self.upgrade(req, stream));
            }
            let stream = self.tunnel_socket(host, port).await?;
            return Ok(self.upgrade(req, stream));
        }

        let mut upstream = self
            .http_upstream(cached.take(), host, port, direct)
            .await?;
        let authority = authority.as_str().parse()?;
        *req.uri_mut() = req
            .uri()
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .parse()?;
        strip_hop_headers(req.headers_mut());
        req.headers_mut().insert(header::HOST, authority);

        // Once dispatched the origin might have processed the request. Never replay it.
        let mut response = upstream.sender.send_request(req).await?;
        *cached = Some(upstream);
        strip_hop_headers(response.headers_mut());
        Ok(response.map(BodyExt::boxed_unsync))
    }

    async fn http_upstream(
        &self,
        cached: Option<HttpUpstream>,
        host: &str,
        port: u16,
        direct: bool,
    ) -> anyhow::Result<HttpUpstream> {
        if let Some(mut upstream) = cached {
            if upstream.port == port
                && upstream.direct == direct
                && upstream.host.eq_ignore_ascii_case(host)
                && upstream.sender.ready().await.is_ok()
            {
                return Ok(upstream);
            }
        }
        let sender = if direct {
            self.http_sender(direct_socket(&self.cfg, host, port).await?)
                .await?
        } else {
            self.http_sender(self.tunnel_socket(host, port).await?)
                .await?
        };
        Ok(HttpUpstream {
            host: host.to_owned(),
            port,
            direct,
            sender,
        })
    }

    async fn http_sender<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
    ) -> anyhow::Result<SendRequest<Incoming>> {
        let (sender, connection) = handshake(TokioIo::new(stream)).await?;
        self.session.push_task(tokio::spawn(async move {
            let _ = connection.await;
        }));
        Ok(sender)
    }

    fn upgrade<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut req: Request<Incoming>,
        mut stream: S,
    ) -> Response<ProxyBody> {
        let upgraded = hyper::upgrade::on(&mut req);
        self.session.push_task(tokio::spawn(async move {
            if let Ok(local) = upgraded.await {
                let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(local), &mut stream).await;
            }
        }));
        empty_response(StatusCode::OK)
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    for value in headers
        .get_all(header::CONNECTION)
        .iter()
        .cloned()
        .collect::<Vec<_>>()
    {
        for name in value.to_str().unwrap_or_default().split(',') {
            headers.remove(name.trim());
        }
    }
    for key in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "upgrade",
        "te",
        "transfer-encoding",
        "trailer",
    ] {
        headers.remove(key);
    }
}

fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    let body = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

async fn direct_socket(cfg: &ClientCfg, host: &str, port: u16) -> anyhow::Result<TcpStream> {
    anyhow::ensure!(
        !cfg.block_direct,
        "direct connection to {host} is blocked by --block-direct"
    );
    log_direct_bypass(host);
    let remote = crate::outbound_protect::tcp_connect_host_protected(host, port).await?;
    let _ = remote.set_nodelay(true);
    Ok(remote)
}

async fn relay(
    mut local: TcpStream,
    mut remote: impl AsyncRead + AsyncWrite + Unpin,
    prefix: &[u8],
) -> anyhow::Result<()> {
    remote.write_all(prefix).await?;
    tokio::io::copy_bidirectional(&mut local, &mut remote).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    async fn downstream() -> BufReader<TcpStream> {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(proxy.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = proxy.accept().await.unwrap();
        let cfg = super::super::http_split_bypass_tests::dummy_http_cfg();
        let (_stop, shutdown) = watch::channel(false);
        tokio::spawn(handle_http_peer(
            local,
            cfg,
            Arc::new(Mutex::new(None)),
            SessionGuard::new(shutdown),
        ));
        BufReader::new(client)
    }

    async fn headers(peer: &mut BufReader<TcpStream>) -> String {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(peer.read_line(&mut head).await.unwrap(), 0, "EOF: {head}");
        }
        head
    }

    async fn request(client: &mut BufReader<TcpStream>, method: &str, host: &str, path: &str) {
        let req = format!("{method} http://{host}/{path} HTTP/1.1\r\nHost: ignored\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
    }

    async fn expect_ok(client: &mut BufReader<TcpStream>) {
        assert!(headers(client).await.starts_with("HTTP/1.1 200"));
        let mut body = [0; 2];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"ok");
    }

    #[tokio::test]
    async fn eight_gets_reuse_one_upstream_until_downstream_closes() {
        timeout(Duration::from_secs(3), async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = origin.local_addr().unwrap().to_string();
            let mut client = downstream().await;
            request(&mut client, "GET", &host, "0").await;
            let mut upstream = BufReader::new(origin.accept().await.unwrap().0);
            for i in 0..8 {
                if i > 0 {
                    request(&mut client, "GET", &host, &i.to_string()).await;
                }
                let head = headers(&mut upstream).await;
                assert!(head.starts_with(&format!("GET /{i} HTTP/1.1\r\n")));
                assert!(head
                    .to_ascii_lowercase()
                    .contains(&format!("host: {host}\r\n")));
                assert!(!head.to_ascii_lowercase().contains("connection: close"));
                upstream.write_all(OK).await.unwrap();
                expect_ok(&mut client).await;
            }
            drop(client);
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn changing_host_or_port_releases_previous_upstream() {
        timeout(Duration::from_secs(3), async {
            let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = downstream().await;
            let mut previous: Option<BufReader<TcpStream>> = None;
            for (origin, host) in [(&a, "127.0.0.1"), (&a, "localhost"), (&b, "localhost")] {
                let target = format!("{host}:{}", origin.local_addr().unwrap().port());
                request(&mut client, "GET", &target, "x").await;
                if let Some(mut old) = previous.take() {
                    assert_eq!(old.read(&mut [0]).await.unwrap(), 0);
                }
                let mut upstream = BufReader::new(origin.accept().await.unwrap().0);
                assert!(headers(&mut upstream).await.starts_with("GET /x "));
                upstream.write_all(OK).await.unwrap();
                expect_ok(&mut client).await;
                previous = Some(upstream);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn origin_close_reconnects_but_dispatched_post_is_never_replayed() {
        timeout(Duration::from_secs(3), async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = origin.local_addr().unwrap().to_string();
            let mut client = downstream().await;
            request(&mut client, "GET", &host, "close").await;
            let mut first = BufReader::new(origin.accept().await.unwrap().0);
            assert!(headers(&mut first).await.starts_with("GET /close "));
            first
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            expect_ok(&mut client).await;
            request(&mut client, "GET", &host, "next").await;
            let mut second = BufReader::new(origin.accept().await.unwrap().0);
            assert!(headers(&mut second).await.starts_with("GET /next "));
            second.write_all(OK).await.unwrap();
            expect_ok(&mut client).await;

            request(&mut client, "POST", &host, "once").await;
            assert!(headers(&mut second).await.starts_with("POST /once "));
            drop(second);
            assert!(headers(&mut client).await.starts_with("HTTP/1.1 502"));
        })
        .await
        .unwrap();
    }
}
