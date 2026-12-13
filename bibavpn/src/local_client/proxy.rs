//! Local proxy handshakes and per-request HTTP/1 routing.
use super::*;
use http::{header, HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use tokio::io::{AsyncWriteExt, DuplexStream};

type ProxyBody = UnsyncBoxBody<Bytes, hyper::Error>;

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
        for attempt in 0..TCP_MUX_SLOT_RETRIES {
            if self.slot.lock().await.is_none() {
                if let Err(e) = connect_tcp_mux_handle(&self.cfg, &self.slot, &self.session).await {
                    return reply.reject(&mut local, e).await;
                }
            }
            let handle = {
                let slot = self.slot.lock().await;
                let Some(pool) = slot.as_ref() else { continue };
                pool.pick().await
            };
            if let Some(handle) = handle {
                match handle
                    .open_confirmed(local, host, port, &mut prefix, reply)
                    .await
                {
                    Ok(()) => return Ok(()),
                    Err(MuxOpenStreamDropped { local: socket, err }) => {
                        local = socket;
                        if self.cfg.reality_target.is_none()
                            && (err.is::<tcp_mux::MuxSessionFull>()
                                || err.is::<tcp_mux::MuxConfirmationUnsupported>())
                        {
                            // Both errors precede OPEN. Keep the existing pool alive.
                            return self.dedicated(local, host, port, prefix, reply).await;
                        }
                        if !tcp_mux_writer_gone(&err) || attempt + 1 == TCP_MUX_SLOT_RETRIES {
                            return reply.reject(&mut local, err).await;
                        }
                    }
                }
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
            let remote = match direct_socket(&host, port).await {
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
                return relay(local, direct_socket(&host, port).await?, &prefix).await;
            }
            return relay(local, remote, &prefix).await;
        }
        self.connect_tunnel(local, &host, port, prefix, reply).await
    }

    pub(super) async fn serve_http(self, local: TcpStream, prefix: Vec<u8>) -> anyhow::Result<()> {
        let (reader, writer) = local.into_split();
        let stream = tokio::io::join(std::io::Cursor::new(prefix).chain(reader), writer);
        let service = hyper::service::service_fn(move |request| {
            let proxy = self.clone();
            async move {
                let response = proxy.forward(request).await.unwrap_or_else(|e| {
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

    async fn forward(&self, req: Request<Incoming>) -> anyhow::Result<Response<ProxyBody>> {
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
        if self.cfg.direct(host) {
            let stream = direct_socket(host, port).await?;
            self.dispatch(req, stream).await
        } else {
            let stream = self.tunnel_socket(host, port).await?;
            self.dispatch(req, stream).await
        }
    }

    async fn dispatch<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut req: Request<Incoming>,
        mut stream: S,
    ) -> anyhow::Result<Response<ProxyBody>> {
        // A persistent proxy connection can switch from plain HTTP to CONNECT.
        if req.method() == Method::CONNECT {
            let upgraded = hyper::upgrade::on(&mut req);
            self.session.push_task(tokio::spawn(async move {
                if let Ok(local) = upgraded.await {
                    let _ =
                        tokio::io::copy_bidirectional(&mut TokioIo::new(local), &mut stream).await;
                }
            }));
            return Ok(empty_response(StatusCode::OK));
        }
        let authority = req
            .uri()
            .authority()
            .context("missing HTTP authority")?
            .as_str()
            .parse()?;
        *req.uri_mut() = req
            .uri()
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .parse()?;
        strip_hop_headers(req.headers_mut());
        req.headers_mut().insert(header::HOST, authority);
        req.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        self.session.push_task(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let mut response = sender.send_request(req).await?;
        strip_hop_headers(response.headers_mut());
        Ok(response.map(BodyExt::boxed_unsync))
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

async fn direct_socket(host: &str, port: u16) -> anyhow::Result<TcpStream> {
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
