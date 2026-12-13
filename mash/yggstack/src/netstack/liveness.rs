//! smoltcp 0.11 resets its remote timestamp on the first write to an empty
//! send queue. Keep a separate receive deadline so local writes (including
//! WebSocket pings) cannot extend the lifetime of a silent connection.

use std::collections::HashMap;

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    IpAddress, IpEndpoint, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, TcpRepr,
};

use super::TCP_TIMEOUT;

type Flow = (IpEndpoint, IpEndpoint);

struct Connection {
    handle: SocketHandle,
    last_rx: Option<Instant>,
}

#[derive(Default)]
pub(super) struct TcpLiveness {
    connections: HashMap<Flow, Connection>,
    // A lower bound: packet arrivals can only move deadlines later. Recompute
    // when it fires instead of updating an ordered timer queue on every ACK.
    next_check: Option<Instant>,
}

impl TcpLiveness {
    pub(super) fn track(
        &mut self,
        handle: SocketHandle,
        socket: &tcp::Socket,
        last_rx: Option<Instant>,
    ) {
        let local = socket.local_endpoint().unwrap();
        let remote = socket.remote_endpoint().unwrap();
        self.connections
            .insert((local, remote), Connection { handle, last_rx });
        if let Some(now) = last_rx {
            self.next_check.get_or_insert(now + TCP_TIMEOUT.into());
        }
    }

    pub(super) fn remove(&mut self, handle: SocketHandle) {
        self.connections.retain(|_, conn| conn.handle != handle);
    }

    pub(super) fn observe(
        &mut self,
        packet: &[u8],
        sockets: &SocketSet,
        now: Instant,
    ) -> Option<Incoming<'_>> {
        let (flow, tcp) = incoming_tcp(packet)?;
        let conn = self.connections.get_mut(&flow)?;
        // Batched packets share a timestamp. Only the first valid segment
        // for each connection can advance its deadline in this poll.
        if conn.last_rx == Some(now) || !tcp.ack() || tcp.rst() {
            return None;
        }
        self.next_check
            .get_or_insert_with(|| now + TCP_TIMEOUT.into());
        // Keepalive replies and window updates may carry no new bytes.
        // Validate those short ACKs here. For data, use smoltcp's own queue
        // progress below instead of checksumming the payload twice.
        if tcp.payload().is_empty() {
            let (local, remote) = flow;
            TcpRepr::parse(
                &tcp,
                &remote.addr,
                &local.addr,
                &ChecksumCapabilities::default(),
            )
            .ok()?;
            conn.last_rx = Some(now);
            return None;
        }
        let socket = sockets.get::<tcp::Socket>(conn.handle);
        Some(Incoming {
            conn,
            rx: socket.recv_queue(),
            tx: socket.send_queue(),
        })
    }

    pub(super) fn expire(&mut self, sockets: &mut SocketSet, now: Instant) {
        if self.next_check.is_none_or(|deadline| now < deadline) {
            return;
        }
        self.next_check = None;
        self.connections.retain(|_, conn| {
            let Some(last_rx) = conn.last_rx else {
                return true;
            };
            let deadline = last_rx + TCP_TIMEOUT.into();
            if now >= deadline {
                sockets.get_mut::<tcp::Socket>(conn.handle).abort();
                return false;
            }
            self.next_check = Some(self.next_check.map_or(deadline, |next| next.min(deadline)));
            true
        });
    }
}

pub(super) struct Incoming<'a> {
    conn: &'a mut Connection,
    rx: usize,
    tx: usize,
}

impl Incoming<'_> {
    pub(super) fn confirm(self, sockets: &SocketSet, now: Instant) {
        let socket = sockets.get::<tcp::Socket>(self.conn.handle);
        if socket.recv_queue() > self.rx || socket.send_queue() < self.tx {
            self.conn.last_rx = Some(now);
        }
    }
}

fn incoming_tcp(packet: &[u8]) -> Option<(Flow, TcpPacket<&[u8]>)> {
    let (src, dst, payload) = match packet.first()? >> 4 {
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddress::Ipv6(ip.src_addr()),
                IpAddress::Ipv6(ip.dst_addr()),
                ip.payload(),
            )
        }
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp
                || !ip.verify_checksum()
                || ip.frag_offset() != 0
                || ip.more_frags()
            {
                return None;
            }
            (
                IpAddress::Ipv4(ip.src_addr()),
                IpAddress::Ipv4(ip.dst_addr()),
                ip.payload(),
            )
        }
        _ => return None,
    };
    let tcp = TcpPacket::new_checked(payload).ok()?;
    let flow = (
        IpEndpoint::new(dst, tcp.dst_port()),
        IpEndpoint::new(src, tcp.src_port()),
    );
    Some((flow, tcp))
}
