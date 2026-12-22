/// smoltcp `Device` backed by the Yggdrasil `ReadWriteCloser`.
///
/// Incoming IPv6 packets (from Yggdrasil) are pushed into `rx_queue`.
/// Outgoing IPv6 packets (from smoltcp) are collected in `tx_queue` and
/// sent to Yggdrasil by the poll loop.
use std::collections::VecDeque;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpOption, TcpPacket};

// Limit the retransmission cost of a jumbo mesh packet without reducing UDP MTU.
// Smaller MSS values advertised by either endpoint remain in effect.
const TCP_MSS: u16 = 32 * 1024;

pub struct YggDevice {
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
    pub mtu: usize,
}

impl YggDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            mtu,
        }
    }
}

/// smoltcp derives the advertised MSS from the device MTU, shared with UDP.
/// Clamp our SYNs to bound peer sends and peer SYNs to bound our sends, even
/// with older nodes. Return the parsed segment for receive liveness tracking.
pub(super) fn prepare_tcp(packet: &mut [u8]) -> Option<(IpAddress, IpAddress, TcpPacket<&[u8]>)> {
    let (src, dst, range) = match packet.first()? >> 4 {
        6 => {
            let ip = Ipv6Packet::new_checked(&*packet).ok()?;
            if ip.next_header() != IpProtocol::Tcp {
                return None;
            }
            (
                IpAddress::Ipv6(ip.src_addr()),
                IpAddress::Ipv6(ip.dst_addr()),
                ip.header_len()..ip.total_len(),
            )
        }
        4 => {
            let ip = Ipv4Packet::new_checked(&*packet).ok()?;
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
                ip.header_len() as usize..ip.total_len() as usize,
            )
        }
        _ => return None,
    };
    let segment = &mut packet[range];
    let tcp = TcpPacket::new_checked(&*segment).ok()?;
    if tcp.syn() {
        if let Some(offset) = oversized_mss(&tcp, &src, &dst) {
            let mut tcp = TcpPacket::new_unchecked(&mut *segment);
            TcpOption::MaxSegmentSize(TCP_MSS).emit(&mut tcp.options_mut()[offset..]);
            tcp.fill_checksum(&src, &dst);
        }
    }
    Some((src, dst, TcpPacket::new_unchecked(&*segment)))
}

/// Validate the entire SYN or SYN-ACK before changing any bytes. In particular,
/// never repair a corrupt checksum or mistake data inside another option for MSS.
fn oversized_mss(tcp: &TcpPacket<&[u8]>, src: &IpAddress, dst: &IpAddress) -> Option<usize> {
    if tcp.fin() || tcp.rst() || tcp.psh() || tcp.urg() || !tcp.payload().is_empty()
        || tcp.src_port() == 0 || tcp.dst_port() == 0 || !tcp.verify_checksum(src, dst)
    {
        return None;
    }
    let options = tcp.options();
    let mut remaining = options;
    let mut offset = None;
    while !remaining.is_empty() {
        let (next, option) = TcpOption::parse(remaining).ok()?;
        match option {
            TcpOption::EndOfList => break,
            TcpOption::MaxSegmentSize(mss) => {
                if mss <= TCP_MSS || offset.is_some() {
                    return None;
                }
                offset = Some(options.len() - remaining.len());
            }
            _ => {}
        }
        remaining = next;
    }
    offset
}

// ── smoltcp tokens ────────────────────────────────────────────────────────────

pub struct YggRxToken(Vec<u8>);

pub struct YggTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for YggRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl<'a> TxToken for YggTxToken<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let _ = prepare_tcp(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for YggDevice {
    type RxToken<'a> = YggRxToken where Self: 'a;
    type TxToken<'a> = YggTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((YggRxToken(pkt), YggTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(YggTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}
