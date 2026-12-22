use super::*;
use smoltcp::wire::{Ipv6Packet, TcpOption, TcpPacket};

/// Check the MSS advertised on the wire, then simulate an older peer
/// advertising its full jumbo MTU to exercise the receive-side clamp.
fn jumbo_syn(from: &YggNetstack, now: i64) -> Vec<u8> {
    let [mut packet]: [_; 1] = packets_at(from, now).try_into().unwrap();
    let mut ip = Ipv6Packet::new_checked(&mut packet[..]).unwrap();
    let src = ip.src_addr().into();
    let dst = ip.dst_addr().into();
    let mut tcp = TcpPacket::new_checked(ip.payload_mut()).unwrap();
    assert!(tcp.syn() && tcp.verify_checksum(&src, &dst));
    let options = tcp.options_mut();
    assert_eq!(
        TcpOption::parse(options).unwrap().1,
        TcpOption::MaxSegmentSize(32 * 1024)
    );
    TcpOption::MaxSegmentSize(65_475).emit(options);
    tcp.fill_checksum(&src, &dst);
    packet
}

#[tokio::test]
async fn tcp_recovers_lost_data_with_bounded_segments() {
    let client = isolated_netstack_with_mtu(1, 65_535);
    let server = isolated_netstack_with_mtu(2, 65_535);
    let listener = server.listen_tcp(18185).unwrap();
    let mut dial = Box::pin(client.dial_tcp(SocketAddr::new(server.our_addr.into(), 18185)));
    assert!(poll_once(dial.as_mut()).is_pending());
    let syn = jumbo_syn(&client, 0);
    lock_state(&server.state).device.rx_queue.push_back(syn);
    let syn_ack = jumbo_syn(&server, 10);
    lock_state(&client.state).device.rx_queue.push_back(syn_ack);
    exchange_at(&client, &server, 20);
    let Poll::Ready(Ok(mut outgoing)) = poll_once(dial.as_mut()) else {
        panic!("dial did not establish");
    };
    let Poll::Ready(Ok(mut incoming)) = poll_once(std::pin::pin!(listener.accept())) else {
        panic!("connection was not accepted");
    };
    for stack in [&client, &server] {
        for (_, socket) in lock_state(&stack.state).sockets.iter() {
            if let Socket::Tcp(tcp) = socket {
                assert_eq!(tcp.congestion_control(), tcp::CongestionControl::Cubic);
            }
        }
    }

    let data: Vec<u8> = (0..251u8).cycle().take(512 * 1024).collect();
    outgoing.write_all(&data).await.unwrap();
    incoming.write_all(&data).await.unwrap();
    let burst = packets_at(&client, 30);
    let max_packet = 32 * 1024 + 40 + 20;
    assert!(!burst.is_empty() && burst.iter().all(|p| p.len() <= max_packet));
    assert!(burst.iter().map(Vec::len).sum::<usize>() < data.len());
    // Drop the first data segment. Both directions must still drain in order.
    lock_state(&server.state)
        .device
        .rx_queue
        .extend(burst.into_iter().skip(1));
    for now in (40..=10_000).step_by(10) {
        for (sender, receiver) in [(&server, &client), (&client, &server)] {
            let packets = packets_at(sender, now);
            assert!(packets.iter().all(|p| p.len() <= max_packet));
            lock_state(&receiver.state).device.rx_queue.extend(packets);
        }
        if [&outgoing, &incoming].iter().all(|stream| {
            lock_state(&stream.state)
                .sockets
                .get::<tcp::Socket>(stream.handle)
                .send_queue()
                == 0
        }) {
            break;
        }
    }
    for mut stream in [incoming, outgoing] {
        let mut received = vec![0; data.len()];
        assert!(matches!(
            poll_once(std::pin::pin!(stream.read_exact(&mut received))),
            Poll::Ready(Ok(_))
        ));
        assert_eq!(received, data);
    }
}

#[tokio::test]
async fn udp_preserves_large_datagrams() {
    let client = isolated_netstack_with_mtu(1, 65_535);
    let server = isolated_netstack_with_mtu(2, 65_535);
    let tx = client.bind_udp(18184).unwrap();
    let rx = server.bind_udp(18185).unwrap();
    let data = vec![0x5a; 60_000];
    let remote = SocketAddr::new(server.our_addr.into(), 18185);
    assert_eq!(tx.send_to(&data, remote).await.unwrap(), data.len());
    let packets = packets_at(&client, 0);
    assert_eq!(packets.len(), 1);
    lock_state(&server.state).device.rx_queue.extend(packets);
    packets_at(&server, 10);
    let mut received = vec![0; data.len()];
    assert!(matches!(
        poll_once(std::pin::pin!(rx.recv_from(&mut received))),
        Poll::Ready(Ok((60_000, _)))
    ));
    assert_eq!(received, data);
}

#[tokio::test]
async fn mss_clamp_leaves_small_invalid_and_fragmented_input_untouched() {
    let client = isolated_netstack_with_mtu(1, 65_535);
    let remote = "[200::2]:18185".parse().unwrap();
    let mut dial = Box::pin(client.dial_tcp(remote));
    assert!(poll_once(dial.as_mut()).is_pending());
    let syn = jumbo_syn(&client, 0);
    let unchanged = |mut packet: Vec<u8>| {
        let before = packet.clone();
        let _ = device::prepare_tcp(&mut packet);
        assert_eq!(packet, before);
    };
    let mut fragment = syn.clone();
    Ipv6Packet::new_checked(&mut fragment[..])
        .unwrap()
        .set_next_header(smoltcp::wire::IpProtocol::Ipv6Frag);
    unchanged(fragment);
    let mut corrupt = syn.clone();
    // Changing the SYN sequence number invalidates its checksum.
    corrupt[44] ^= 1;
    unchanged(corrupt);
    for malformed in [true, false] {
        let mut packet = syn.clone();
        let mut ip = Ipv6Packet::new_checked(&mut packet[..]).unwrap();
        let src = ip.src_addr().into();
        let dst = ip.dst_addr().into();
        let mut tcp = TcpPacket::new_checked(ip.payload_mut()).unwrap();
        if malformed {
            // A malformed option after the MSS must invalidate the entire rewrite.
            tcp.options_mut()[4..6].copy_from_slice(&[3, 0]);
        } else {
            TcpOption::MaxSegmentSize(1000).emit(tcp.options_mut());
        }
        tcp.fill_checksum(&src, &dst);
        unchanged(packet);
    }
}
