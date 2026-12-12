use p2pgate_rs::allowlist::parse_allow_entry;
use p2pgate_rs::hosts::{delete_host, get_host, set_host, HostRecord};
use p2pgate_rs::mux::{MuxCarrier, OpenRequest};
use p2pgate_rs::relay::{handle_local_socks_client, pump_stream_to_mux};
use p2pgate_rs::socks::{read_socks_request, write_reply, SocksReply};
use p2pgate_rs::target_probe::{probe_target, ProbeKind};
use p2pgate_rs::udp::{encode_udp_frame, UdpFrameDecoder, MAX_DATAGRAM};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn test_udp_framing_roundtrip_and_limits() {
    assert!(encode_udp_frame(&[]).is_err());
    assert!(encode_udp_frame(&vec![0u8; MAX_DATAGRAM + 1]).is_err());

    let f1 = encode_udp_frame(b"hello-udp").unwrap();
    let f2 = encode_udp_frame(b"second-packet").unwrap();

    let mut dec = UdpFrameDecoder::new();
    dec.push(&f1[..3]);
    assert!(dec.next_datagram().unwrap().is_none());
    dec.push(&f1[3..]);
    dec.push(&f2);

    assert_eq!(&dec.next_datagram().unwrap().unwrap()[..], b"hello-udp");
    assert_eq!(&dec.next_datagram().unwrap().unwrap()[..], b"second-packet");
    assert!(dec.next_datagram().unwrap().is_none());
}

#[test]
fn test_hosts_registry_crud() {
    let tmp = std::env::temp_dir().join("p2pgate_rs_hosts_test.json");
    let _ = std::fs::remove_file(&tmp);

    let rec = HostRecord {
        master_secret: "a".repeat(64),
        target: Some("ssh".into()),
        local_port: 8022,
        socks5_port: Some(1080),
        target_port: 22,
        saved_at: None,
    };
    set_host("@nas-box", rec, &tmp).unwrap();
    let got = get_host("nas-box", &tmp).unwrap();
    assert_eq!(got.target.as_deref(), Some("ssh"));
    assert_eq!(got.socks5_port, Some(1080));

    delete_host("nas-box", &tmp).unwrap();
    assert!(get_host("nas-box", &tmp).is_err());
    let _ = std::fs::remove_file(&tmp);
}

#[tokio::test]
async fn test_target_probe_ssh_and_http() {
    // 1. Mock SSH banner server
    let ssh_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_l.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = ssh_l.accept().await {
            let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
        }
    });
    assert_eq!(probe_target(ssh_port, 2000, 300).await, ProbeKind::Ssh);

    // 2. Mock HTTP server
    let http_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_l.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = http_l.accept().await {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK").await;
        }
    });
    assert_eq!(probe_target(http_port, 2000, 50).await, ProbeKind::Http);
}

#[tokio::test]
async fn test_end_to_end_socks5_over_mux_tunnel() {
    // 1. Target echo TCP service
    let target_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_l.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = target_l.accept().await {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        }
    });

    // 2. Mux carrier pair (simulating P2P tunnel)
    let mux_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mux_addr = mux_l.local_addr().unwrap();

    let allow = vec![parse_allow_entry(&format!("127.0.0.1:{}", target_port)).unwrap()];
    tokio::spawn(async move {
        let (sock, _) = mux_l.accept().await.unwrap();
        let (_carrier, Some(mut accept_rx)) = MuxCarrier::spawn(sock, true) else { return };
        if let Some(ch) = accept_rx.recv().await {
            // Connect to allowed local target
            let _ = &allow;
            let dst = TcpStream::connect(("127.0.0.1", target_port)).await.unwrap();
            let _ = pump_stream_to_mux(dst, ch, Bytes::new()).await;
        }
    });

    let cli_mux_sock = TcpStream::connect(mux_addr).await.unwrap();
    let (carrier, _) = MuxCarrier::spawn(cli_mux_sock, false);

    // 3. Local SOCKS5 listener on client side
    let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_l.local_addr().unwrap();
    let carrier_clone = carrier.clone();
    tokio::spawn(async move {
        let (local_sock, _) = socks_l.accept().await.unwrap();
        let _ = handle_local_socks_client(local_sock, &carrier_clone).await;
    });

    // 4. Perform SOCKS5 CONNECT handshake as a real client app
    let mut app = TcpStream::connect(socks_addr).await.unwrap();
    // Greeting: version 5, 1 method (0x00 no-auth)
    app.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method_rep = [0u8; 2];
    app.read_exact(&mut method_rep).await.unwrap();
    assert_eq!(method_rep, [0x05, 0x00]);

    // CONNECT 127.0.0.1:target_port
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&target_port.to_be_bytes());
    app.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    app.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0..2], [0x05, 0x00]);

    // Send payload through SOCKS5 -> Mux -> Target Echo -> back
    app.write_all(b"PING_THROUGH_SOCKS5_MUX").await.unwrap();
    let mut echo = vec![0u8; 23];
    app.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"PING_THROUGH_SOCKS5_MUX");

    // Also verify direct read_socks_request + write_reply helper on duplex stream
    let (mut a, mut b) = tokio::io::duplex(128);
    tokio::spawn(async move {
        a.write_all(&[0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 11])
            .await
            .unwrap();
        a.write_all(b"example.com").await.unwrap();
        a.write_all(&443u16.to_be_bytes()).await.unwrap();
        let mut r = [0u8; 10];
        a.read_exact(&mut r).await.unwrap();
        assert_eq!(r[1], SocksReply::Succeeded as u8);
    });
    let parsed = read_socks_request(&mut b, 1000).await.unwrap();
    assert_eq!(parsed.host, "example.com");
    assert_eq!(parsed.port, 443);
    write_reply(&mut b, SocksReply::Succeeded).await;
    let _ = OpenRequest::default();
}
