//! Integration tests for `DirtySDK` `QoS` (HTTP XML + UDP 30-byte probes) and
//! `ByteVault` HTTP-over-`TLS 1.1` `RC4` serving raw `JPEG` avatars with `<= 16 KiB`
//! `TLS` record fragmentation.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use rr_protocol::bytevault::{
    ByteVaultServerState, HttpRequest, JPEG_MAGIC, MAX_HTTP_BODY_BYTES, is_http_prefix,
    parse_record_path, serve_bytevault_tls_connection,
};
use rr_protocol::dlc::DlcInventory;
use rr_protocol::qos::{
    LATENCY_PROBE_LEN, LATENCY_REPLY_LEN, LATENCY_REPLY_REQUEST_ID, QosConfig, QosProbeKind,
    build_qos_http_response, build_qos_probe_reply, build_qos_xml_body, reply_qos_udp_once,
    serve_qos_http_stream,
};
use rr_protocol::tls::{
    MAX_TLS_FRAGMENT, RECORD_APPLICATION_DATA, ServerIdentity, TlsServerConfig, VER_SSL30,
    accept_tls11_rc4, connect_tls11_rc4_client,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn make_synthetic_jpeg(total_len: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(total_len);
    data.extend_from_slice(&JPEG_MAGIC);
    data.push(0xE0);
    for i in data.len()..total_len {
        data.push(u8::try_from(i % 251).unwrap_or(0));
    }
    data
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn qos_xml_endpoints_local_vs_remote_and_nested_firewall_tags() {
    let cfg = QosConfig {
        port: 17_502,
        interfaces: 2,
        num_probes: 10,
        probe_size: 64,
        request_id: 1, // must be clamped up to >= 2
        req_secret: 7,
        firetype: 5, // unknown sentinel must be replaced
        upstream_bps: 50_000_000,
        local_ip: Ipv4Addr::LOCALHOST,
        public_ip: Ipv4Addr::new(203, 0, 113, 42),
    };

    // `/qos/qos`
    let qos_xml = String::from_utf8(build_qos_xml_body(
        &cfg,
        "/qos/qos?vers=1&qtyp=2",
        Ipv4Addr::LOCALHOST,
    ))
    .unwrap();
    assert!(qos_xml.starts_with("<qos>") && qos_xml.ends_with("</qos>"));
    assert!(qos_xml.contains("<numprobes>10</numprobes>"));
    assert!(qos_xml.contains("<probesize>64</probesize>"));
    assert!(qos_xml.contains("<qosport>17502</qosport>"));
    assert!(qos_xml.contains("<requestid>2</requestid>"));
    assert!(qos_xml.contains("<reqsecret>7</reqsecret>"));

    // `/qos/firewall` for local peer uses 127.0.0.1 and NESTED <ips><ips>...</ips></ips>.
    let fw_local = String::from_utf8(build_qos_xml_body(
        &cfg,
        "/qos/firewall?vers=1&nint=4",
        Ipv4Addr::LOCALHOST,
    ))
    .unwrap();
    let local_u32 = u32::from(Ipv4Addr::LOCALHOST);
    assert!(fw_local.contains("<numinterfaces>2</numinterfaces>"));
    assert!(fw_local.contains(&format!(
        "<ips><ips>{local_u32}</ips><ips>{local_u32}</ips></ips>"
    )));
    assert!(fw_local.contains("<ports><ports>17502</ports><ports>17503</ports></ports>"));

    // `/qos/firewall` for remote peer uses public_ip.
    let fw_remote = String::from_utf8(build_qos_xml_body(
        &cfg,
        "/qos/firewall?vers=1&nint=2",
        Ipv4Addr::new(198, 51, 100, 9),
    ))
    .unwrap();
    let remote_u32 = u32::from(Ipv4Addr::new(203, 0, 113, 42));
    assert!(fw_remote.contains(&format!(
        "<ips><ips>{remote_u32}</ips><ips>{remote_u32}</ips></ips>"
    )));

    // `/qos/firetype` never echoes sentinel 5.
    let ft_xml = String::from_utf8(build_qos_xml_body(
        &cfg,
        "/qos/firetype?vers=1",
        Ipv4Addr::LOCALHOST,
    ))
    .unwrap();
    assert_eq!(ft_xml, "<firetype><firetype>1</firetype></firetype>");

    let raw_http = build_qos_http_response(
        &cfg,
        b"GET /qos/firetype HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        Ipv4Addr::LOCALHOST,
    );
    let resp_str = String::from_utf8(raw_http).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n"));
    assert!(resp_str.ends_with(&ft_xml));
}

#[test]
fn qos_udp_latency_30_byte_and_bandwidth_probe_replies() {
    let cfg = QosConfig {
        public_ip: Ipv4Addr::new(203, 0, 113, 42),
        upstream_bps: 88_000_000,
        ..QosConfig::default()
    };

    // 20-byte latency probe from loopback -> external IP becomes config.public_ip.
    let mut probe = [0u8; LATENCY_PROBE_LEN];
    probe[0..4].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    probe[4..8].copy_from_slice(&1234u32.to_be_bytes());
    probe[8..12].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    probe[16..20].copy_from_slice(&0x1122_3344u32.to_be_bytes());

    let local_peer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54_321);
    let (reply_local, kind_local) = build_qos_probe_reply(&cfg, &probe, local_peer);
    assert_eq!(kind_local, QosProbeKind::Latency);
    assert_eq!(reply_local.len(), LATENCY_REPLY_LEN);
    assert_eq!(&reply_local[0..4], &probe[0..4]);
    assert_eq!(
        u32::from_be_bytes([
            reply_local[4],
            reply_local[5],
            reply_local[6],
            reply_local[7]
        ]),
        LATENCY_REPLY_REQUEST_ID
    );
    assert_eq!(&reply_local[8..12], &probe[8..12]);
    assert_eq!(&reply_local[16..20], &probe[16..20]);
    assert_eq!(&reply_local[20..24], &[203, 0, 113, 42]);
    assert_eq!(&reply_local[24..26], &54_321u16.to_be_bytes());
    assert_eq!(&reply_local[26..30], &[0, 0, 0, 0]);

    // 20-byte latency probe from remote peer -> echoes peer's own IPv4.
    let remote_peer = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 77), 40_001);
    let (reply_remote, _) = build_qos_probe_reply(&cfg, &probe, remote_peer);
    assert_eq!(&reply_remote[20..24], &[198, 51, 100, 77]);
    assert_eq!(&reply_remote[24..26], &40_001u16.to_be_bytes());

    // 64-byte bandwidth probe -> increments counter at +0x0C, writes upstream_bps at +0x14.
    let mut bw_probe = vec![0u8; 64];
    bw_probe[4..8].copy_from_slice(&1234u32.to_be_bytes());
    bw_probe[8..12].copy_from_slice(&1u32.to_be_bytes());
    bw_probe[12..16].copy_from_slice(&3u32.to_be_bytes());
    let (bw_reply, bw_kind) = build_qos_probe_reply(&cfg, &bw_probe, remote_peer);
    assert_eq!(bw_kind, QosProbeKind::Bandwidth { received_count: 4 });
    assert_eq!(bw_reply.len(), 64);
    assert_eq!(
        u32::from_be_bytes([bw_reply[12], bw_reply[13], bw_reply[14], bw_reply[15]]),
        4
    );
    assert_eq!(
        u32::from_be_bytes([bw_reply[20], bw_reply[21], bw_reply[22], bw_reply[23]]),
        88_000_000
    );

    // Too-short datagram (< 16 bytes).
    let (short_reply, short_kind) = build_qos_probe_reply(&cfg, b"tiny", local_peer);
    assert_eq!(short_kind, QosProbeKind::TooShort);
    assert_eq!(short_reply, b"tiny");
}

#[tokio::test]
async fn qos_http_and_udp_loopback_end_to_end() -> TestResult {
    let cfg = QosConfig {
        public_ip: Ipv4Addr::new(192, 0, 2, 10),
        ..QosConfig::default()
    };

    // HTTP XML loopback.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_addr = tcp_listener.local_addr()?;
    let http_task = tokio::spawn(async move {
        let (mut stream, peer) = tcp_listener.accept().await?;
        let peer_ip = match peer.ip() {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
        };
        serve_qos_http_stream(&mut stream, &cfg, peer_ip).await
    });

    let mut tcp_client = TcpStream::connect(tcp_addr).await?;
    tcp_client
        .write_all(b"GET /qos/qos?vers=1&qtyp=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await?;
    let mut http_buf = Vec::new();
    tcp_client.read_to_end(&mut http_buf).await?;
    http_task.await??;
    let http_text = String::from_utf8(http_buf)?;
    assert!(http_text.contains("HTTP/1.1 200 OK"));
    assert!(http_text.contains("<qos><numprobes>10</numprobes>"));

    // UDP 30-byte latency probe loopback.
    let server_udp = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = server_udp.local_addr()?;
    let udp_task = tokio::spawn(async move { reply_qos_udp_once(&server_udp, &cfg).await });

    let client_udp = UdpSocket::bind("127.0.0.1:0").await?;
    let probe = [0x42u8; LATENCY_PROBE_LEN];
    client_udp.send_to(&probe, udp_addr).await?;
    let mut recv_buf = [0u8; 128];
    let (n, _) = client_udp.recv_from(&mut recv_buf).await?;
    let (_, kind) = udp_task.await??;
    assert_eq!(kind, QosProbeKind::Latency);
    assert_eq!(n, LATENCY_REPLY_LEN);
    assert_eq!(&recv_buf[20..24], &[192, 0, 2, 10]);
    Ok(())
}

#[tokio::test]
async fn bytevault_http_prefix_header_redaction_and_writes() -> TestResult {
    assert!(is_http_prefix(b"GET /1.0/contexts/nfs-rivals-pc HTTP/1.1"));
    assert!(is_http_prefix(b"PUT /x HTTP/1.1"));
    assert!(is_http_prefix(b"POST /x HTTP/1.1"));
    assert!(is_http_prefix(b"DELETE /x HTTP/1.1"));
    assert!(is_http_prefix(b"HEAD /x HTTP/1.1"));
    assert!(!is_http_prefix(&[0x00, 0x05, 0x00, 0x01, 0x00, 0x00]));

    // Header redaction preserves `x-token-type` while hiding secrets.
    let mut headers = BTreeMap::new();
    headers.insert("authorization".to_owned(), "AT0:3.0:supersecret".to_owned());
    headers.insert("x-token-type".to_owned(), "NUCLEUS_AUTH_TOKEN".to_owned());
    headers.insert("cookie".to_owned(), "sid=abcdef123456".to_owned());
    headers.insert("x-auth-key".to_owned(), "key-999999".to_owned());
    let req = HttpRequest {
        method: "PUT".to_owned(),
        target: "/1.0/contexts/nfs-rivals-pc/categories/Profile/records/settings".to_owned(),
        headers,
        body: b"{\"ok\":true}".to_vec(),
    };
    let redacted: BTreeMap<String, String> = req.redact_headers_for_log().into_iter().collect();
    assert!(!redacted["authorization"].contains("supersecret"));
    assert!(redacted["authorization"].contains("redacted"));
    assert_eq!(redacted["x-token-type"], "NUCLEUS_AUTH_TOKEN");
    assert!(redacted["cookie"].contains("redacted"));
    assert!(redacted["x-auth-key"].contains("redacted"));

    // Path traversal rejected.
    assert_eq!(
        parse_record_path("/1.0/contexts/nfs-rivals-pc/categories/Pictures/records/..%2Fsecret"),
        None
    );

    // PUT write stored cleanly.
    let mut state = ByteVaultServerState::new();
    let inventory = DlcInventory::complete_edition();
    let reply = state.handle_request(&req, &inventory)?;
    assert_eq!(reply.status, "200 OK");
    let saved = state
        .written_record("nfs-rivals-pc", "Profile", "settings")
        .ok_or("expected stored record")?;
    assert_eq!(saved.body, b"{\"ok\":true}");

    // Reject oversized `Content-Length` with `413 Payload Too Large`.
    let identity = ServerIdentity::generate_default()?;
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut tls = accept_tls11_rc4(server_io, &identity, &TlsServerConfig::default()).await?;
        let first = tls.read_app_data().await?.unwrap_or_default();
        let mut st = ByteVaultServerState::new();
        let inv = DlcInventory::base_game();
        serve_bytevault_tls_connection(&mut tls, first, &mut st, &inv).await
    });
    let (mut client_tls, _) = connect_tls11_rc4_client(client_io, VER_SSL30).await?;
    let huge_req = format!(
        "PUT /1.0/contexts/nfs-rivals-pc/categories/Profile/records/huge HTTP/1.1\r\n\
         Content-Length: {}\r\n\r\n",
        MAX_HTTP_BODY_BYTES + 1
    );
    client_tls.write_app_data(huge_req.as_bytes()).await?;
    let resp = client_tls.read_app_data().await?.ok_or("eof")?;
    let served = server_task.await??;
    assert_eq!(served, 0);
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 413 Payload Too Large"));
    Ok(())
}

#[tokio::test]
async fn bytevault_pictures_raw_jpeg_over_tls11_rc4_with_16k_fragmentation() -> TestResult {
    let identity = ServerIdentity::generate_default()?;
    let jpeg = make_synthetic_jpeg(25_000);
    let expected_jpeg = jpeg.clone();
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);

    let server_task = tokio::spawn(async move {
        let mut tls = accept_tls11_rc4(server_io, &identity, &TlsServerConfig::default()).await?;
        let first = tls.read_app_data().await?.unwrap_or_default();
        let mut state = ByteVaultServerState::new();
        state.set_picture(1001, jpeg)?;
        let inventory = DlcInventory::complete_edition();
        serve_bytevault_tls_connection(&mut tls, first, &mut state, &inventory).await
    });

    let (mut client_tls, _) = connect_tls11_rc4_client(client_io, VER_SSL30).await?;

    // Request 1 (keep-alive): fetch 25 000-byte raw JPEG profile picture.
    let get_pic = b"GET /1.0/contexts/nfs-rivals-pc/categories/Pictures/records/1001 HTTP/1.1\r\n\
                    Host: gosredirector.ea.com\r\n\r\n";
    client_tls.write_app_data(get_pic).await?;

    let mut pic_wire = Vec::new();
    let mut record_count = 0usize;
    let mut body_start = 0usize;
    let mut content_len = 0usize;
    loop {
        let (rtype, _ver, rec) = client_tls.recv_record().await?;
        assert_eq!(rtype, RECORD_APPLICATION_DATA);
        assert!(rec.len() <= MAX_TLS_FRAGMENT);
        record_count += 1;
        pic_wire.extend_from_slice(&rec);
        if body_start == 0
            && let Some(pos) = find_subslice(&pic_wire, b"\r\n\r\n")
        {
            let head_str = String::from_utf8_lossy(&pic_wire[..pos]);
            assert!(head_str.starts_with("HTTP/1.1 200 OK"));
            assert!(head_str.contains("Content-Type: image/jpeg"));
            for line in head_str.lines() {
                if let Some(val) = line.strip_prefix("Content-Length: ") {
                    content_len = val.trim().parse::<usize>()?;
                }
            }
            body_start = pos + 4;
        }
        if body_start > 0 && pic_wire.len() >= body_start + content_len {
            break;
        }
    }
    assert!(record_count >= 2, "25 KB JPEG must span >= 2 TLS records");
    assert_eq!(content_len, expected_jpeg.len());
    assert_eq!(
        &pic_wire[body_start..body_start + content_len],
        expected_jpeg.as_slice()
    );

    // Request 2 (same TLS stream, Connection: close): Unlocks/recordinfo delegation.
    let get_unlocks =
        b"GET /1.0/contexts/nfs-rivals-pc/categories/Unlocks/recordinfo?ownerId=1001 HTTP/1.1\r\n\
          Host: gosredirector.ea.com\r\nConnection: close\r\n\r\n";
    client_tls.write_app_data(get_unlocks).await?;
    let unlocks_resp = client_tls.read_app_data().await?.ok_or("eof")?;
    let unlocks_text = String::from_utf8(unlocks_resp)?;
    assert!(unlocks_text.starts_with("HTTP/1.1 200 OK"));
    assert!(unlocks_text.contains("Content-Type: application/json"));
    assert!(unlocks_text.contains("\"totalCount\":"));

    let served = server_task.await??;
    assert_eq!(served, 2);
    Ok(())
}
