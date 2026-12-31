use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use secrecy::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use trojan_proto::{
    Authenticator, BindCode, CRLF, Command, DEFAULT_PREEMPT_ALERT_WINDOW,
    DEFAULT_PREEMPT_COOLDOWN, FallbackReason, HASH_LEN, HeaderScanState, HeaderScanner,
    IpQuotaTracker, MAX_REWIND_CAP, MAX_REVERSE_FRAME_PAYLOAD, MAX_UDP_PACKET_SIZE, PortRegistry,
    ProtoError, REVERSE_CONN_DOMAIN, ReverseFrame, ReverseUserAcl, RewindStream, SniffConfig,
    SniffOutcome, TargetAddr, UserHash, build_request_header, build_request_with_payload,
    build_reverse_header, build_udp_associate_header, decode_udp_packet, encode_udp_packet,
    fuzz_entries, hash_password, parse_port_ranges, parse_request_header,
    parse_simplesocks_header, read_frame, read_simplesocks_header, read_udp_packet,
    sniff_and_auth, write_frame,
};

#[test]
fn sha224_matches_known_vector_and_hides_full_hash_in_debug() {
    // Known SHA-224("password") vector from FIPS 180-4 / trojan-go.
    let h = hash_password("password");
    assert_eq!(
        h.expose_str(),
        "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
    );
    assert_eq!(h.expose_bytes().len(), HASH_LEN);
    assert_eq!(h.prefix(), "d63dc919");

    let dbg = format!("{h:?}");
    let disp = format!("{h}");
    assert!(!dbg.contains(h.expose_str()));
    assert!(!disp.contains(h.expose_str()));
    assert!(dbg.contains("d63dc919"));
    assert!(disp.contains("d63dc919"));
}

#[test]
fn authenticator_constant_time_and_rejects_uppercase_hex() {
    let auth = Authenticator::from_passwords([
        SecretString::from("alpha".to_owned()),
        SecretString::from("beta".to_owned()),
        SecretString::from("gamma".to_owned()),
    ]);
    assert_eq!(auth.len(), 3);

    let h_beta = hash_password("beta");
    assert_eq!(auth.verify(h_beta.expose_bytes()), Some(h_beta.clone()));

    let upper = h_beta.expose_str().to_ascii_uppercase();
    assert_eq!(auth.verify(upper.as_bytes()), None);
    assert_eq!(auth.verify(b"short"), None);
    assert_eq!(auth.verify(hash_password("wrong").expose_bytes()), None);
}

#[test]
fn trojan_header_roundtrip_and_strict_crlf() {
    let h = hash_password("secret");
    let targets = [
        TargetAddr::from_ip_port(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        TargetAddr::from_ip_port(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443),
        TargetAddr::domain("example.com", 80),
        TargetAddr::domain(REVERSE_CONN_DOMAIN, 27068),
    ];

    for target in &targets {
        let buf = match build_request_header(&h, Command::Connect, target) {
            Ok(b) => b,
            Err(e) => panic!("encode failed: {e}"),
        };
        let (req, consumed) = match parse_request_header(&buf) {
            Ok(r) => r,
            Err(e) => panic!("decode failed: {e}"),
        };
        assert_eq!(consumed, buf.len());
        assert_eq!(req.user_hash, h);
        assert_eq!(req.command, Command::Connect);
        assert_eq!(req.target, *target);
    }

    // Reverse v1 and v2 helpers.
    let rev1 = match build_reverse_header(&h, 27068, false) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let (req1, _) = match parse_request_header(&rev1) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert!(req1.is_reverse_conn());
    assert!(!req1.is_reverse_v2());

    let rev2 = match build_reverse_header(&h, 27068, true) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let (req2, _) = match parse_request_header(&rev2) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert!(req2.is_reverse_conn());
    assert!(req2.is_reverse_v2());

    // First CRLF corruption must fail.
    let mut bad_crlf1 = rev1.clone();
    if let Some(slot) = bad_crlf1.get_mut(56) {
        *slot = b'X';
    }
    assert!(matches!(
        parse_request_header(&bad_crlf1),
        Err(ProtoError::InvalidCrlf)
    ));

    // Trailing CRLF corruption must fail.
    let mut bad_crlf2 = rev1.clone();
    let last = bad_crlf2.len() - 1;
    if let Some(slot) = bad_crlf2.get_mut(last) {
        *slot = b'Y';
    }
    assert!(matches!(
        parse_request_header(&bad_crlf2),
        Err(ProtoError::InvalidCrlf)
    ));

    // UDP associate header and payload coalescing.
    let udp_hdr = match build_udp_associate_header(&h) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let (udp_req, _) = match parse_request_header(&udp_hdr) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(udp_req.command, Command::UdpAssociate);

    let combined = match build_request_with_payload(
        &h,
        Command::Connect,
        &TargetAddr::domain("example.com", 443),
        b"HELLO",
    ) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let (_, consumed) = match parse_request_header(&combined) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(combined.get(consumed..), Some(b"HELLO".as_slice()));
}

#[tokio::test]
async fn udp_packet_codec_and_overflow_rejection() {
    let target = TargetAddr::from_ip_port(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
    let payload = b"dns-query";
    let frame = match encode_udp_packet(&target, payload) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    let (decoded, consumed) = match decode_udp_packet(&frame) {
        Ok(d) => d,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(consumed, frame.len());
    assert_eq!(decoded.target, target);
    assert_eq!(decoded.payload, Bytes::from_static(payload));

    // Async reader check.
    let mut cursor = std::io::Cursor::new(frame.to_vec());
    let async_pkt = match read_udp_packet(&mut cursor).await {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(async_pkt, decoded);

    // Reject oversized payload (> MAX_UDP_PACKET_SIZE) before uint16 truncation.
    let huge = vec![0x42u8; MAX_UDP_PACKET_SIZE + 1];
    assert!(matches!(
        encode_udp_packet(&target, &huge),
        Err(ProtoError::UdpPacketTooLarge { .. })
    ));

    // Reject malformed CRLF in UDP frame.
    let mut bad = frame.clone();
    let crlf_idx = bad.len() - payload.len() - 1;
    if let Some(slot) = bad.get_mut(crlf_idx) {
        *slot = 0x00;
    }
    assert!(matches!(
        decode_udp_packet(&bad),
        Err(ProtoError::InvalidCrlf)
    ));
}

#[test]
fn header_scanner_eliminates_dead_vs_get_timing_oracle() {
    let mut s_get = HeaderScanner::new();
    assert_eq!(s_get.feed(b"GET /"), &HeaderScanState::InvalidImmediate);

    let mut s_dead = HeaderScanner::new();
    assert_eq!(
        s_dead.feed(b"DEAD / HTTP/1.1"),
        &HeaderScanState::InvalidImmediate
    );

    let mut s_upper = HeaderScanner::new();
    assert_eq!(s_upper.feed(b"ABCDEF"), &HeaderScanState::InvalidImmediate);

    let mut s_space = HeaderScanner::new();
    assert_eq!(s_space.feed(b"abcd "), &HeaderScanState::InvalidImmediate);

    // Full valid 56 lowercase hex + CRLF.
    let h = hash_password("ok");
    let mut s_ok = HeaderScanner::new();
    assert_eq!(s_ok.feed(h.expose_bytes()), &HeaderScanState::NeedMore);
    assert_eq!(s_ok.feed(b"\r"), &HeaderScanState::NeedMore);
    assert!(matches!(
        s_ok.feed(b"\n"),
        HeaderScanState::ValidPrefix { .. }
    ));

    // Bad byte 56 or 57 immediately invalid.
    let mut s_bad_cr = HeaderScanner::new();
    let _ = s_bad_cr.feed(h.expose_bytes());
    assert_eq!(s_bad_cr.feed(b"\n"), &HeaderScanState::InvalidImmediate);
}

#[tokio::test]
async fn anti_probe_rewind_timing_and_lossless_replay() {
    let auth = Authenticator::from_passwords([SecretString::from("pw1".to_owned())]);
    let cfg = SniffConfig {
        sniff_window: Duration::from_millis(120),
        tail_timeout: Duration::from_secs(2),
    };

    // 1. "DEAD / HTTP/1.1" fails immediately (< 60ms) and replays verbatim.
    let (mut client, server) = tokio::io::duplex(4096);
    let probe = b"DEAD / HTTP/1.1\r\nHost: x\r\n\r\n";
    let start = Instant::now();
    client.write_all(probe).await.unwrap_or_else(|e| panic!("{e}"));
    let mut rs = RewindStream::new(server);
    let out = match sniff_and_auth(&mut rs, &auth, &cfg).await {
        Ok(o) => o,
        Err(e) => panic!("{e}"),
    };
    let elapsed_dead = start.elapsed();
    assert_eq!(
        out,
        SniffOutcome::Fallback {
            reason: FallbackReason::InvalidHeader
        }
    );
    assert!(
        elapsed_dead < Duration::from_millis(60),
        "DEAD probe waited too long: {elapsed_dead:?}"
    );
    let mut replayed = vec![0u8; probe.len()];
    rs.read_exact(&mut replayed)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(replayed.as_slice(), probe);

    // 2. Short lowercase-hex probe waits ~sniff_window and replays verbatim.
    let (mut client2, server2) = tokio::io::duplex(4096);
    let short_hex = b"0123456789abcdef";
    client2
        .write_all(short_hex)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let start2 = Instant::now();
    let mut rs2 = RewindStream::new(server2);
    let out2 = match sniff_and_auth(&mut rs2, &auth, &cfg).await {
        Ok(o) => o,
        Err(e) => panic!("{e}"),
    };
    let elapsed_short = start2.elapsed();
    assert_eq!(
        out2,
        SniffOutcome::Fallback {
            reason: FallbackReason::SniffTimeout
        }
    );
    assert!(elapsed_short >= Duration::from_millis(90));
    let mut replayed2 = vec![0u8; short_hex.len()];
    rs2.read_exact(&mut replayed2)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(replayed2.as_slice(), short_hex);

    // 3. Valid header with pipelined payload preserves exact payload bytes.
    let (mut client3, server3) = tokio::io::duplex(4096);
    let h = hash_password("pw1");
    let pkt = match build_request_with_payload(
        &h,
        Command::Connect,
        &TargetAddr::domain("example.com", 443),
        b"PIPELINED_DATA",
    ) {
        Ok(b) => b,
        Err(e) => panic!("{e}"),
    };
    client3
        .write_all(&pkt)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut rs3 = RewindStream::new(server3);
    let out3 = match sniff_and_auth(&mut rs3, &auth, &cfg).await {
        Ok(o) => o,
        Err(e) => panic!("{e}"),
    };
    assert!(matches!(out3, SniffOutcome::Trojan { .. }));
    let mut tail_data = vec![0u8; 14];
    rs3.read_exact(&mut tail_data)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(tail_data.as_slice(), b"PIPELINED_DATA");

    // 4. Hard 64 KiB cap check.
    let (_, server4) = tokio::io::duplex(128);
    let rs4 = RewindStream::with_capacity_limit(server4, MAX_REWIND_CAP * 4);
    assert_eq!(rs4.max_cap(), MAX_REWIND_CAP);
}

#[tokio::test]
async fn reverse_frames_roundtrip_and_limits() {
    let frames = [
        ReverseFrame::BindReq {
            port: 27068,
            flags: 0x01,
            reserved: 0x00,
        },
        ReverseFrame::BindResp {
            code: BindCode::Ok,
            port: 27068,
            msg: String::new(),
        },
        ReverseFrame::BindResp {
            code: BindCode::InUse,
            port: 27068,
            msg: "port 27068 is already bound".to_owned(),
        },
        ReverseFrame::Ping {
            nonce: 0x0102_0304_0506_0708,
        },
        ReverseFrame::Pong {
            nonce: 0x0807_0605_0403_0201,
        },
        ReverseFrame::UnbindReq { port: 27068 },
    ];

    let (mut w, mut r) = tokio::io::duplex(4096);
    for f in &frames {
        let mut buf = BytesMut::new();
        f.encode(&mut buf).unwrap_or_else(|e| panic!("{e}"));
        let (dec, consumed) = match ReverseFrame::decode(&buf) {
            Ok(x) => x,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(consumed, buf.len());
        assert_eq!(dec, *f);

        write_frame(&mut w, f)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let read_back = match read_frame(&mut r).await {
            Ok(x) => x,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(read_back, *f);
    }

    // Reject oversized frame (> 4096B).
    let bad_msg = "x".repeat(MAX_REVERSE_FRAME_PAYLOAD);
    let mut dst = BytesMut::new();
    let too_big = ReverseFrame::BindResp {
        code: BindCode::Acl,
        port: 27068,
        msg: bad_msg,
    };
    assert!(matches!(
        too_big.encode(&mut dst),
        Err(ProtoError::ReverseFrameTooLarge { .. })
    ));

    // Reject wrong version.
    assert!(matches!(
        ReverseFrame::decode(&[0x02, 0x03, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 1]),
        Err(ProtoError::InvalidReverseVersion(0x02))
    ));
}

#[tokio::test]
async fn port_registry_acl_exclusivity_reclaim_and_preemption() {
    let ranges = match parse_port_ranges(&["80".to_owned(), "27061-27065".to_owned()]) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    };
    let u1: UserHash = hash_password("user1");
    let u2: UserHash = hash_password("user2");
    let reg = PortRegistry::with_preempt_policy(
        DEFAULT_PREEMPT_ALERT_WINDOW,
        DEFAULT_PREEMPT_COOLDOWN,
    );

    reg.set_user_acl(
        u1.clone(),
        ReverseUserAcl {
            bind_host: "127.0.0.1".to_owned(),
            max_listeners: 1,
            allow_ports: ranges.clone(),
            same_user_preempt: false,
        },
    );
    reg.set_user_acl(
        u2.clone(),
        ReverseUserAcl {
            bind_host: "127.0.0.1".to_owned(),
            max_listeners: 2,
            allow_ports: ranges,
            same_user_preempt: true,
        },
    );

    // Privileged port < 1024 strictly denied even if listed in allow_ports.
    assert_eq!(reg.try_bind(&u1, 1, 80, None, None).code, BindCode::Acl);
    // Out-of-range port denied.
    assert_eq!(reg.try_bind(&u1, 1, 27099, None, None).code, BindCode::Acl);
    // Unknown user denied.
    assert_eq!(
        reg.try_bind(&hash_password("stranger"), 1, 27061, None, None)
            .code,
        BindCode::Acl
    );

    // First bind succeeds.
    let res1 = reg.try_bind(&u1, 1, 27061, None, None);
    assert_eq!(res1.code, BindCode::Ok);
    // Second port hits max_listeners=1.
    assert_eq!(
        reg.try_bind(&u1, 2, 27062, None, None).code,
        BindCode::Limit
    );
    // Same user with same_user_preempt=false hits CodeInUse.
    assert_eq!(
        reg.try_bind(&u1, 3, 27061, None, None).code,
        BindCode::InUse
    );
    // Different user hits global exclusivity CodeInUse.
    assert_eq!(
        reg.try_bind(&u2, 4, 27061, None, None).code,
        BindCode::InUse
    );

    // Dropping PortGuard immediately releases ownership (no zombie portOwner!).
    drop(res1.guard);
    assert!(!reg.is_port_bound(27061));
    assert_eq!(reg.user_listener_count(&u1), 0);

    // Same-user preemption with cross-IP flap alerting and safe old-guard drop.
    let ip_a: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip_b: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (tx_old, rx_old) = tokio::sync::watch::channel(false);
    let t0 = Instant::now();

    let b1 = reg.try_bind_at(&u2, 10, 27063, Some(ip_a), Some(tx_old), t0);
    assert_eq!(b1.code, BindCode::Ok);
    // Self-preemption (same session_id) must be rejected with CodeInUse.
    assert_eq!(
        reg.try_bind_at(&u2, 10, 27063, Some(ip_a), None, t0 + Duration::from_secs(5))
            .code,
        BindCode::InUse
    );

    let b2 = reg.try_bind_at(&u2, 11, 27063, Some(ip_b), None, t0 + Duration::from_secs(5));
    assert_eq!(b2.code, BindCode::Ok);
    assert!(*rx_old.borrow(), "level-triggered preempt watch must be true");
    let event = match b2.preempted {
        Some(ev) => ev,
        None => panic!("expected preempt event"),
    };
    assert!(event.cross_ip_flap_alert);
    assert_eq!(event.old_ip, Some(ip_a));
    assert_eq!(event.new_ip, Some(ip_b));
    assert_eq!(reg.user_listener_count(&u2), 1);

    // Cooldown rejects rapid thrashing on the same port.
    assert_eq!(
        reg.try_bind_at(&u2, 12, 27063, Some(ip_a), None, t0 + Duration::from_secs(5))
            .code,
        BindCode::Limit
    );

    // Dropping the old preempted session's guard MUST NOT release session 11's port!
    drop(b1.guard);
    assert!(reg.is_port_bound(27063));
    assert_eq!(reg.user_listener_count(&u2), 1);

    // Dropping the new owner releases it cleanly.
    drop(b2.guard);
    assert!(!reg.is_port_bound(27063));
    assert_eq!(reg.user_listener_count(&u2), 0);
}

#[test]
fn ip_quota_fixes_go_zero_init_bug_and_handles_concurrency() {
    let tracker = IpQuotaTracker::new(1);
    let user = hash_password("quota-user");
    let ip1: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
    let ip2: IpAddr = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));

    // Exact repro of trojan-go v1.5.0 memory.go:71 bug:
    // 1. ip1 conn1 admitted (refcount must be 1, NOT 0)
    let g1 = match tracker.try_acquire(&user, ip1) {
        Some(g) => g,
        None => panic!("ip1 conn1 must succeed"),
    };
    assert_eq!(tracker.ip_refcount(&user, ip1), 1);
    assert_eq!(tracker.active_ip_count(&user), 1);

    // 2. ip1 conn2 admitted (refcount becomes 2, distinct IP count stays 1)
    let g2 = match tracker.try_acquire(&user, ip1) {
        Some(g) => g,
        None => panic!("ip1 conn2 must succeed"),
    };
    assert_eq!(tracker.ip_refcount(&user, ip1), 2);
    assert_eq!(tracker.active_ip_count(&user), 1);

    // 3. ip1 conn1 disconnects (refcount drops to 1, slot MUST stay held!)
    drop(g1);
    assert_eq!(tracker.ip_refcount(&user, ip1), 1);
    assert_eq!(tracker.active_ip_count(&user), 1);

    // 4. ip2 MUST still be rejected because ip1 conn2 is still active!
    assert!(tracker.try_acquire(&user, ip2).is_none());

    // 5. ip1 conn2 disconnects -> slot released -> ip2 now admitted.
    drop(g2);
    assert_eq!(tracker.active_ip_count(&user), 0);
    let g3 = tracker.try_acquire(&user, ip2);
    assert!(g3.is_some());
    drop(g3);
    assert_eq!(tracker.active_ip_count(&user), 0);

    // Concurrent stress test across 16 threads.
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let t = tracker.clone();
            let u = user.clone();
            std::thread::spawn(move || {
                for _ in 0..200 {
                    if let Some(guard) = t.try_acquire(&u, ip1) {
                        std::hint::black_box(guard.ip());
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap_or_else(|_| panic!("thread panicked"));
    }
    assert_eq!(tracker.active_ip_count(&user), 0);
    assert_eq!(tracker.ip_refcount(&user, ip1), 0);
}

#[test]
fn fuzz_entries_do_not_panic_on_malformed_inputs() {
    let inputs: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\r\n",
        b"GET / HTTP/1.1\r\n",
        &[0xff; 128],
        &[0x01, 0x02, 0xff, 0xff],
        &[0x03, 0x00, 0x00, 0x01],
    ];
    for input in inputs {
        fuzz_entries::fuzz_trojan_header(input);
        fuzz_entries::fuzz_udp_packet(input);
        fuzz_entries::fuzz_reverse_frame(input);
    }
}

#[tokio::test]
async fn simplesocks_header_has_no_trailing_crlf_and_preserves_payload() {
    // Wire format: [Cmd=0x01][ATYP=0x03][len=11]["example.com"][port=443 BE][payload...]
    let mut raw = vec![0x01, 0x03, 11];
    raw.extend_from_slice(b"example.com");
    raw.extend_from_slice(&443u16.to_be_bytes());
    raw.extend_from_slice(b"PAYLOAD");

    let (cmd, target, consumed) = match parse_simplesocks_header(&raw) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(cmd, Command::Connect);
    assert_eq!(target, TargetAddr::domain("example.com", 443));
    assert_eq!(raw.get(consumed..), Some(b"PAYLOAD".as_slice()));

    let mut cursor = std::io::Cursor::new(raw);
    let (acmd, atarget) = match read_simplesocks_header(&mut cursor).await {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(acmd, Command::Connect);
    assert_eq!(atarget, TargetAddr::domain("example.com", 443));
    let mut rest = Vec::new();
    cursor
        .read_to_end(&mut rest)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rest.as_slice(), b"PAYLOAD");
}

#[tokio::test]
async fn malformed_authenticated_request_never_falls_back_and_zeroizes() {
    let pw = "secret-tail-pw";
    let user_hash = hash_password(pw);
    let auth = Authenticator::from_hashes([user_hash.clone()]);

    let mut raw = BytesMut::new();
    raw.extend_from_slice(user_hash.expose_bytes());
    raw.extend_from_slice(&CRLF);
    raw.extend_from_slice(&[0xFE, 0x01, 127, 0, 0, 1, 0, 80, 0x0d, 0x0a]);

    let (mut cli, srv) = tokio::io::duplex(1024);
    cli.write_all(&raw).await.unwrap_or_else(|e| panic!("{e}"));
    drop(cli);

    let mut rew = RewindStream::new(srv);
    let out = sniff_and_auth(&mut rew, &auth, &SniffConfig::default())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out, SniffOutcome::MalformedAuthenticatedRequest);
    assert_eq!(rew.buffered_len(), 0);
}

#[tokio::test]
async fn address_domain_rejects_control_chars() {
    let mut dst = BytesMut::new();
    for bad in ["bad\rhost", "bad\nhost", "bad\0host", "bad\x7fhost"] {
        assert!(TargetAddr::domain(bad, 443).encode(&mut dst).is_err());
        let mut wire = vec![0x03, bad.len() as u8];
        wire.extend_from_slice(bad.as_bytes());
        wire.extend_from_slice(&443u16.to_be_bytes());
        assert!(TargetAddr::decode(&wire).is_err());
        let mut cur = std::io::Cursor::new(wire);
        assert!(TargetAddr::read_from(&mut cur).await.is_err());
    }
}

#[test]
fn port_registry_multi_port_preempt_cooldown_is_per_port() {
    let reg = PortRegistry::with_preempt_policy(Duration::from_secs(60), Duration::from_secs(10));
    let u = hash_password("multi-port-user");
    let ranges = parse_port_ranges(&["27061-27062".to_owned()]).unwrap_or_else(|e| panic!("{e}"));
    reg.set_user_acl(
        u.clone(),
        ReverseUserAcl {
            bind_host: "127.0.0.1".to_owned(),
            max_listeners: 2,
            allow_ports: ranges,
            same_user_preempt: true,
        },
    );
    let t0 = Instant::now();
    let _a1 = reg.try_bind_at(&u, 1, 27061, None, None, t0);
    let _b1 = reg.try_bind_at(&u, 2, 27062, None, None, t0);
    let _a2 = reg.try_bind_at(&u, 3, 27061, None, None, t0 + Duration::from_secs(1));
    assert_eq!(_a2.code, BindCode::Ok);
    let _b2 = reg.try_bind_at(&u, 4, 27062, None, None, t0 + Duration::from_secs(1));
    assert_eq!(_b2.code, BindCode::Ok);
    assert_eq!(
        reg.try_bind_at(&u, 5, 27061, None, None, t0 + Duration::from_secs(2))
            .code,
        BindCode::Limit
    );
}

#[test]
fn ip_quota_unlimited_fast_path_and_override() {
    let tracker = IpQuotaTracker::new(0);
    let u = hash_password("unlimited");
    let ip1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let g1 = tracker.try_acquire(&u, ip1);
    let g2 = tracker.try_acquire(&u, ip2);
    assert!(g1.is_some() && g2.is_some());
    drop(g1);
    drop(g2);

    tracker.set_user_limit(&u, 1);
    let _h1 = tracker
        .try_acquire(&u, ip1)
        .unwrap_or_else(|| panic!("first must pass"));
    assert!(tracker.try_acquire(&u, ip2).is_none());
}

#[test]
fn port_registry_replace_all_acls_last_wins_and_preserves_ownership() {
    let reg = PortRegistry::new();
    let u = hash_password("dup-user");
    let first_ranges =
        parse_port_ranges(&["27071".to_owned()]).unwrap_or_else(|e| panic!("{e}"));
    let last_ranges =
        parse_port_ranges(&["27072".to_owned()]).unwrap_or_else(|e| panic!("{e}"));

    reg.replace_all_acls(vec![
        (
            u.clone(),
            ReverseUserAcl {
                bind_host: "127.0.0.1".to_owned(),
                max_listeners: 1,
                allow_ports: first_ranges,
                same_user_preempt: false,
            },
        ),
        (
            u.clone(),
            ReverseUserAcl {
                bind_host: "127.0.0.1".to_owned(),
                max_listeners: 2,
                allow_ports: last_ranges,
                same_user_preempt: true,
            },
        ),
    ]);

    let acl = reg
        .get_user_acl(&u)
        .unwrap_or_else(|| panic!("ACL must exist"));
    assert_eq!(acl.max_listeners, 2);
    assert!(acl.same_user_preempt);
    assert!(!acl.allows(27071));
    assert!(acl.allows(27072));
}

#[test]
fn port_registry_replace_all_acls_evicts_revoked_and_keeps_valid_sessions() {
    let reg = PortRegistry::new();
    let keep_user = hash_password("keep-user");
    let drop_user = hash_password("drop-user");

    let keep_ranges = parse_port_ranges(&["27101-27102".to_owned()]).unwrap_or_else(|e| panic!("{e}"));
    let drop_ranges = parse_port_ranges(&["27103".to_owned()]).unwrap_or_else(|e| panic!("{e}"));
    reg.set_user_acl(
        keep_user.clone(),
        ReverseUserAcl {
            bind_host: "127.0.0.1".to_owned(),
            max_listeners: 2,
            allow_ports: keep_ranges,
            same_user_preempt: false,
        },
    );
    reg.set_user_acl(
        drop_user.clone(),
        ReverseUserAcl {
            bind_host: "127.0.0.1".to_owned(),
            max_listeners: 1,
            allow_ports: drop_ranges,
            same_user_preempt: false,
        },
    );

    let (keep_tx, keep_rx) = tokio::sync::watch::channel(false);
    let (shrink_tx, shrink_rx) = tokio::sync::watch::channel(false);
    let (drop_tx, drop_rx) = tokio::sync::watch::channel(false);

    let g_keep = reg
        .try_bind(&keep_user, 1, 27101, None, Some(keep_tx))
        .guard
        .unwrap_or_else(|| panic!("keep port bind failed"));
    let g_shrink = reg
        .try_bind(&keep_user, 2, 27102, None, Some(shrink_tx))
        .guard
        .unwrap_or_else(|| panic!("shrink port bind failed"));
    let g_drop = reg
        .try_bind(&drop_user, 3, 27103, None, Some(drop_tx))
        .guard
        .unwrap_or_else(|| panic!("drop port bind failed"));

    assert_eq!(reg.active_ports(), 3);

    // Hot-reload: keep_user loses port 27102; drop_user is removed completely.
    let new_keep_ranges = parse_port_ranges(&["27101".to_owned()]).unwrap_or_else(|e| panic!("{e}"));
    let evicted = reg.replace_all_acls(vec![(
        keep_user.clone(),
        ReverseUserAcl {
            bind_host: "127.0.0.1".to_owned(),
            max_listeners: 2,
            allow_ports: new_keep_ranges,
            same_user_preempt: false,
        },
    )]);

    assert_eq!(evicted, 2);
    assert!(!*keep_rx.borrow(), "valid session must not be evicted");
    assert!(*shrink_rx.borrow(), "port removed from ACL must be evicted");
    assert!(*drop_rx.borrow(), "revoked user must be evicted");
    assert!(reg.is_port_bound(27101));
    assert!(!reg.is_port_bound(27102));
    assert!(!reg.is_port_bound(27103));
    assert_eq!(reg.user_listener_count(&keep_user), 1);
    assert_eq!(reg.user_listener_count(&drop_user), 0);

    // Dropping evicted guards must not corrupt active state.
    drop(g_shrink);
    drop(g_drop);
    assert!(reg.is_port_bound(27101));
    assert_eq!(reg.user_listener_count(&keep_user), 1);
    drop(g_keep);
    assert_eq!(reg.active_ports(), 0);
}
