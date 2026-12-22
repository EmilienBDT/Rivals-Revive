//! Integration tests for `Blaze` Core components: `Redirector`, `Util`,
//! `Authentication`, `UserSessions`, and end-to-end execution over `TLS 1.1` `RC4`.

use std::error::Error;
use std::net::Ipv4Addr;

use rr_protocol::blaze::{
    BlazeCoreConfig, BlazeCoreRouter, BlazeSessionState, CMD_AUTH_GET_AUTH_TOKEN,
    CMD_AUTH_ORIGIN_LOGIN, CMD_REDIRECTOR_GET_SERVER_INSTANCE, CMD_USER_SESSIONS_LOOKUP_USERS,
    CMD_USER_SESSIONS_RESUME_SESSION, CMD_USER_SESSIONS_UPDATE_NETWORK_INFO, CMD_UTIL_PING,
    CMD_UTIL_POST_AUTH, CMD_UTIL_PRE_AUTH, CMD_UTIL_USER_SETTINGS_LOAD, COMP_AUTHENTICATION,
    COMP_REDIRECTOR, COMP_USER_SESSIONS, COMP_UTIL, DEFAULT_BLAZE_HOST, DEFAULT_BLAZE_PORT,
    IpPairAddr, KnownPlayer, NOTIFY_USER_ADDED, NOTIFY_USER_AUTHENTICATED,
    NOTIFY_USER_SESSION_EXTENDED_DATA_UPDATE, RESUME_REFUSED_ERROR, RedirectorConfig,
    USER_DATA_FLAGS_ONLINE, parse_login_request, session_key_for_uid,
};
use rr_protocol::{
    Fire2Frame, Fire2MessageType, ProtocolError, ServerIdentity, TdfField, TdfListItem, TdfValue,
    TlsServerConfig, VER_SSL30, accept_tls11_rc4, connect_tls11_rc4_client, decode_tdf, encode_tdf,
    find_field, tdf_tag,
};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

const NOW_SECS: i64 = 1_797_975_000;

fn extract_str(fields: &[TdfField], tag: [u8; 4]) -> Option<String> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn extract_int(fields: &[TdfField], tag: [u8; 4]) -> Option<i64> {
    match find_field(fields, tdf_tag(&tag)) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    }
}

#[test]
fn redirector_always_returns_hostname_never_raw_ip_and_ascending_tags() {
    let mut router = BlazeCoreRouter::new(BlazeCoreConfig {
        redirector: RedirectorConfig {
            blaze_host: DEFAULT_BLAZE_HOST.to_owned(),
            blaze_ip: Ipv4Addr::LOCALHOST,
            blaze_port: DEFAULT_BLAZE_PORT,
            secure: true,
        },
        ..BlazeCoreConfig::default()
    });
    let mut session = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
    let req = Fire2Frame::request(
        COMP_REDIRECTOR,
        CMD_REDIRECTOR_GET_SERVER_INSTANCE,
        17,
        vec![],
    );
    let out = router
        .handle_frame(&mut session, &req, NOW_SECS)
        .expect("dispatch 5/1")
        .expect("handled");

    assert_eq!(out.reply.msg_type, Fire2MessageType::Reply);
    assert_eq!(out.reply.seq, 17);
    assert_eq!(out.reply.error, 0);
    assert_eq!(out.notifications, []);

    let decoded = decode_tdf(&out.reply.payload).expect("decode ServerInstanceInfo");
    let tag_order: Vec<String> = decoded.iter().map(|f| f.tag.to_label()).collect();
    assert_eq!(
        tag_order,
        vec!["ADDR", "AMAP", "CERT", "MSGS", "NMAP", "SECU", "XDNS"]
    );

    let Some(TdfValue::Union {
        active: 0,
        member: Some(member),
    }) = find_field(&decoded, tdf_tag(b"ADDR"))
    else {
        panic!("ADDR must be union variant 0");
    };
    let TdfValue::Struct(addr_fields) = &member.value else {
        panic!("ADDR member must be struct");
    };
    assert_eq!(
        extract_str(addr_fields, *b"HOST").as_deref(),
        Some("gosredirector.ea.com")
    );
    assert_ne!(
        extract_str(addr_fields, *b"HOST").as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(
        extract_int(addr_fields, *b"PORT"),
        Some(i64::from(DEFAULT_BLAZE_PORT))
    );
    assert_eq!(extract_int(&decoded, *b"SECU"), Some(1));
}

#[test]
fn preauth_conf_sorted_durations_with_units_and_client_dependent_qoss() {
    let mut router = BlazeCoreRouter::new(BlazeCoreConfig {
        remote_qos_host: "10.0.0.2".to_owned(),
        ..BlazeCoreConfig::default()
    });
    let req = Fire2Frame::request(COMP_UTIL, CMD_UTIL_PRE_AUTH, 2, vec![]);

    for (client_ip, expected_qos_host) in [
        (Ipv4Addr::LOCALHOST, "127.0.0.1"),
        (Ipv4Addr::new(192, 168, 1, 50), "10.0.0.2"),
    ] {
        let mut session = BlazeSessionState::new(client_ip);
        let out = router
            .handle_frame(&mut session, &req, NOW_SECS)
            .expect("preAuth")
            .expect("handled");
        let fields = decode_tdf(&out.reply.payload).expect("decode PreAuthResponse");

        // Verify CONF.CONF map is strictly sorted, includes bytevault*, and has time units.
        let Some(TdfValue::Struct(conf_outer)) = find_field(&fields, tdf_tag(b"CONF")) else {
            panic!("CONF struct missing");
        };
        let Some(TdfValue::Map { entries, .. }) = find_field(conf_outer, tdf_tag(b"CONF")) else {
            panic!("CONF.CONF map missing");
        };
        let keys: Vec<&str> = entries
            .iter()
            .filter_map(|(k, _)| match k {
                TdfValue::String(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);

        for required in [
            "bytevaultHostname",
            "bytevaultPort",
            "bytevaultSecure",
            "connIdleTimeout",
            "defaultRequestTimeout",
            "pingPeriod",
        ] {
            assert!(keys.contains(&required), "missing CONF key: {required}");
        }

        for time_key in ["connIdleTimeout", "defaultRequestTimeout", "pingPeriod"] {
            let val = entries
                .iter()
                .find_map(|(k, v)| match (k, v) {
                    (TdfValue::String(ks), TdfValue::String(vs)) if ks == time_key => {
                        Some(vs.as_str())
                    }
                    _ => None,
                })
                .expect("time key present");
            assert!(
                val.ends_with('s'),
                "time key {time_key} must carry a unit, got {val}"
            );
        }

        // Verify QOSS points local clients to 127.0.0.1 and remote peers to remote_qos_host.
        let Some(TdfValue::Struct(qoss)) = find_field(&fields, tdf_tag(b"QOSS")) else {
            panic!("QOSS struct missing");
        };
        let Some(TdfValue::Struct(bwps)) = find_field(qoss, tdf_tag(b"BWPS")) else {
            panic!("QOSS.BWPS missing");
        };
        assert_eq!(
            extract_str(bwps, *b"PSA ").as_deref(),
            Some(expected_qos_host)
        );
        assert!(find_field(qoss, tdf_tag(b"TIME")).is_some());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn full_blaze_core_chain_redirector_preauth_login_postauth_resume() {
    let mut router = BlazeCoreRouter::new(BlazeCoreConfig::default());
    let mut session = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
    session.uid = Some(424_242);
    session.persona = Some("EBONIGHTfr".to_owned());
    session
        .settings
        .insert("hudScale".to_owned(), "100".to_owned());

    // 1. Redirector.getServerInstance (5/1)
    let r1 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(
                COMP_REDIRECTOR,
                CMD_REDIRECTOR_GET_SERVER_INSTANCE,
                1,
                vec![],
            ),
            NOW_SECS,
        )
        .expect("5/1")
        .expect("handled");
    assert_eq!(r1.reply.component, COMP_REDIRECTOR);

    // 2. Util.preAuth (9/7)
    let r2 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(COMP_UTIL, CMD_UTIL_PRE_AUTH, 2, vec![]),
            NOW_SECS,
        )
        .expect("9/7")
        .expect("handled");
    assert_eq!(r2.reply.component, COMP_UTIL);

    // 3. Util.ping (9/2)
    let r3 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(COMP_UTIL, CMD_UTIL_PING, 3, vec![]),
            NOW_SECS,
        )
        .expect("9/2")
        .expect("handled");
    let ping_fields = decode_tdf(&r3.reply.payload).expect("ping reply");
    assert_eq!(extract_int(&ping_fields, *b"STIM"), Some(NOW_SECS));

    // 4. Authentication.login (1/152)
    let login_payload = encode_tdf(&[TdfField::string(
        tdf_tag(b"AUTH"),
        "AT1:dummy-origin-token-1234",
    )])
    .expect("encode login");
    let r4 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(COMP_AUTHENTICATION, CMD_AUTH_ORIGIN_LOGIN, 4, login_payload),
            NOW_SECS,
        )
        .expect("1/152")
        .expect("handled");
    let login_fields = decode_tdf(&r4.reply.payload).expect("decode FullLoginResponse");
    let Some(TdfValue::Struct(sess_fields)) = find_field(&login_fields, tdf_tag(b"SESS")) else {
        panic!("SESS missing");
    };
    assert_eq!(extract_int(sess_fields, *b"BUID"), Some(424_242));
    assert_eq!(
        extract_str(sess_fields, *b"KEY ").as_deref(),
        Some("1_424242_sess")
    );

    // Notification triad MUST be ordered 2 -> 1 -> 8.
    let note_cmds: Vec<(u16, u16)> = r4
        .notifications
        .iter()
        .map(|n| (n.component, n.command))
        .collect();
    assert_eq!(
        note_cmds,
        vec![
            (COMP_USER_SESSIONS, NOTIFY_USER_ADDED),
            (COMP_USER_SESSIONS, NOTIFY_USER_SESSION_EXTENDED_DATA_UPDATE),
            (COMP_USER_SESSIONS, NOTIFY_USER_AUTHENTICATED),
        ]
    );
    let auth_note = decode_tdf(&r4.notifications[2].payload).expect("decode UserAuthenticated");
    assert_eq!(extract_int(&auth_note, *b"BUID"), Some(424_242));
    assert_eq!(
        find_field(&auth_note, tdf_tag(b"CGID")),
        Some(&TdfValue::ObjectId(
            i64::from(COMP_USER_SESSIONS),
            2,
            424_242
        ))
    );

    // 5. Util.postAuth (9/8)
    let r5 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(COMP_UTIL, CMD_UTIL_POST_AUTH, 5, vec![]),
            NOW_SECS,
        )
        .expect("9/8")
        .expect("handled");
    let post_fields = decode_tdf(&r5.reply.payload).expect("decode PostAuthResponse");
    let post_tags: Vec<String> = post_fields.iter().map(|f| f.tag.to_label()).collect();
    assert_eq!(post_tags, vec!["PSS ", "TELE", "TICK", "UROP"]);

    // 6. Authentication.getAuthToken (1/36)
    let r6 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(COMP_AUTHENTICATION, CMD_AUTH_GET_AUTH_TOKEN, 6, vec![]),
            NOW_SECS,
        )
        .expect("1/36")
        .expect("handled");
    let tok_fields = decode_tdf(&r6.reply.payload).expect("decode getAuthToken");
    assert_eq!(
        extract_str(&tok_fields, *b"AUTH").as_deref(),
        Some("RR_AUTH_424242")
    );

    // 7. Util.userSettingsLoad (9/10)
    let load_req = encode_tdf(&[TdfField::string(tdf_tag(b"KEY "), "hudScale")]).expect("load req");
    let r7 = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(COMP_UTIL, CMD_UTIL_USER_SETTINGS_LOAD, 7, load_req),
            NOW_SECS,
        )
        .expect("9/10")
        .expect("handled");
    let load_fields = decode_tdf(&r7.reply.payload).expect("decode userSettingsLoad");
    assert_eq!(extract_str(&load_fields, *b"DATA").as_deref(), Some("100"));

    // 8. Simulate reconnect and UserSessions.resumeSession (0x7802/0x23)
    let mut resumed_session = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
    let resume_req = encode_tdf(&[TdfField::string(
        tdf_tag(b"SKEY"),
        session_key_for_uid(424_242),
    )])
    .expect("resume req");
    let r8 = router
        .handle_frame(
            &mut resumed_session,
            &Fire2Frame::request(
                COMP_USER_SESSIONS,
                CMD_USER_SESSIONS_RESUME_SESSION,
                8,
                resume_req,
            ),
            NOW_SECS,
        )
        .expect("0x7802/0x23")
        .expect("handled");
    assert_eq!(r8.reply.error, 0);
    assert_eq!(resumed_session.uid, Some(424_242));
    assert_eq!(
        r8.notifications
            .iter()
            .map(|n| n.command)
            .collect::<Vec<_>>(),
        vec![
            NOTIFY_USER_ADDED,
            NOTIFY_USER_SESSION_EXTENDED_DATA_UPDATE,
            NOTIFY_USER_AUTHENTICATED,
        ]
    );
}

#[test]
fn user_sessions_update_network_info_lookup_alias_and_resume_refusal() {
    let mut router = BlazeCoreRouter::new(BlazeCoreConfig::default());
    router.register_player(KnownPlayer {
        uid: 1001,
        persona: "SpeedDemon".to_owned(),
        email: "player@nfsrivals.local".to_owned(),
        addr: IpPairAddr::loopback(3659),
        aliases: vec![900_999],
    });

    let mut session = BlazeSessionState::new(Ipv4Addr::new(198, 51, 100, 7));
    session.uid = Some(1001);
    session.persona = Some("SpeedDemon".to_owned());

    // Pre-QoS 0.0.0.0 must be ignored.
    let zero_addr = IpPairAddr::single(Ipv4Addr::UNSPECIFIED, 0);
    let req_zero = encode_tdf(&[zero_addr.to_union_field(tdf_tag(b"ADDR"))]).expect("zero addr");
    let _ = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(
                COMP_USER_SESSIONS,
                CMD_USER_SESSIONS_UPDATE_NETWORK_INFO,
                1,
                req_zero,
            ),
            NOW_SECS,
        )
        .expect("handle zero update");
    assert_eq!(session.addr.external_ip, Ipv4Addr::LOCALHOST);

    // Real post-QoS address updates both session and KnownPlayer.
    let real_addr = IpPairAddr::single(Ipv4Addr::new(198, 51, 100, 7), 3659);
    let req_real = encode_tdf(&[real_addr.to_union_field(tdf_tag(b"ADDR"))]).expect("real addr");
    let _ = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(
                COMP_USER_SESSIONS,
                CMD_USER_SESSIONS_UPDATE_NETWORK_INFO,
                2,
                req_real,
            ),
            NOW_SECS,
        )
        .expect("handle real update");
    assert_eq!(session.addr.external_ip, Ipv4Addr::new(198, 51, 100, 7));

    // lookupUsers resolves primary uid and persona alias, omits unknown IDs.
    let lookup_payload = encode_tdf(&[TdfField::list_struct(
        tdf_tag(b"ULST"),
        vec![
            vec![TdfField::int(tdf_tag(b"ID  "), 900_999)],
            vec![TdfField::int(tdf_tag(b"ID  "), 555_555)],
        ],
    )])
    .expect("lookup req");
    let lookup_out = router
        .handle_frame(
            &mut session,
            &Fire2Frame::request(
                COMP_USER_SESSIONS,
                CMD_USER_SESSIONS_LOOKUP_USERS,
                3,
                lookup_payload,
            ),
            NOW_SECS,
        )
        .expect("lookup")
        .expect("handled");
    let lookup_fields = decode_tdf(&lookup_out.reply.payload).expect("decode lookup reply");
    let Some(TdfValue::List { items, .. }) = find_field(&lookup_fields, tdf_tag(b"ULST")) else {
        panic!("ULST missing");
    };
    assert_eq!(items.len(), 1);
    let TdfListItem::Value(TdfValue::Struct(entry)) = &items[0] else {
        panic!("ULST element must be struct");
    };
    assert_eq!(extract_int(entry, *b"FLGS"), Some(USER_DATA_FLAGS_ONLINE));
    let Some(TdfValue::Struct(user)) = find_field(entry, tdf_tag(b"USER")) else {
        panic!("USER missing");
    };
    assert_eq!(extract_int(user, *b"ID  "), Some(900_999));
    assert_eq!(extract_str(user, *b"NAME").as_deref(), Some("SpeedDemon"));

    // Unknown and malformed session keys are refused cleanly.
    for bad_key in ["1_999999_sess", "garbage", "1_0_sess"] {
        let mut fresh = BlazeSessionState::new(Ipv4Addr::LOCALHOST);
        let payload = encode_tdf(&[TdfField::string(tdf_tag(b"SKEY"), bad_key)]).expect("skey");
        let out = router
            .handle_frame(
                &mut fresh,
                &Fire2Frame::request(
                    COMP_USER_SESSIONS,
                    CMD_USER_SESSIONS_RESUME_SESSION,
                    9,
                    payload,
                ),
                NOW_SECS,
            )
            .expect("resume")
            .expect("handled");
        assert_eq!(out.reply.msg_type, Fire2MessageType::ErrorReply);
        assert_eq!(out.reply.error, RESUME_REFUSED_ERROR);
        assert_eq!(out.notifications, []);
    }
}

#[test]
fn login_request_debug_redacts_ea_auth_token() {
    let payload = encode_tdf(&[TdfField::string(
        tdf_tag(b"AUTH"),
        "AT1:super-secret-ea-token",
    )])
    .expect("encode login req");
    let parsed = parse_login_request(&payload).expect("parse login req");
    let dbg = format!("{parsed:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("super-secret-ea-token"));
}

#[tokio::test]
async fn blaze_core_end_to_end_over_tls11_rc4_loopback() -> TestResult {
    let identity = ServerIdentity::generate_default()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_task = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await?;
        let peer_ip = match peer.ip() {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
        };
        let mut tls = accept_tls11_rc4(tcp, &identity, &TlsServerConfig::default()).await?;
        let mut router = BlazeCoreRouter::new(BlazeCoreConfig::default());
        let mut session = BlazeSessionState::new(peer_ip);

        for _ in 0..4 {
            let Some(data) = tls.read_app_data().await? else {
                break;
            };
            let frame = Fire2Frame::decode_exact(&data)?;
            let outcome = router
                .handle_frame(&mut session, &frame, NOW_SECS)?
                .ok_or_else(|| ProtocolError::TdfDecode("unexpected unhandled rpc".to_owned()))?;
            tls.write_app_data(&outcome.reply.encode()?).await?;
            for note in outcome.notifications {
                tls.write_app_data(&note.encode()?).await?;
            }
        }
        Ok::<_, ProtocolError>(())
    });

    let tcp = TcpStream::connect(addr).await?;
    let (mut client, _) = connect_tls11_rc4_client(tcp, VER_SSL30).await?;

    // 1. Redirector.getServerInstance
    let req_redir = Fire2Frame::request(
        COMP_REDIRECTOR,
        CMD_REDIRECTOR_GET_SERVER_INSTANCE,
        1,
        vec![],
    );
    client.write_app_data(&req_redir.encode()?).await?;
    let reply_redir = Fire2Frame::decode_exact(&client.read_app_data().await?.ok_or("eof")?)?;
    assert_eq!(
        (
            reply_redir.component,
            reply_redir.command,
            reply_redir.error
        ),
        (COMP_REDIRECTOR, 1, 0)
    );

    // 2. Util.preAuth
    let req_preauth = Fire2Frame::request(COMP_UTIL, CMD_UTIL_PRE_AUTH, 2, vec![]);
    client.write_app_data(&req_preauth.encode()?).await?;
    let reply_preauth = Fire2Frame::decode_exact(&client.read_app_data().await?.ok_or("eof")?)?;
    assert_eq!(
        (
            reply_preauth.component,
            reply_preauth.command,
            reply_preauth.error
        ),
        (COMP_UTIL, 7, 0)
    );

    // 3. Authentication.login -> reply + 3 ordered notifications (2, 1, 8)
    let req_login = Fire2Frame::request(COMP_AUTHENTICATION, CMD_AUTH_ORIGIN_LOGIN, 3, vec![]);
    client.write_app_data(&req_login.encode()?).await?;
    let reply_login = Fire2Frame::decode_exact(&client.read_app_data().await?.ok_or("eof")?)?;
    assert_eq!(reply_login.msg_type, Fire2MessageType::Reply);
    let mut cmds = Vec::new();
    for _ in 0..3 {
        let note = Fire2Frame::decode_exact(&client.read_app_data().await?.ok_or("eof")?)?;
        assert_eq!(note.msg_type, Fire2MessageType::Notification);
        cmds.push(note.command);
    }
    assert_eq!(cmds, vec![2, 1, 8]);

    // 4. Util.postAuth
    let req_postauth = Fire2Frame::request(COMP_UTIL, CMD_UTIL_POST_AUTH, 4, vec![]);
    client.write_app_data(&req_postauth.encode()?).await?;
    let reply_postauth = Fire2Frame::decode_exact(&client.read_app_data().await?.ok_or("eof")?)?;
    assert_eq!(
        (
            reply_postauth.component,
            reply_postauth.command,
            reply_postauth.error
        ),
        (COMP_UTIL, 8, 0)
    );

    server_task.await??;
    Ok(())
}
