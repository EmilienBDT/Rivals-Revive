//! Integration tests for the pure-Rust `OTG3` certificate generator and `TLS 1.1` `RC4` terminator.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rr_protocol::tls::record::hs_message;
use rr_protocol::{
    CIPHER_TLS_RSA_WITH_RC4_128_SHA, HS_CLIENT_HELLO, HS_CLIENT_KEY_EXCHANGE, HS_FINISHED,
    MAX_TLS_FRAGMENT, OID_RSA_ENCRYPTION, ProtocolError, RECORD_APPLICATION_DATA,
    RECORD_CHANGE_CIPHER_SPEC, RECORD_HANDSHAKE, Rc4State, SIG_OIDS, ServerIdentity, TlsKeyBlock,
    TlsRecordWire, TlsServerConfig, VER_SSL30, VER_TLS11, accept_tls11_rc4,
    connect_tls11_rc4_client, encoded_otg3_issuer_der, extract_public_key_from_der_cert,
    finished_verify_data, prf_tls10,
};
use rsa::PublicKey;
use rsa::pkcs1::EncodeRsaPublicKey;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn Error>>;

static CERT_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn count_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + needle.len() <= haystack.len() {
        if &haystack[pos..pos + needle.len()] == needle {
            count += 1;
            pos += needle.len();
        } else {
            pos += 1;
        }
    }
    count
}

fn unique_temp_dir(label: &str) -> Result<PathBuf, std::io::Error> {
    let id = CERT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("rr-tls-test-{label}-{pid}-{id}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn otg3_certificate_has_exact_dn_printable_ia5_and_patched_oid() {
    let identity = ServerIdentity::generate_default().expect("generate default OTG3 identity");
    let der = identity.cert_der();

    assert_eq!(identity.rsa_modulus_bytes(), 128);
    assert!(
        count_bytes(der, &encoded_otg3_issuer_der()) == 1,
        "leaf certificate must contain exact OTG3 issuer DN"
    );
    assert_eq!(count_bytes(der, b"\x13\x1aOTG3 Certificate Authority"), 1);
    assert_eq!(count_bytes(der, b"\x16\x18dirtysock-contact@ea.com"), 1);
    assert_eq!(count_bytes(der, b"\x13\x14gosredirector.ea.com"), 1);

    // SPKI rsaEncryption + patched tbsCertificate.signature + patched outer signatureAlgorithm.
    assert_eq!(count_bytes(der, &OID_RSA_ENCRYPTION), 3);
    for &(name, oid) in SIG_OIDS {
        assert_eq!(
            count_bytes(der, &oid),
            0,
            "unpatched signature OID {name} remained in DER"
        );
    }

    assert!(
        identity
            .cert_pem()
            .starts_with("-----BEGIN CERTIFICATE-----\n")
    );
    assert!(
        identity
            .ca_cert_pem()
            .starts_with("-----BEGIN CERTIFICATE-----\n")
    );
    assert!(!format!("{identity:?}").contains("BEGIN PRIVATE KEY"));

    // Confirm public key extraction from raw DER matches the identity's key.
    let extracted = extract_public_key_from_der_cert(der).expect("extract RSA SPKI from DER");
    assert_eq!(
        extracted
            .to_pkcs1_der()
            .expect("extracted pkcs1")
            .as_bytes(),
        identity
            .public_key()
            .to_pkcs1_der()
            .expect("origin pkcs1")
            .as_bytes()
    );
}

#[test]
fn load_or_generate_persists_reloads_and_fresh_generation_is_unique() -> TestResult {
    let dir_a = unique_temp_dir("persist-a")?;
    let dir_b = unique_temp_dir("persist-b")?;

    let first = ServerIdentity::load_or_generate(&dir_a)?;
    let reloaded = ServerIdentity::load_or_generate(&dir_a)?;
    let other = ServerIdentity::load_or_generate(&dir_b)?;

    assert_eq!(first.cert_der(), reloaded.cert_der());
    assert_eq!(
        first.public_key().to_pkcs1_der()?.as_bytes(),
        reloaded.public_key().to_pkcs1_der()?.as_bytes()
    );
    assert!(dir_a.join("server.key").is_file());
    assert!(dir_a.join("server.der").is_file());
    assert!(dir_a.join("server.crt").is_file());
    assert!(dir_a.join("ca.crt").is_file());

    // Distinct machines must receive distinct RSA keypairs.
    assert_ne!(
        first.public_key().to_pkcs1_der()?.as_bytes(),
        other.public_key().to_pkcs1_der()?.as_bytes()
    );

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    Ok(())
}

#[test]
fn rc4_and_tls10_prf_match_known_test_vectors() {
    // Classic RC4 test vector: Key="Key", Plaintext="Plaintext" -> BBF316E8D940AF0AD3.
    let mut enc = Rc4State::new(b"Key");
    let ct = enc.crypt(b"Plaintext");
    assert_eq!(ct, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);

    let mut dec = Rc4State::new(b"Key");
    assert_eq!(dec.crypt(&ct), b"Plaintext");

    let prf_a = prf_tls10(b"secret", b"master secret", b"seed-bytes", 48);
    let prf_b = prf_tls10(b"secret", b"master secret", b"seed-bytes", 48);
    let prf_c = prf_tls10(b"secret", b"master secret", b"seed-bytez", 48);
    assert_eq!(&*prf_a, &*prf_b);
    assert_ne!(&*prf_a, &*prf_c);

    let keys = TlsKeyBlock::derive(&[0x42; 48], &[0x11; 32], &[0x22; 32]);
    assert_eq!(format!("{keys:?}"), "TlsKeyBlock([REDACTED])");
}

#[tokio::test]
async fn loopback_tls11_rc4_handshake_with_sslv3_client_hello_and_appdata() -> TestResult {
    let identity = ServerIdentity::generate_default()?;
    let expected_der = identity.cert_der().to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let mut tls = accept_tls11_rc4(stream, &identity, &TlsServerConfig::default()).await?;
        let msg = tls.read_app_data().await?;
        assert_eq!(msg.as_deref(), Some(&b"hello-blaze-fire2"[..]));
        tls.write_app_data(b"reply-from-rivals-revive").await?;
        Ok::<_, ProtocolError>(())
    });

    let client_tcp = TcpStream::connect(addr).await?;
    // Simulate NFS14.exe sending SSL 3.0 (0x0300) on ClientHello only.
    let (mut client_tls, seen_cert_der) = connect_tls11_rc4_client(client_tcp, VER_SSL30).await?;
    assert_eq!(seen_cert_der, expected_der);
    client_tls.write_app_data(b"hello-blaze-fire2").await?;
    let reply = client_tls.read_app_data().await?;
    assert_eq!(reply.as_deref(), Some(&b"reply-from-rivals-revive"[..]));

    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn outgoing_payload_over_32kb_is_strictly_fragmented_to_16384_bytes() -> TestResult {
    let identity = ServerIdentity::generate_default()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let big_len = 40_960usize; // 40 KiB (> 32 KiB, simulates large ByteVault avatar).
    let mut big_payload = vec![0u8; big_len];
    big_payload[..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
    getrandom::fill(&mut big_payload[3..])?;
    let expected_big = big_payload.clone();
    let exact_limit = vec![0xABu8; MAX_TLS_FRAGMENT];

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let mut tls = accept_tls11_rc4(stream, &identity, &TlsServerConfig::default()).await?;
        tls.write_app_data(&big_payload).await?;
        tls.write_app_data(b"ping").await?;
        tls.write_app_data(&[]).await?;
        tls.write_app_data(&exact_limit).await?;
        Ok::<_, ProtocolError>(())
    });

    let client_tcp = TcpStream::connect(addr).await?;
    let (mut client_tls, _) = connect_tls11_rc4_client(client_tcp, VER_SSL30).await?;

    let mut reassembled = Vec::with_capacity(big_len);
    let mut fragment_sizes = Vec::new();
    while reassembled.len() < big_len {
        let (rtype, ver, part) = client_tls.recv_record().await?;
        assert_eq!(rtype, RECORD_APPLICATION_DATA);
        assert_eq!(ver, VER_TLS11);
        assert!(part.len() <= MAX_TLS_FRAGMENT);
        fragment_sizes.push(part.len());
        reassembled.extend_from_slice(&part);
    }
    assert_eq!(fragment_sizes, vec![16_384, 16_384, 8_192]);
    assert_eq!(reassembled, expected_big);

    let (_, _, small) = client_tls.recv_record().await?;
    assert_eq!(small, b"ping");
    let (_, _, empty) = client_tls.recv_record().await?;
    assert_eq!(empty, [] as [u8; 0]);
    let (_, _, exact) = client_tls.recv_record().await?;
    assert_eq!(exact.len(), MAX_TLS_FRAGMENT);

    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn rejects_bad_client_finished_and_bad_record_mac() -> TestResult {
    let identity = ServerIdentity::generate_default()?;

    // Case 1: Bad Finished verify_data.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let id_clone = ServerIdentity::generate_default()?;
    let _ = identity;
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        accept_tls11_rc4(stream, &id_clone, &TlsServerConfig::default()).await
    });

    let tcp = TcpStream::connect(addr).await?;
    let mut wire = TlsRecordWire::new_with_record_version(tcp, VER_SSL30);
    let client_random = [0x33u8; 32];
    let mut ch_body = Vec::with_capacity(42);
    ch_body.extend_from_slice(&VER_TLS11.to_be_bytes());
    ch_body.extend_from_slice(&client_random);
    ch_body.push(0x00);
    ch_body.extend_from_slice(&2u16.to_be_bytes());
    ch_body.extend_from_slice(&CIPHER_TLS_RSA_WITH_RC4_128_SHA.to_be_bytes());
    ch_body.extend_from_slice(&[0x01, 0x00]);
    let ch = hs_message(HS_CLIENT_HELLO, &ch_body)?;
    wire.send_record(RECORD_HANDSHAKE, &ch).await?;

    let (_, _, sh) = wire.recv_record().await?;
    let (_, _, cert_msg) = wire.recv_record().await?;
    let (_, _, shd) = wire.recv_record().await?;
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&ch);
    transcript.extend_from_slice(&sh);
    transcript.extend_from_slice(&cert_msg);
    transcript.extend_from_slice(&shd);
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&sh[6..38]);

    wire.set_record_version(VER_TLS11);
    let pub_key: PublicKey = extract_public_key_from_der_cert(&cert_msg[10..])?;
    let pre_master = [
        0x03, 0x02, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0, 1, 2, 3, 4, 5,
        6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 32, 33, 34, 35,
    ];
    let enc = pub_key.pkcs1v15_encrypt(&pre_master)?;
    let enc_len = u16::try_from(enc.len())?;
    let mut cke_body = Vec::with_capacity(2 + enc.len());
    cke_body.extend_from_slice(&enc_len.to_be_bytes());
    cke_body.extend_from_slice(&enc);
    let cke = hs_message(HS_CLIENT_KEY_EXCHANGE, &cke_body)?;
    transcript.extend_from_slice(&cke);
    wire.send_record(RECORD_HANDSHAKE, &cke).await?;

    let keys = TlsKeyBlock::derive(&pre_master, &client_random, &server_random);
    wire.send_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01]).await?;
    wire.activate_write(&keys.client_key, keys.client_mac);
    let mut bad_verify = finished_verify_data(&keys.master_secret, b"client finished", &transcript);
    bad_verify[0] ^= 0xFF;
    let cfin = hs_message(HS_FINISHED, &bad_verify)?;
    wire.send_record(RECORD_HANDSHAKE, &cfin).await?;

    let server_res = server_task.await?;
    assert!(matches!(
        server_res,
        Err(ProtocolError::InvalidFinishedVerifyData)
    ));

    // Case 2: Bad record MAC after valid handshake.
    let id2 = ServerIdentity::generate_default()?;
    let listener2 = TcpListener::bind("127.0.0.1:0").await?;
    let addr2 = listener2.local_addr()?;
    let server_task2 = tokio::spawn(async move {
        let (stream, _) = listener2.accept().await?;
        let mut tls = accept_tls11_rc4(stream, &id2, &TlsServerConfig::default()).await?;
        tls.read_app_data().await
    });

    let tcp2 = TcpStream::connect(addr2).await?;
    let (client_tls2, _) = connect_tls11_rc4_client(tcp2, VER_SSL30).await?;
    // Bypass record layer MAC generation and transmit a forged ciphertext record.
    let mut raw_stream = client_tls2.into_inner().into_inner();
    let forged = [0x00u8; 28];
    let mut rec = vec![RECORD_APPLICATION_DATA, 0x03, 0x02, 0x00, 28];
    rec.extend_from_slice(&forged);
    raw_stream.write_all(&rec).await?;
    raw_stream.flush().await?;

    let server_res2 = server_task2.await?;
    // seq 0 was the encrypted client Finished record; first ApplicationData is seq 1.
    assert!(matches!(
        server_res2,
        Err(ProtocolError::BadRecordMac { seq: 1 })
    ));
    Ok(())
}

#[tokio::test]
async fn handshake_timeout_closes_silent_client() -> TestResult {
    let identity = ServerIdentity::generate_default()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let timeout = Duration::from_millis(250);

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        let cfg = TlsServerConfig {
            handshake_timeout: timeout,
        };
        accept_tls11_rc4(stream, &identity, &cfg).await
    });

    let started = Instant::now();
    let _silent = TcpStream::connect(addr).await?;
    let result = server_task.await?;
    assert!(matches!(result, Err(ProtocolError::HandshakeTimeout(_))));
    assert!(started.elapsed() < Duration::from_secs(2));
    Ok(())
}
