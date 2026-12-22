//! Exhaustive roundtrip, edge-case, and deterministic fuzz tests for `TDF` (`Heat2`) and `Fire2`.

use rr_protocol::{
    FIRE2_EXTENDED_HEADER_LEN, FIRE2_HEADER_LEN, FIRE2_OPT_EXTENDED_SIZE, Fire2Frame,
    Fire2MessageType, MAX_FIRE2_PAYLOAD_LEN, ProtocolError, TdfField, TdfListItem, TdfTag,
    TdfValue, TdfWireType, UNION_UNSET, decode_tdf, decode_varint, dump_tdf, encode_tdf,
    encode_varint, find_field, sort_fields_ascending, tdf_tag,
};

struct Xorshift64 {
    state: u64,
}

impl Xorshift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&bytes[..len]);
        }
    }
}

#[test]
fn tag_encoding_roundtrip_and_ascending_order() {
    for label in ["BID", "GID", "ADDR", "HNET", "CONF", "REAS", "NLST", "SPWA"] {
        let encoded = TdfTag::encode(label).expect("valid TDF tag");
        assert_eq!(encoded.trimmed_label(), label);
        let decoded = TdfTag::from_bytes(encoded.as_bytes());
        assert_eq!(decoded, encoded);
    }

    assert_eq!(TdfTag::encode("BID").expect("BID"), tdf_tag(b"BID "));
    assert_eq!(tdf_tag(b"BID ").to_label(), "BID ");

    // Ascending wire tag order used in ServerInstanceInfo.
    let mut tags = [
        tdf_tag(b"XDNS"),
        tdf_tag(b"SECU"),
        tdf_tag(b"ADDR"),
        tdf_tag(b"MSGS"),
        tdf_tag(b"CERT"),
        tdf_tag(b"NMAP"),
        tdf_tag(b"AMAP"),
    ];
    tags.sort();
    let labels: Vec<String> = tags.iter().map(TdfTag::to_label).collect();
    assert_eq!(
        labels,
        vec!["ADDR", "AMAP", "CERT", "MSGS", "NMAP", "SECU", "XDNS"]
    );

    // Invalid tags rejected cleanly.
    for bad in ["", "TOOLONG", "lower", "A\x7FB", "ÉÉ"] {
        assert!(matches!(
            TdfTag::encode(bad),
            Err(ProtocolError::InvalidTdfTag(_))
        ));
    }
}

#[test]
fn heat2_varint_roundtrip_extremes_and_sign_bit() {
    let mut exact = Vec::new();
    encode_varint(63, &mut exact);
    assert_eq!(exact, [0x3F]);

    exact.clear();
    encode_varint(-1, &mut exact);
    assert_eq!(exact, [0x41]);

    exact.clear();
    encode_varint(64, &mut exact);
    assert_eq!(exact, [0x80, 0x01]);

    let samples = [
        0i64,
        1,
        -1,
        63,
        64,
        -63,
        -64,
        -65,
        127,
        128,
        14_219,
        1_701_729_619,
        0x7F00_0001,
        i64::from(i32::MIN),
        i64::from(i32::MAX),
        i64::MAX,
        i64::MIN,
    ];
    for value in samples {
        let mut buf = Vec::new();
        encode_varint(value, &mut buf);
        let mut pos = 0usize;
        let decoded = decode_varint(&buf, &mut pos).expect("decode valid varint");
        assert_eq!(decoded, value, "mismatch for value {value}");
        assert_eq!(pos, buf.len());
    }
}

#[test]
fn tdf_all_wire_types_roundtrip() {
    let mut fields = vec![
        TdfField::float(tdf_tag(b"FLTV"), 69.5_f32),
        TdfField::obj_id(tdf_tag(b"OBID"), 0x7802, 2, 10_001),
        TdfField::obj_type(tdf_tag(b"OBTY"), 4, 1),
        TdfField::variable_present(
            tdf_tag(b"VARP"),
            0x0123_4567,
            vec![TdfField::int(tdf_tag(b"VALU"), 42)],
        ),
        TdfField::variable_absent(tdf_tag(b"VARA")),
        TdfField::union_unset(tdf_tag(b"UNUN")),
        TdfField::union_set(
            tdf_tag(b"UNST"),
            3,
            TdfField::string(tdf_tag(b"VALU"), "gosredirector.ea.com"),
        ),
        TdfField::new(
            tdf_tag(b"MAPF"),
            TdfValue::Map {
                key_type: TdfWireType::String,
                val_type: TdfWireType::Float,
                entries: vec![
                    (
                        TdfValue::String("speed".to_owned()),
                        TdfValue::Float(128.25),
                    ),
                    (TdfValue::String("jump".to_owned()), TdfValue::Float(44.5)),
                ],
            },
        ),
        TdfField::empty_map(tdf_tag(b"MAPE"), TdfWireType::Int, TdfWireType::Int),
        TdfField::list_int(tdf_tag(b"LINT"), [1, 4, 5, 7, 9, 2050, 0x7802]),
        TdfField::list_string(tdf_tag(b"LSTR"), ["alpha".to_owned(), "beta".to_owned()]),
        TdfField::list_struct(
            tdf_tag(b"LSTC"),
            vec![vec![TdfField::int(tdf_tag(b"EID "), 99)]],
        ),
        TdfField::empty_list(tdf_tag(b"LEMP"), TdfWireType::ObjectId),
        TdfField::structure(tdf_tag(b"STCE"), Vec::new()),
        TdfField::structure(
            tdf_tag(b"STCF"),
            vec![
                TdfField::int(tdf_tag(b"DBPS"), 10_000_000),
                TdfField::int(tdf_tag(b"UBPS"), 10_000_000),
            ],
        ),
        TdfField::blob(tdf_tag(b"BLOB"), vec![0xDE, 0xAD, 0xBE, 0xEF]),
        TdfField::blob(tdf_tag(b"BLBE"), Vec::new()),
        TdfField::string(tdf_tag(b"STRG"), "Rivals Revive"),
        TdfField::string(tdf_tag(b"STRE"), ""),
        TdfField::int(tdf_tag(b"INTN"), -42),
    ];
    sort_fields_ascending(&mut fields);

    let encoded = encode_tdf(&fields).expect("encode all wire types");
    let decoded = decode_tdf(&encoded).expect("decode all wire types");
    assert_eq!(decoded.len(), fields.len());

    // Confirm MAPF was sorted strictly ("jump" before "speed").
    let mapf = find_field(&decoded, tdf_tag(b"MAPF")).expect("MAPF present");
    let TdfValue::Map { entries, .. } = mapf else {
        panic!("MAPF must be a map");
    };
    assert_eq!(entries[0].0, TdfValue::String("jump".to_owned()));
    assert_eq!(entries[1].0, TdfValue::String("speed".to_owned()));

    // Verify float exact bits and unset union sentinel.
    assert_eq!(
        find_field(&decoded, tdf_tag(b"FLTV")),
        Some(&TdfValue::Float(69.5_f32))
    );
    assert_eq!(
        find_field(&decoded, tdf_tag(b"UNUN")),
        Some(&TdfValue::Union {
            active: UNION_UNSET,
            member: None,
        })
    );

    let dumped = dump_tdf(&decoded);
    assert!(dumped.contains("gosredirector.ea.com"));
    assert!(dumped.contains("UNSET"));
    assert!(dumped.contains("ABSENT"));

    // Confirm legacy ISO-8859-1 byte string decodes cleanly without UTF-8 failure.
    let mut latin1_buf = Vec::new();
    latin1_buf.extend_from_slice(&tdf_tag(b"NAME").as_bytes());
    latin1_buf.push(TdfWireType::String as u8);
    encode_varint(5, &mut latin1_buf);
    latin1_buf.extend_from_slice(b"Caf\xe9\x00");
    let latin1_fields = decode_tdf(&latin1_buf).expect("decode ISO-8859-1 string");
    assert_eq!(
        find_field(&latin1_fields, tdf_tag(b"NAME")),
        Some(&TdfValue::String("Café".to_owned()))
    );
}

#[test]
fn map_keys_are_strictly_sorted_on_wire_for_conf_and_spwa() {
    let conf_field = TdfField::new(
        tdf_tag(b"CONF"),
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::String,
            entries: vec![
                (
                    TdfValue::String("voipHeadsetUpdateRate".to_owned()),
                    TdfValue::String("500".to_owned()),
                ),
                (
                    TdfValue::String("pingPeriod".to_owned()),
                    TdfValue::String("15s".to_owned()),
                ),
                (
                    TdfValue::String("bytevaultHost".to_owned()),
                    TdfValue::String("gosredirector.ea.com".to_owned()),
                ),
                (
                    TdfValue::String("associationListSkipInitialSet".to_owned()),
                    TdfValue::String("1".to_owned()),
                ),
                (
                    TdfValue::String("connIdleTimeout".to_owned()),
                    TdfValue::String("90s".to_owned()),
                ),
            ],
        },
    );

    let conf_bytes = encode_tdf(&[conf_field]).expect("encode CONF");
    let conf_decoded = decode_tdf(&conf_bytes).expect("decode CONF");
    let TdfValue::Map { entries, .. } = &conf_decoded[0].value else {
        panic!("CONF must be a map");
    };
    let keys: Vec<&str> = entries
        .iter()
        .filter_map(|(k, _)| match k {
            TdfValue::String(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        keys,
        vec![
            "associationListSkipInitialSet",
            "bytevaultHost",
            "connIdleTimeout",
            "pingPeriod",
            "voipHeadsetUpdateRate",
        ]
    );

    let spwa_field = TdfField::new(
        tdf_tag(b"SPWA"),
        TdfValue::Map {
            key_type: TdfWireType::Int,
            val_type: TdfWireType::Struct,
            entries: vec![
                (
                    TdfValue::Int(300),
                    TdfValue::Struct(vec![TdfField::int(tdf_tag(b"SWID"), 300)]),
                ),
                (
                    TdfValue::Int(10),
                    TdfValue::Struct(vec![TdfField::int(tdf_tag(b"SWID"), 10)]),
                ),
                (
                    TdfValue::Int(200),
                    TdfValue::Struct(vec![TdfField::int(tdf_tag(b"SWID"), 200)]),
                ),
            ],
        },
    );
    let spwa_bytes = encode_tdf(&[spwa_field]).expect("encode SPWA");
    let spwa_decoded = decode_tdf(&spwa_bytes).expect("decode SPWA");
    let TdfValue::Map { entries, .. } = &spwa_decoded[0].value else {
        panic!("SPWA must be a map");
    };
    let ids: Vec<i64> = entries
        .iter()
        .filter_map(|(k, _)| match k {
            TdfValue::Int(v) => Some(*v),
            _ => None,
        })
        .collect();
    assert_eq!(ids, vec![10, 200, 300]);
}

#[test]
fn hnet_struct_union_list_and_reset_dedicated_server_edge_cases() {
    let hnet = TdfField::new(
        tdf_tag(b"HNET"),
        TdfValue::List {
            elem_type: TdfWireType::Struct,
            items: vec![TdfListItem::UnionStruct {
                variant: 2,
                fields: vec![
                    TdfField::structure(
                        tdf_tag(b"EXIP"),
                        vec![
                            TdfField::int(tdf_tag(b"IP  "), 0x7F00_0001),
                            TdfField::int(tdf_tag(b"MACI"), 0),
                            TdfField::int(tdf_tag(b"PORT"), 3659),
                        ],
                    ),
                    TdfField::structure(
                        tdf_tag(b"INIP"),
                        vec![
                            TdfField::int(tdf_tag(b"IP  "), 0x7F00_0001),
                            TdfField::int(tdf_tag(b"MACI"), 0),
                            TdfField::int(tdf_tag(b"PORT"), 3659),
                        ],
                    ),
                    TdfField::int(tdf_tag(b"MACI"), 12_345),
                ],
            }],
        },
    );

    let wire = encode_tdf(std::slice::from_ref(&hnet)).expect("encode HNET");
    // Tag (3B) + T_LIST (0x04) + T_STRUCT (0x03) + count (0x01) + variant (0x02).
    assert_eq!(&wire[3..7], &[0x04, 0x03, 0x01, 0x02]);
    let decoded = decode_tdf(&wire).expect("decode HNET");
    assert_eq!(decoded, vec![hnet]);

    // resetDedicatedServer REAS union (variant 1, empty VALU struct).
    let reas_reset = TdfField::union_set(
        tdf_tag(b"REAS"),
        1,
        TdfField::structure(tdf_tag(b"VALU"), Vec::new()),
    );
    let reas_bytes = encode_tdf(std::slice::from_ref(&reas_reset)).expect("encode REAS reset");
    let reas_decoded = decode_tdf(&reas_bytes).expect("decode REAS reset");
    assert_eq!(reas_decoded, vec![reas_reset]);

    // createGame REAS union (variant 0, VALU { DCTX: 0 }).
    let reas_create = TdfField::union_set(
        tdf_tag(b"REAS"),
        0,
        TdfField::structure(tdf_tag(b"VALU"), vec![TdfField::int(tdf_tag(b"DCTX"), 0)]),
    );
    let create_bytes = encode_tdf(std::slice::from_ref(&reas_create)).expect("encode REAS create");
    assert_eq!(
        decode_tdf(&create_bytes).expect("decode REAS create"),
        vec![reas_create]
    );
}

#[test]
fn fire2_standard_extended_and_streaming_buffer_roundtrip() {
    let cases = [
        (Fire2Frame::request(5, 1, 7, b"req".to_vec()), 0x00u8),
        (Fire2Frame::reply(5, 1, 7, b"rep".to_vec()), 0x10u8),
        (
            Fire2Frame::notification(0x7802, 8, 42, b"note".to_vec()),
            0x20u8,
        ),
        (
            Fire2Frame::error_reply(4, 13, 0x4001, 9, Vec::new()),
            0x30u8,
        ),
        (Fire2Frame::ping(3), 0x40u8),
        (Fire2Frame::ping_reply(3), 0x50u8),
    ];

    for (frame, expected_type_byte) in cases {
        let bytes = frame.encode().expect("encode Fire2 frame");
        assert_eq!(bytes[8], expected_type_byte);
        assert_eq!(bytes[9], 0x00);
        assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), frame.seq);
        assert_eq!(bytes.len(), FIRE2_HEADER_LEN + frame.payload.len());

        let decoded = Fire2Frame::decode_exact(&bytes).expect("decode exact Fire2 frame");
        assert_eq!(decoded, frame);
        assert_eq!(decoded.msg_type.to_wire_byte(), expected_type_byte);
    }

    // Extended 14-byte header (> 65_535 payload).
    let ext_payload = vec![0x5Au8; 70_000];
    let ext_frame = Fire2Frame::reply(2050, 21, 99, ext_payload.clone());
    let ext_bytes = ext_frame.encode().expect("encode extended Fire2");
    assert_eq!(
        ext_bytes[9] & FIRE2_OPT_EXTENDED_SIZE,
        FIRE2_OPT_EXTENDED_SIZE
    );
    assert_eq!(u16::from_be_bytes([ext_bytes[0], ext_bytes[1]]), 4_464);
    assert_eq!(u16::from_be_bytes([ext_bytes[12], ext_bytes[13]]), 1);
    assert_eq!(ext_bytes.len(), FIRE2_EXTENDED_HEADER_LEN + 70_000);

    let ext_decoded = Fire2Frame::decode_exact(&ext_bytes).expect("decode extended Fire2");
    assert_eq!(ext_decoded.component, 2050);
    assert_eq!(ext_decoded.command, 21);
    assert_eq!(ext_decoded.msg_type, Fire2MessageType::Reply);
    assert_eq!(ext_decoded.seq, 99);
    assert_eq!(ext_decoded.payload, ext_payload);

    // Streaming prefix decoding over concatenated + partial frames.
    let f1 = Fire2Frame::request(9, 7, 1, b"preauth".to_vec());
    let f2 = Fire2Frame::ping(2);
    let f3 = Fire2Frame::reply(9, 2, 3, b"pong-data".to_vec());
    let b1 = f1.encode().expect("f1");
    let b2 = f2.encode().expect("f2");
    let b3 = f3.encode().expect("f3");

    let mut stream = Vec::new();
    stream.extend_from_slice(&b1);
    stream.extend_from_slice(&b2);
    stream.extend_from_slice(&b3[..b3.len() - 3]);

    let (d1, c1) = Fire2Frame::try_decode_prefix(&stream)
        .expect("prefix 1")
        .expect("complete 1");
    assert_eq!(d1, f1);

    let (d2, c2) = Fire2Frame::try_decode_prefix(&stream[c1..])
        .expect("prefix 2")
        .expect("complete 2");
    assert_eq!(d2, f2);

    assert!(
        Fire2Frame::try_decode_prefix(&stream[c1 + c2..])
            .expect("partial frame should not error")
            .is_none()
    );

    stream.extend_from_slice(&b3[b3.len() - 3..]);
    let (d3, c3) = Fire2Frame::try_decode_prefix(&stream[c1 + c2..])
        .expect("prefix 3")
        .expect("complete 3");
    assert_eq!(d3, f3);
    assert_eq!(c1 + c2 + c3, stream.len());
}

#[test]
fn malformed_truncated_and_deterministic_fuzz_never_panics() {
    let sample = encode_tdf(&[
        TdfField::string(tdf_tag(b"HOST"), "gosredirector.ea.com"),
        TdfField::structure(
            tdf_tag(b"CONF"),
            vec![TdfField::int(tdf_tag(b"PORT"), 14_219)],
        ),
        TdfField::list_int(tdf_tag(b"CIDS"), [1, 4, 5, 9]),
    ])
    .expect("encode sample");

    for cut in 0..sample.len() {
        let _ = decode_tdf(&sample[..cut]);
    }

    let frame = Fire2Frame::reply(5, 1, 7, sample.clone())
        .encode()
        .expect("encode sample frame");
    for cut in 0..frame.len() {
        assert!(matches!(
            Fire2Frame::decode(&frame[..cut]),
            Err(ProtocolError::Fire2Frame(_))
        ));
    }

    // Trailing garbage rejected by decode_exact.
    let mut with_tail = frame;
    with_tail.push(0xAA);
    assert!(matches!(
        Fire2Frame::decode_exact(&with_tail),
        Err(ProtocolError::Fire2Frame(_))
    ));

    // Crafted malicious varint / unknown type / huge lengths / excessive nesting.
    let infinite_varint = [0x80u8; 20];
    let mut pos = 0usize;
    assert!(decode_varint(&infinite_varint, &mut pos).is_err());

    let mut huge_blob = Vec::new();
    huge_blob.extend_from_slice(&tdf_tag(b"BLOB").as_bytes());
    huge_blob.push(TdfWireType::Blob as u8);
    encode_varint(0x7FFF_FFFF, &mut huge_blob);
    assert!(decode_tdf(&huge_blob).is_err());

    let mut huge_list = Vec::new();
    huge_list.extend_from_slice(&tdf_tag(b"LIST").as_bytes());
    huge_list.push(TdfWireType::List as u8);
    huge_list.push(TdfWireType::Int as u8);
    encode_varint(0x7FFF_FFFF, &mut huge_list);
    assert!(decode_tdf(&huge_list).is_err());

    let mut unknown_type = Vec::new();
    unknown_type.extend_from_slice(&tdf_tag(b"BAD ").as_bytes());
    unknown_type.push(0xFE);
    assert!(decode_tdf(&unknown_type).is_err());

    // 64-level nested struct exceeds MAX_TDF_NESTING_DEPTH.
    let mut deep = Vec::new();
    for _ in 0..64 {
        deep.extend_from_slice(&tdf_tag(b"NEXT").as_bytes());
        deep.push(TdfWireType::Struct as u8);
    }
    deep.resize(deep.len() + 64, 0x00);
    assert!(decode_tdf(&deep).is_err());

    // Extended Fire2 header claiming payload > MAX_FIRE2_PAYLOAD_LEN.
    let oversize_len = u32::try_from(MAX_FIRE2_PAYLOAD_LEN + 1).expect("fits u32");
    let lo = u16::try_from(oversize_len & 0xFFFF).expect("lo");
    let hi = u16::try_from(oversize_len >> 16).expect("hi");
    let mut bad_hdr = Vec::with_capacity(FIRE2_EXTENDED_HEADER_LEN);
    bad_hdr.extend_from_slice(&lo.to_be_bytes());
    bad_hdr.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0x10, FIRE2_OPT_EXTENDED_SIZE, 0, 1]);
    bad_hdr.extend_from_slice(&hi.to_be_bytes());
    assert!(matches!(
        Fire2Frame::try_decode_prefix(&bad_hdr),
        Err(ProtocolError::Fire2Frame(_))
    ));

    // Deterministic xorshift64 fuzz loop (2,000 arbitrary buffers).
    let mut rng = Xorshift64::new(0xC0FF_EE42_BEEF_1337);
    let mut buf = [0u8; 128];
    for iter in 0..2_000usize {
        let len = iter % (buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);
        let _ = decode_tdf(&buf[..len]);
        let _ = Fire2Frame::decode(&buf[..len]);
    }
}
