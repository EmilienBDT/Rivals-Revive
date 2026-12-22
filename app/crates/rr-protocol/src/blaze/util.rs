//! `Util` component (`9`) — `preAuth`, `postAuth`, `ping`, client config,
//! user settings, telemetry, and profanity filter passthrough.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::common::f_qos_settings;
use super::constants::{
    CMD_UTIL_FETCH_CLIENT_CONFIG, CMD_UTIL_FILTER_FOR_PROFANITY, CMD_UTIL_GET_TELEMETRY_SERVER,
    CMD_UTIL_PING, CMD_UTIL_POST_AUTH, CMD_UTIL_PRE_AUTH, CMD_UTIL_USER_SETTINGS_LOAD,
    CMD_UTIL_USER_SETTINGS_LOAD_ALL, COMP_UTIL, DEFAULT_ACCOUNT_LOCALE, DEFAULT_BLAZE_VERSION,
    DEFAULT_COMPONENT_IDS, DEFAULT_SERVICE_NAME,
};
use crate::ProtocolError;
use crate::fire2::Fire2Frame;
use crate::tdf::{
    TdfField, TdfListItem, TdfValue, TdfWireType, decode_tdf, encode_tdf, find_field, tdf_tag,
};

/// Configuration for `Util.preAuth` (`9/7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreAuthConfig {
    /// Service name (`INST`, default `"nfs-rivals-pc"`).
    pub service: String,
    /// Hosted `Blaze` component IDs (`CIDS`).
    pub component_ids: Vec<i64>,
    /// `ByteVault` hostname written into `CONF`.
    pub blaze_host: String,
    /// `ByteVault` port written into `CONF`.
    pub blaze_port: u16,
    /// Client-facing `QoS` host (`"127.0.0.1"` for local client, reachable host for remote peers).
    pub qos_host: String,
    /// `QoS` port (`17502`).
    pub qos_port: u16,
    /// `QoS` site alias (default `"ams"`).
    pub qos_alias: String,
    /// Whether to include `bytevault*` keys inside `CONF`.
    pub include_bytevault: bool,
    /// Additional client configuration overrides.
    pub extra_config: BTreeMap<String, String>,
}

impl PreAuthConfig {
    /// Builds a `PreAuthConfig` choosing the appropriate `QoS` host for local vs remote clients.
    #[must_use]
    pub fn for_client(
        client_ip: Ipv4Addr,
        remote_qos_host: &str,
        blaze_host: &str,
        blaze_port: u16,
        qos_port: u16,
    ) -> Self {
        let qos_host = if client_ip.is_loopback() {
            "127.0.0.1".to_owned()
        } else {
            remote_qos_host.to_owned()
        };
        Self {
            service: DEFAULT_SERVICE_NAME.to_owned(),
            component_ids: DEFAULT_COMPONENT_IDS.to_vec(),
            blaze_host: blaze_host.to_owned(),
            blaze_port,
            qos_host,
            qos_port,
            qos_alias: "ams".to_owned(),
            include_bytevault: true,
            extra_config: BTreeMap::new(),
        }
    }
}

/// Returns the default client config map with mandatory time units (`"90s"`, `"30s"`, `"15s"`).
///
/// Bare numbers without units cause `NFS14.exe`'s `TimeValue` parser to return `0 ms`,
/// disconnecting immediately with error `0x800e0000`.
#[must_use]
pub fn default_client_config(
    blaze_host: &str,
    blaze_port: u16,
    include_bytevault: bool,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("associationListSkipInitialSet".to_owned(), "1".to_owned());
    map.insert("connIdleTimeout".to_owned(), "90s".to_owned());
    map.insert("defaultRequestTimeout".to_owned(), "30s".to_owned());
    map.insert("pingPeriod".to_owned(), "15s".to_owned());
    map.insert("voipHeadsetUpdateRate".to_owned(), "500".to_owned());
    if include_bytevault {
        map.insert("bytevaultHostname".to_owned(), blaze_host.to_owned());
        map.insert("bytevaultPort".to_owned(), blaze_port.to_string());
        map.insert("bytevaultSecure".to_owned(), "true".to_owned());
    }
    map
}

fn string_map_field(tag: crate::tdf::TdfTag, map: &BTreeMap<String, String>) -> TdfField {
    let entries = map
        .iter()
        .map(|(k, v)| (TdfValue::String(k.clone()), TdfValue::String(v.clone())))
        .collect();
    TdfField::new(
        tag,
        TdfValue::Map {
            key_type: TdfWireType::String,
            val_type: TdfWireType::String,
            entries,
        },
    )
}

/// Builds a `Util.preAuth` (`9/7`) reply with sorted `CONF` keys and client-aware `QOSS`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_pre_auth_reply(seq: u16, config: &PreAuthConfig) -> Result<Fire2Frame, ProtocolError> {
    let mut client_cfg = default_client_config(
        &config.blaze_host,
        config.blaze_port,
        config.include_bytevault,
    );
    for (k, v) in &config.extra_config {
        client_cfg.insert(k.clone(), v.clone());
    }

    let conf = TdfField::structure(
        tdf_tag(b"CONF"),
        vec![string_map_field(tdf_tag(b"CONF"), &client_cfg)],
    );
    let qoss = f_qos_settings(
        tdf_tag(b"QOSS"),
        &config.qos_alias,
        &config.qos_host,
        config.qos_port,
        0,
        5_000_000,
    );
    let fields = vec![
        TdfField::string(tdf_tag(b"ASRC"), "205604"),
        TdfField::list_int(tdf_tag(b"CIDS"), config.component_ids.iter().copied()),
        conf,
        TdfField::string(tdf_tag(b"ESRC"), "205604"),
        TdfField::string(tdf_tag(b"INST"), &config.service),
        TdfField::string(tdf_tag(b"NASP"), "cem_ea_id"),
        TdfField::string(tdf_tag(b"PILD"), ""),
        TdfField::string(tdf_tag(b"PLAT"), "pc"),
        qoss,
        TdfField::string(tdf_tag(b"RSRC"), "205604"),
        TdfField::string(tdf_tag(b"SVER"), DEFAULT_BLAZE_VERSION),
    ];
    let payload = encode_tdf(&fields)?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_PRE_AUTH,
        seq,
        payload,
    ))
}

fn telemetry_fields(ip: &str, port: u16) -> Vec<TdfField> {
    vec![
        TdfField::string(tdf_tag(b"ADRS"), ip),
        TdfField::int(tdf_tag(b"ANON"), 0),
        TdfField::string(tdf_tag(b"DISA"), ""),
        TdfField::string(tdf_tag(b"FILT"), ""),
        TdfField::int(tdf_tag(b"LOC "), DEFAULT_ACCOUNT_LOCALE),
        TdfField::string(tdf_tag(b"NOOK"), "US,CA,MX"),
        TdfField::int(tdf_tag(b"PORT"), i64::from(port)),
        TdfField::int(tdf_tag(b"SDLY"), 15_000),
        TdfField::string(tdf_tag(b"SESS"), "telemetry_session"),
        TdfField::string(tdf_tag(b"SKEY"), "telemetry_key"),
        TdfField::int(tdf_tag(b"SPCT"), 0),
        TdfField::string(tdf_tag(b"STIM"), "Default"),
    ]
}

/// Builds a `Util.postAuth` (`9/8`) reply (`PSS < TELE < TICK < UROP`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_post_auth_reply(
    seq: u16,
    user_id: i64,
    telemetry_ip: &str,
) -> Result<Fire2Frame, ProtocolError> {
    let pss = TdfField::structure(
        tdf_tag(b"PSS "),
        vec![
            TdfField::string(tdf_tag(b"ADRS"), telemetry_ip),
            TdfField::blob(tdf_tag(b"CSIG"), Vec::new()),
            TdfField::string(tdf_tag(b"PJID"), "123071"),
            TdfField::int(tdf_tag(b"PORT"), 8443),
            TdfField::int(tdf_tag(b"RPRT"), 9),
            TdfField::int(tdf_tag(b"TIID"), 0),
        ],
    );
    let tele = TdfField::structure(tdf_tag(b"TELE"), telemetry_fields(telemetry_ip, 9988));
    let tick = TdfField::structure(
        tdf_tag(b"TICK"),
        vec![
            TdfField::string(tdf_tag(b"ADRS"), telemetry_ip),
            TdfField::int(tdf_tag(b"PORT"), 8999),
            TdfField::string(tdf_tag(b"SKEY"), format!("{user_id}_tick")),
        ],
    );
    let urop = TdfField::structure(
        tdf_tag(b"UROP"),
        vec![
            TdfField::int(tdf_tag(b"TMOP"), 1),
            TdfField::int(tdf_tag(b"UID "), user_id),
        ],
    );
    let payload = encode_tdf(&[pss, tele, tick, urop])?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_POST_AUTH,
        seq,
        payload,
    ))
}

/// Builds a `Util.ping` (`9/2`) reply carrying server Unix timestamp (`STIM`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_ping_reply(seq: u16, server_time_secs: i64) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[TdfField::int(tdf_tag(b"STIM"), server_time_secs)])?;
    Ok(Fire2Frame::reply(COMP_UTIL, CMD_UTIL_PING, seq, payload))
}

/// Builds a `Util.fetchClientConfig` (`9/1`) reply.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_fetch_client_config_reply(
    seq: u16,
    config: &BTreeMap<String, String>,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[string_map_field(tdf_tag(b"CONF"), config)])?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_FETCH_CLIENT_CONFIG,
        seq,
        payload,
    ))
}

/// Builds a `Util.getTelemetryServer` (`9/5`) reply.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_telemetry_server_reply(
    seq: u16,
    ip: &str,
    port: u16,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&telemetry_fields(ip, port))?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_GET_TELEMETRY_SERVER,
        seq,
        payload,
    ))
}

/// Parses the requested `KEY` from `Util.userSettingsLoad` (`9/10`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_user_settings_load_request(payload: &[u8]) -> Result<String, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(match find_field(&fields, tdf_tag(b"KEY ")) {
        Some(TdfValue::String(s)) => s.clone(),
        _ => String::new(),
    })
}

/// Builds a `Util.userSettingsLoad` (`9/10`) reply (`DATA < KEY`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_user_settings_load_reply(
    seq: u16,
    key: &str,
    data: &str,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::string(tdf_tag(b"DATA"), data),
        TdfField::string(tdf_tag(b"KEY "), key),
    ])?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_USER_SETTINGS_LOAD,
        seq,
        payload,
    ))
}

/// Builds a `Util.userSettingsLoadAll` (`9/12`) reply (`SMAP`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_user_settings_load_all_reply(
    seq: u16,
    settings: &BTreeMap<String, String>,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[string_map_field(tdf_tag(b"SMAP"), settings)])?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_USER_SETTINGS_LOAD_ALL,
        seq,
        payload,
    ))
}

/// Parses `TLST` texts from `Util.filterForProfanity` (`9/20`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_filter_profanity_request(payload: &[u8]) -> Result<Vec<String>, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"TLST")) else {
        return Ok(Vec::new());
    };
    let mut texts = Vec::with_capacity(items.len());
    for item in items {
        if let TdfListItem::Value(TdfValue::Struct(row)) = item
            && let Some(TdfValue::String(text)) = find_field(row, tdf_tag(b"UTXT"))
        {
            texts.push(text.clone());
        }
    }
    Ok(texts)
}

/// Builds a `Util.filterForProfanity` (`9/20`) passthrough reply marking each text `PASSED (0)`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_filter_profanity_reply(
    seq: u16,
    texts: &[String],
) -> Result<Fire2Frame, ProtocolError> {
    let rows = texts
        .iter()
        .map(|text| {
            vec![
                TdfField::int(tdf_tag(b"DIRT"), 0),
                TdfField::string(tdf_tag(b"UTXT"), text),
            ]
        })
        .collect();
    let payload = encode_tdf(&[TdfField::list_struct(tdf_tag(b"TLST"), rows)])?;
    Ok(Fire2Frame::reply(
        COMP_UTIL,
        CMD_UTIL_FILTER_FOR_PROFANITY,
        seq,
        payload,
    ))
}
