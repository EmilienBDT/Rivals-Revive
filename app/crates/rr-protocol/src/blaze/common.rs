//! Shared `Blaze` `TDF` builders for network addresses, user identification,
//! extended session data, and `QoS` site settings.

use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use super::constants::{DEFAULT_ACCOUNT_LOCALE, DEFAULT_GAME_UDP_PORT, DEFAULT_SESSION_BPS};
use crate::tdf::{TdfField, TdfListItem, TdfTag, TdfValue, TdfWireType, find_field, tdf_tag};

/// `NetworkAddress` union discriminant for `IpPairAddress`.
pub const NETADDR_IP_PAIR: u8 = 2;

/// Paired external/internal IPv4 endpoints (`IpPairAddress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPairAddr {
    /// External IPv4 address.
    pub external_ip: Ipv4Addr,
    /// External UDP port.
    pub external_port: u16,
    /// Internal IPv4 address.
    pub internal_ip: Ipv4Addr,
    /// Internal UDP port.
    pub internal_port: u16,
    /// Hardware / machine identifier reported by `DirtySDK`.
    pub mac_id: i64,
}

impl Default for IpPairAddr {
    fn default() -> Self {
        Self::loopback(DEFAULT_GAME_UDP_PORT)
    }
}

impl IpPairAddr {
    /// Builds a loopback address pair (`127.0.0.1:port`).
    #[must_use]
    pub const fn loopback(port: u16) -> Self {
        Self::single(Ipv4Addr::LOCALHOST, port)
    }

    /// Builds an address pair where external and internal endpoints match.
    #[must_use]
    pub const fn single(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            external_ip: ip,
            external_port: port,
            internal_ip: ip,
            internal_port: port,
            mac_id: 0,
        }
    }

    /// Returns `true` when the external IPv4 is non-zero (`!= 0.0.0.0`).
    #[must_use]
    pub const fn has_external_ip(&self) -> bool {
        !self.external_ip.is_unspecified()
    }

    /// Encodes the `IpPairAddress` struct fields in ascending tag order (`EXIP < INIP < MACI`).
    #[must_use]
    pub fn to_ip_pair_fields(&self) -> Vec<TdfField> {
        vec![
            TdfField::structure(
                tdf_tag(b"EXIP"),
                vec![
                    TdfField::int(tdf_tag(b"IP  "), ipv4_to_i64(self.external_ip)),
                    TdfField::int(tdf_tag(b"MACI"), 0),
                    TdfField::int(tdf_tag(b"PORT"), i64::from(self.external_port)),
                ],
            ),
            TdfField::structure(
                tdf_tag(b"INIP"),
                vec![
                    TdfField::int(tdf_tag(b"IP  "), ipv4_to_i64(self.internal_ip)),
                    TdfField::int(tdf_tag(b"MACI"), 0),
                    TdfField::int(tdf_tag(b"PORT"), i64::from(self.internal_port)),
                ],
            ),
            TdfField::int(tdf_tag(b"MACI"), self.mac_id),
        ]
    }

    /// Encodes this address pair as a tagged `NetworkAddress` union (`variant = 2`).
    #[must_use]
    pub fn to_union_field(&self, tag: TdfTag) -> TdfField {
        TdfField::union_set(
            tag,
            NETADDR_IP_PAIR,
            TdfField::structure(tdf_tag(b"VALU"), self.to_ip_pair_fields()),
        )
    }

    /// Encodes this address pair as a single-element `HNET` struct-union list.
    #[must_use]
    pub fn to_hnet_list_field(&self, tag: TdfTag) -> TdfField {
        TdfField::new(
            tag,
            TdfValue::List {
                elem_type: TdfWireType::Struct,
                items: vec![TdfListItem::UnionStruct {
                    variant: NETADDR_IP_PAIR,
                    fields: self.to_ip_pair_fields(),
                }],
            },
        )
    }

    /// Extracts an [`IpPairAddr`] from a decoded `ADDR` or `PNET` `NetworkAddress` union.
    #[must_use]
    pub fn from_union_value(value: &TdfValue) -> Option<Self> {
        let TdfValue::Union {
            active: NETADDR_IP_PAIR,
            member: Some(member),
        } = value
        else {
            return None;
        };
        let TdfValue::Struct(fields) = &member.value else {
            return None;
        };
        let (external_ip, external_port) = extract_ip_port(fields, tdf_tag(b"EXIP"))?;
        let (internal_ip, internal_port) =
            extract_ip_port(fields, tdf_tag(b"INIP")).unwrap_or((external_ip, external_port));
        let mac_id = match find_field(fields, tdf_tag(b"MACI")) {
            Some(TdfValue::Int(v)) => *v,
            _ => 0,
        };
        Some(Self {
            external_ip,
            external_port,
            internal_ip,
            internal_port,
            mac_id,
        })
    }
}

fn extract_ip_port(fields: &[TdfField], tag: TdfTag) -> Option<(Ipv4Addr, u16)> {
    let Some(TdfValue::Struct(inner)) = find_field(fields, tag) else {
        return None;
    };
    let ip_val = match find_field(inner, tdf_tag(b"IP  ")) {
        Some(TdfValue::Int(v)) => *v,
        _ => return None,
    };
    let port_val = match find_field(inner, tdf_tag(b"PORT")) {
        Some(TdfValue::Int(v)) => u16::try_from(*v).unwrap_or(0),
        _ => 0,
    };
    Some((i64_to_ipv4(ip_val)?, port_val))
}

/// Converts an IPv4 address into a big-endian unsigned integer stored in `i64`.
#[must_use]
pub const fn ipv4_to_i64(ip: Ipv4Addr) -> i64 {
    u32::from_be_bytes(ip.octets()) as i64
}

/// Converts a big-endian integer encoded in `TDF` back into an [`Ipv4Addr`].
#[must_use]
pub fn i64_to_ipv4(value: i64) -> Option<Ipv4Addr> {
    let raw = u32::try_from(value).ok()?;
    Some(Ipv4Addr::from(raw.to_be_bytes()))
}

/// Builds a `UserIdentification` struct (`AID < ALOC < EXID < ID < NAME < ORIG < PIDI`).
#[must_use]
pub fn f_user_identification(tag: TdfTag, user_id: i64, persona: &str) -> TdfField {
    TdfField::structure(
        tag,
        vec![
            TdfField::int(tdf_tag(b"AID "), user_id),
            TdfField::int(tdf_tag(b"ALOC"), DEFAULT_ACCOUNT_LOCALE),
            TdfField::int(tdf_tag(b"EXID"), 0),
            TdfField::int(tdf_tag(b"ID  "), user_id),
            TdfField::string(tdf_tag(b"NAME"), persona),
            TdfField::int(tdf_tag(b"ORIG"), user_id),
            TdfField::int(tdf_tag(b"PIDI"), 0),
        ],
    )
}

/// Builds a `UserSessionExtendedData` struct in ascending tag order.
#[must_use]
pub fn f_extended_data(
    tag: TdfTag,
    addr: IpPairAddr,
    ping_site: &str,
    country: &str,
    latencies: &[i64],
) -> TdfField {
    TdfField::structure(
        tag,
        vec![
            addr.to_union_field(tdf_tag(b"ADDR")),
            TdfField::string(tdf_tag(b"BPS "), ping_site),
            TdfField::string(tdf_tag(b"CTY "), country),
            TdfField::empty_map(tdf_tag(b"DMAP"), TdfWireType::Int, TdfWireType::Int),
            TdfField::int(tdf_tag(b"HWFG"), 0),
            TdfField::list_int(tdf_tag(b"PSLM"), latencies.iter().copied()),
            TdfField::structure(
                tdf_tag(b"QDAT"),
                vec![
                    TdfField::int(tdf_tag(b"DBPS"), DEFAULT_SESSION_BPS),
                    TdfField::int(tdf_tag(b"NATT"), 0),
                    TdfField::int(tdf_tag(b"UBPS"), DEFAULT_SESSION_BPS),
                ],
            ),
            TdfField::int(tdf_tag(b"UATT"), 0),
            TdfField::empty_list(tdf_tag(b"ULST"), TdfWireType::ObjectId),
        ],
    )
}

fn qos_ping_site_fields(alias: &str, host: &str, port: u16) -> Vec<TdfField> {
    vec![
        TdfField::string(tdf_tag(b"PSA "), host),
        TdfField::int(tdf_tag(b"PSP "), i64::from(port)),
        TdfField::string(tdf_tag(b"SNA "), alias),
    ]
}

/// Builds a `QosConfigInfo` struct (`BWPS < LNP < LTPS < SVID < TIME`).
#[must_use]
pub fn f_qos_settings(
    tag: TdfTag,
    alias: &str,
    host: &str,
    port: u16,
    service_id: i64,
    timeout_us: i64,
) -> TdfField {
    let site = qos_ping_site_fields(alias, host, port);
    TdfField::structure(
        tag,
        vec![
            TdfField::structure(tdf_tag(b"BWPS"), site.clone()),
            TdfField::int(tdf_tag(b"LNP "), 1),
            TdfField::new(
                tdf_tag(b"LTPS"),
                TdfValue::Map {
                    key_type: TdfWireType::String,
                    val_type: TdfWireType::Struct,
                    entries: vec![(TdfValue::String(alias.to_owned()), TdfValue::Struct(site))],
                },
            ),
            TdfField::int(tdf_tag(b"SVID"), service_id),
            TdfField::int(tdf_tag(b"TIME"), timeout_us),
        ],
    )
}

/// Formats the canonical session key issued on login (`"1_<uid>_sess"`).
#[must_use]
pub fn session_key_for_uid(uid: i64) -> String {
    format!("1_{uid}_sess")
}

/// Strictly parses a session key of the form `"1_<positive_digits>_sess"`.
#[must_use]
pub fn parse_session_key(key: &str) -> Option<i64> {
    let middle = key.strip_prefix("1_")?.strip_suffix("_sess")?;
    if middle.is_empty() || !middle.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let uid: i64 = middle.parse().ok()?;
    (uid > 0).then_some(uid)
}

/// Returns the current Unix epoch timestamp in seconds.
#[must_use]
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
