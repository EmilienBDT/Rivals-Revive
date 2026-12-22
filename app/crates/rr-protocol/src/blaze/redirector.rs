//! `Redirector` component (`5`) — `getServerInstance` (`5/1`).

use std::net::Ipv4Addr;

use super::common::ipv4_to_i64;
use super::constants::{
    CMD_REDIRECTOR_GET_SERVER_INSTANCE, COMP_REDIRECTOR, DEFAULT_BLAZE_HOST, DEFAULT_BLAZE_PORT,
};
use crate::ProtocolError;
use crate::fire2::Fire2Frame;
use crate::tdf::{TdfField, TdfWireType, encode_tdf, tdf_tag};

/// Configuration for `Redirector.getServerInstance` (`5/1`) replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectorConfig {
    /// Hostname matching the `OTG3` leaf certificate CN (never return a raw IP).
    pub blaze_host: String,
    /// IPv4 address placed in `ADDR.VALU.IP` and `XDNS`.
    pub blaze_ip: Ipv4Addr,
    /// Target `Blaze` TCP/`TLS` port.
    pub blaze_port: u16,
    /// Whether the target `Blaze` endpoint expects `TLS` (`SECU`).
    pub secure: bool,
}

impl Default for RedirectorConfig {
    fn default() -> Self {
        Self {
            blaze_host: DEFAULT_BLAZE_HOST.to_owned(),
            blaze_ip: Ipv4Addr::LOCALHOST,
            blaze_port: DEFAULT_BLAZE_PORT,
            secure: true,
        }
    }
}

/// Builds a `Redirector.getServerInstance` (`5/1`) reply in strict ascending tag order
/// (`ADDR < AMAP < CERT < MSGS < NMAP < SECU < XDNS`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_get_server_instance_reply(
    seq: u16,
    config: &RedirectorConfig,
) -> Result<Fire2Frame, ProtocolError> {
    let ip_int = ipv4_to_i64(config.blaze_ip);
    let addr_struct = TdfField::structure(
        tdf_tag(b"VALU"),
        vec![
            TdfField::string(tdf_tag(b"HOST"), &config.blaze_host),
            TdfField::int(tdf_tag(b"IP  "), ip_int),
            TdfField::int(tdf_tag(b"PORT"), i64::from(config.blaze_port)),
        ],
    );
    let fields = vec![
        TdfField::union_set(tdf_tag(b"ADDR"), 0, addr_struct),
        TdfField::empty_list(tdf_tag(b"AMAP"), TdfWireType::Struct),
        TdfField::empty_list(tdf_tag(b"CERT"), TdfWireType::Struct),
        TdfField::empty_list(tdf_tag(b"MSGS"), TdfWireType::String),
        TdfField::empty_list(tdf_tag(b"NMAP"), TdfWireType::Struct),
        TdfField::int(tdf_tag(b"SECU"), i64::from(config.secure)),
        TdfField::int(tdf_tag(b"XDNS"), ip_int),
    ];
    let payload = encode_tdf(&fields)?;
    Ok(Fire2Frame::reply(
        COMP_REDIRECTOR,
        CMD_REDIRECTOR_GET_SERVER_INSTANCE,
        seq,
        payload,
    ))
}
