//! `Authentication` component (`1`) — `originLogin` (`1/152`) and `getAuthToken` (`1/36`).

use std::fmt;

use super::common::session_key_for_uid;
use super::constants::{CMD_AUTH_GET_AUTH_TOKEN, CMD_AUTH_ORIGIN_LOGIN, COMP_AUTHENTICATION};
use crate::ProtocolError;
use crate::fire2::Fire2Frame;
use crate::tdf::{TdfField, TdfValue, decode_tdf, encode_tdf, find_field, tdf_tag};

/// Parsed `Authentication.originLogin` (`1/152`) request with `Debug` secret redaction.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginRequest {
    /// EA Origin authentication token supplied by the game client (never printed in `Debug`).
    pub auth_token: Option<String>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token_repr = if self.auth_token.is_some() {
            Some("[REDACTED]")
        } else {
            None
        };
        f.debug_struct("LoginRequest")
            .field("auth_token", &token_repr)
            .finish()
    }
}

/// Parses an `Authentication.originLogin` (`1/152`) request payload.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_login_request(payload: &[u8]) -> Result<LoginRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let auth_token = match find_field(&fields, tdf_tag(b"AUTH")) {
        Some(TdfValue::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    Ok(LoginRequest { auth_token })
}

/// Builds an `Authentication.originLogin` (`1/152`) `FullLoginResponse`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_login_reply(
    seq: u16,
    user_id: i64,
    persona: &str,
    email: &str,
    now_secs: i64,
) -> Result<Fire2Frame, ProtocolError> {
    let pdtl = TdfField::structure(
        tdf_tag(b"PDTL"),
        vec![
            TdfField::string(tdf_tag(b"DSNM"), persona),
            TdfField::int(tdf_tag(b"LAST"), now_secs),
            TdfField::int(tdf_tag(b"PID "), user_id),
            TdfField::int(tdf_tag(b"PLAT"), 4), // pc
            TdfField::int(tdf_tag(b"STAS"), 2), // ACTIVE
            TdfField::int(tdf_tag(b"XREF"), 0),
        ],
    );
    let sess = TdfField::structure(
        tdf_tag(b"SESS"),
        vec![
            TdfField::int(tdf_tag(b"BUID"), user_id),
            TdfField::int(tdf_tag(b"FRST"), 0),
            TdfField::string(tdf_tag(b"KEY "), session_key_for_uid(user_id)),
            TdfField::int(tdf_tag(b"LLOG"), now_secs),
            TdfField::string(tdf_tag(b"MAIL"), email),
            pdtl,
            TdfField::int(tdf_tag(b"UID "), user_id),
        ],
    );
    let fields = vec![
        TdfField::int(tdf_tag(b"AGUP"), 0),
        TdfField::int(tdf_tag(b"ANON"), 0),
        TdfField::int(tdf_tag(b"NTOS"), 0),
        TdfField::string(tdf_tag(b"PCTK"), ""),
        sess,
        TdfField::int(tdf_tag(b"SPAM"), 1),
        TdfField::int(tdf_tag(b"UNDR"), 0),
    ];
    let payload = encode_tdf(&fields)?;
    Ok(Fire2Frame::reply(
        COMP_AUTHENTICATION,
        CMD_AUTH_ORIGIN_LOGIN,
        seq,
        payload,
    ))
}

/// Builds an `Authentication.getAuthToken` (`1/36`) reply used by `ByteVault` requests.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_get_auth_token_reply(seq: u16, token: &str) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[TdfField::string(tdf_tag(b"AUTH"), token)])?;
    Ok(Fire2Frame::reply(
        COMP_AUTHENTICATION,
        CMD_AUTH_GET_AUTH_TOKEN,
        seq,
        payload,
    ))
}
