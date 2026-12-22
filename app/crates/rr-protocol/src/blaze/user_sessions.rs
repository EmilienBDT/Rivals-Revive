//! `UserSessions` component (`0x7802`) — `updateNetworkInfo`, `lookupUsers`,
//! `resumeSession`, and login/resume notification triad (`2 -> 1 -> 8`).

use super::common::{IpPairAddr, f_extended_data, f_user_identification, session_key_for_uid};
use super::constants::{
    CMD_USER_SESSIONS_LOOKUP_USERS, CMD_USER_SESSIONS_RESUME_SESSION, COMP_USER_SESSIONS,
    DEFAULT_ACCOUNT_LOCALE, NOTIFY_USER_ADDED, NOTIFY_USER_AUTHENTICATED,
    NOTIFY_USER_SESSION_EXTENDED_DATA_UPDATE, RESUME_REFUSED_ERROR, USER_DATA_FLAGS_ONLINE,
};
use crate::ProtocolError;
use crate::fire2::Fire2Frame;
use crate::tdf::{TdfField, TdfListItem, TdfValue, decode_tdf, encode_tdf, find_field, tdf_tag};

/// Resolved user entry returned by `UserSessions.lookupUsers` (`0x7802/0x0D`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupUserRecord {
    /// `Blaze` ID echoed back (matches the ID requested by the game, including aliases).
    pub blaze_id: i64,
    /// Display persona name shown above cars in `AllDrive`.
    pub persona: String,
    /// Known network address pair of the player.
    pub addr: IpPairAddr,
}

/// Parses `UserSessions.updateNetworkInfo` (`0x7802/0x14`), ignoring pre-QoS `0.0.0.0`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_update_network_info_request(
    payload: &[u8],
) -> Result<Option<IpPairAddr>, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let Some(addr_val) = find_field(&fields, tdf_tag(b"ADDR")) else {
        return Ok(None);
    };
    let Some(addr) = IpPairAddr::from_union_value(addr_val) else {
        return Ok(None);
    };
    Ok(addr.has_external_ip().then_some(addr))
}

/// Parses requested non-zero `Blaze` IDs from `UserSessions.lookupUsers` (`0x7802/0x0D`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_lookup_users_request(payload: &[u8]) -> Result<Vec<i64>, ProtocolError> {
    let fields = decode_tdf(payload)?;
    let Some(TdfValue::List { items, .. }) = find_field(&fields, tdf_tag(b"ULST")) else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        if let TdfListItem::Value(TdfValue::Struct(ident)) = item
            && let Some(TdfValue::Int(id)) = find_field(ident, tdf_tag(b"ID  "))
            && *id > 0
        {
            ids.push(*id);
        }
    }
    Ok(ids)
}

/// Builds a `UserSessions.lookupUsers` (`0x7802/0x0D`) reply (`UserDataResponse`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_lookup_users_reply(
    seq: u16,
    users: &[LookupUserRecord],
) -> Result<Fire2Frame, ProtocolError> {
    let rows = users
        .iter()
        .map(|user| {
            vec![
                f_extended_data(tdf_tag(b"EDAT"), user.addr, "ams", "US", &[10]),
                TdfField::int(tdf_tag(b"FLGS"), USER_DATA_FLAGS_ONLINE),
                f_user_identification(tdf_tag(b"USER"), user.blaze_id, &user.persona),
            ]
        })
        .collect();
    let payload = encode_tdf(&[TdfField::list_struct(tdf_tag(b"ULST"), rows)])?;
    Ok(Fire2Frame::reply(
        COMP_USER_SESSIONS,
        CMD_USER_SESSIONS_LOOKUP_USERS,
        seq,
        payload,
    ))
}

/// Parses `SKEY` from `UserSessions.resumeSession` (`0x7802/0x23`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_resume_session_request(payload: &[u8]) -> Result<String, ProtocolError> {
    let fields = decode_tdf(payload)?;
    Ok(match find_field(&fields, tdf_tag(b"SKEY")) {
        Some(TdfValue::String(s)) => s.clone(),
        _ => String::new(),
    })
}

/// Builds a successful empty reply for `UserSessions.resumeSession` (`0x7802/0x23`).
#[must_use]
pub const fn build_resume_session_ok_reply(seq: u16) -> Fire2Frame {
    Fire2Frame::reply(
        COMP_USER_SESSIONS,
        CMD_USER_SESSIONS_RESUME_SESSION,
        seq,
        Vec::new(),
    )
}

/// Builds a refusal error reply for `UserSessions.resumeSession` (`0x7802/0x23`),
/// forcing the game client to perform a clean login.
#[must_use]
pub const fn build_resume_session_refused_reply(seq: u16) -> Fire2Frame {
    Fire2Frame::error_reply(
        COMP_USER_SESSIONS,
        CMD_USER_SESSIONS_RESUME_SESSION,
        RESUME_REFUSED_ERROR,
        seq,
        Vec::new(),
    )
}

/// Builds `UserSessions` notification `UserAdded` (`0x7802/2`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_user_added(
    seq: u16,
    user_id: i64,
    persona: &str,
    addr: IpPairAddr,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        f_extended_data(tdf_tag(b"DATA"), addr, "ams", "US", &[10]),
        f_user_identification(tdf_tag(b"USER"), user_id, persona),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_USER_SESSIONS,
        NOTIFY_USER_ADDED,
        seq,
        payload,
    ))
}

/// Builds `UserSessions` notification `UserSessionExtendedDataUpdate` (`0x7802/1`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_extended_data_update(
    seq: u16,
    user_id: i64,
    addr: IpPairAddr,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        f_extended_data(tdf_tag(b"DATA"), addr, "ams", "US", &[10]),
        TdfField::int(tdf_tag(b"SUBS"), 1),
        TdfField::int(tdf_tag(b"USID"), user_id),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_USER_SESSIONS,
        NOTIFY_USER_SESSION_EXTENDED_DATA_UPDATE,
        seq,
        payload,
    ))
}

/// Builds `UserSessions` notification `UserAuthenticated` (`0x7802/8`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_notify_user_authenticated(
    seq: u16,
    user_id: i64,
    persona: &str,
    email: &str,
    now_secs: i64,
) -> Result<Fire2Frame, ProtocolError> {
    let payload = encode_tdf(&[
        TdfField::int(tdf_tag(b"ALOC"), DEFAULT_ACCOUNT_LOCALE),
        TdfField::int(tdf_tag(b"BUID"), user_id),
        TdfField::obj_id(tdf_tag(b"CGID"), i64::from(COMP_USER_SESSIONS), 2, user_id),
        TdfField::string(tdf_tag(b"DSNM"), persona),
        TdfField::int(tdf_tag(b"FRST"), 0),
        TdfField::string(tdf_tag(b"KEY "), session_key_for_uid(user_id)),
        TdfField::int(tdf_tag(b"LAST"), now_secs),
        TdfField::int(tdf_tag(b"LLOG"), now_secs),
        TdfField::string(tdf_tag(b"MAIL"), email),
        TdfField::int(tdf_tag(b"PID "), user_id),
        TdfField::int(tdf_tag(b"PLAT"), 4),
        TdfField::int(tdf_tag(b"UID "), user_id),
        TdfField::int(tdf_tag(b"USTP"), 0),
        TdfField::int(tdf_tag(b"XREF"), 0),
    ])?;
    Ok(Fire2Frame::notification(
        COMP_USER_SESSIONS,
        NOTIFY_USER_AUTHENTICATED,
        seq,
        payload,
    ))
}

/// Builds the mandatory post-login / post-resume `UserSessions` notification triad
/// in exact order: `UserAdded (2)` -> `ExtendedDataUpdate (1)` -> `UserAuthenticated (8)`.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_login_notification_triad(
    user_id: i64,
    persona: &str,
    email: &str,
    addr: IpPairAddr,
    now_secs: i64,
    seq_start: u16,
) -> Result<[Fire2Frame; 3], ProtocolError> {
    let added = build_notify_user_added(seq_start, user_id, persona, addr)?;
    let updated = build_notify_extended_data_update(seq_start.wrapping_add(1), user_id, addr)?;
    let authenticated = build_notify_user_authenticated(
        seq_start.wrapping_add(2),
        user_id,
        persona,
        email,
        now_secs,
    )?;
    Ok([added, updated, authenticated])
}
