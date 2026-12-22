//! `Authentication.listUserEntitlements2` (`1/29`) request parsing and reply encoding.

use super::catalog::{DlcDescriptor, DlcInventory, EntitlementStatus, EntitlementType};
use crate::ProtocolError;
use crate::blaze::constants::{CMD_AUTH_LIST_USER_ENTITLEMENTS2, COMP_AUTHENTICATION};
use crate::fire2::Fire2Frame;
use crate::tdf::{TdfField, TdfListItem, TdfValue, decode_tdf, encode_tdf, find_field, tdf_tag};

/// Single `Blaze::Authentication::Entitlement` row (`DEVI..VER `).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitlementRecord {
    /// Numeric entitlement ID.
    pub id: i64,
    /// Group name (`NFS14PC`).
    pub group: String,
    /// Entitlement tag (`ONLINE_ACCESS`, `FERRARI_EDIZIONI`, ...).
    pub tag: String,
    /// Offer / product ID (`Origin.OFR.50.*`).
    pub product_id: String,
    /// Project ID (`123071`).
    pub project_id: String,
    /// Player persona / `BUID`.
    pub persona_id: i64,
    /// Entitlement type enum value.
    pub entitlement_type: EntitlementType,
    /// Entitlement status enum value.
    pub status: EntitlementStatus,
    /// Grant timestamp string.
    pub grant_date: String,
    /// Termination timestamp string (empty when permanent).
    pub termination_date: String,
    /// Device identifier string.
    pub device_id: String,
    /// Consumable flag (`0` = durable).
    pub is_consumable: i64,
    /// Product catalog code.
    pub product_catalog: i64,
    /// Status reason code.
    pub status_reason_code: i64,
    /// Remaining use count.
    pub use_count: i64,
    /// Schema version.
    pub version: i64,
}

impl EntitlementRecord {
    /// Constructs an active durable record from a static [`DlcDescriptor`].
    #[must_use]
    pub fn from_descriptor(desc: &DlcDescriptor, persona_id: i64) -> Self {
        Self {
            id: desc.entitlement_id,
            group: desc.group.to_owned(),
            tag: desc.tag.to_owned(),
            product_id: desc.product_id.to_owned(),
            project_id: desc.project_id.to_owned(),
            persona_id,
            entitlement_type: desc.entitlement_type,
            status: EntitlementStatus::Active,
            grant_date: desc.grant_date.to_owned(),
            termination_date: String::new(),
            device_id: String::new(),
            is_consumable: 0,
            product_catalog: 0,
            status_reason_code: 0,
            use_count: 0,
            version: 0,
        }
    }

    fn to_tdf_fields(&self) -> Vec<TdfField> {
        // Strict ascending tag order matching Blaze::Authentication::Entitlement (@0x141a2b2b0).
        vec![
            TdfField::string(tdf_tag(b"DEVI"), &self.device_id),
            TdfField::string(tdf_tag(b"GDAY"), &self.grant_date),
            TdfField::string(tdf_tag(b"GNAM"), &self.group),
            TdfField::int(tdf_tag(b"ID  "), self.id),
            TdfField::int(tdf_tag(b"ISCO"), self.is_consumable),
            TdfField::int(tdf_tag(b"PID "), self.persona_id),
            TdfField::string(tdf_tag(b"PJID"), &self.project_id),
            TdfField::int(tdf_tag(b"PRCA"), self.product_catalog),
            TdfField::string(tdf_tag(b"PRID"), &self.product_id),
            TdfField::int(tdf_tag(b"STAT"), i64::from(self.status as u8)),
            TdfField::int(tdf_tag(b"STRC"), self.status_reason_code),
            TdfField::string(tdf_tag(b"TAG "), &self.tag),
            TdfField::string(tdf_tag(b"TDAY"), &self.termination_date),
            TdfField::int(tdf_tag(b"TYPE"), i64::from(self.entitlement_type as u8)),
            TdfField::int(tdf_tag(b"UCNT"), self.use_count),
            TdfField::int(tdf_tag(b"VER "), self.version),
        ]
    }
}

/// Parsed `Authentication.listUserEntitlements2` (`1/29`) request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListUserEntitlementsRequest {
    /// Reported `Blaze` user / persona ID (`BUID`).
    pub blaze_user_id: Option<i64>,
    /// Requested entitlement group list (`GNLS`, e.g. `["NFS14PC"]`).
    pub group_names: Vec<String>,
    /// Optional entitlement tag filter (`ETAG`).
    pub entitlement_tag: Option<String>,
    /// Optional product / offer ID filter (`PRID`).
    pub product_id: Option<String>,
    /// Optional page size (`EPSZ`).
    pub page_size: Option<i64>,
    /// Optional page number (`EPNO`).
    pub page_no: Option<i64>,
}

/// Parses a `listUserEntitlements2` (`1/29`) request payload.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfDecode`] if payload is malformed.
pub fn parse_list_user_entitlements_request(
    payload: &[u8],
) -> Result<ListUserEntitlementsRequest, ProtocolError> {
    let fields = decode_tdf(payload)?;

    let blaze_user_id = match find_field(&fields, tdf_tag(b"BUID")) {
        Some(TdfValue::Int(v)) if *v > 0 => Some(*v),
        _ => None,
    };

    let group_names = match find_field(&fields, tdf_tag(b"GNLS")) {
        Some(TdfValue::List { items, .. }) => items
            .iter()
            .filter_map(|item| match item {
                TdfListItem::Value(TdfValue::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    let entitlement_tag = match find_field(&fields, tdf_tag(b"ETAG")) {
        Some(TdfValue::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let product_id = match find_field(&fields, tdf_tag(b"PRID")) {
        Some(TdfValue::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let page_size = match find_field(&fields, tdf_tag(b"EPSZ")) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    };

    let page_no = match find_field(&fields, tdf_tag(b"EPNO")) {
        Some(TdfValue::Int(v)) => Some(*v),
        _ => None,
    };

    Ok(ListUserEntitlementsRequest {
        blaze_user_id,
        group_names,
        entitlement_tag,
        product_id,
        page_size,
        page_no,
    })
}

/// Encodes a `listUserEntitlements2` (`1/29`) reply frame (`{ NLST }`).
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if encoding fails.
pub fn build_list_user_entitlements_reply(
    seq: u16,
    entitlements: &[EntitlementRecord],
) -> Result<Fire2Frame, ProtocolError> {
    let rows = entitlements
        .iter()
        .map(EntitlementRecord::to_tdf_fields)
        .collect();
    let payload = encode_tdf(&[TdfField::list_struct(tdf_tag(b"NLST"), rows)])?;
    Ok(Fire2Frame::reply(
        COMP_AUTHENTICATION,
        CMD_AUTH_LIST_USER_ENTITLEMENTS2,
        seq,
        payload,
    ))
}

/// Result of resolving a `listUserEntitlements2` request against a player's [`DlcInventory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitlementsResolution {
    /// Encoded `Fire2` reply frame (`1/29`).
    pub reply: Fire2Frame,
    /// `BUID` extracted from the client request for identity consistency checks.
    pub reported_buid: Option<i64>,
    /// Whether `reported_buid` matches the active session UID (if both are known).
    pub buid_matches_session: Option<bool>,
    /// Number of entitlements included in the reply.
    pub granted_count: usize,
}

/// Resolves `listUserEntitlements2` against `inventory`, applying group, tag, and product filters.
///
/// # Errors
///
/// Returns [`ProtocolError::TdfEncode`] if reply encoding fails.
pub fn resolve_list_user_entitlements(
    seq: u16,
    req: &ListUserEntitlementsRequest,
    inventory: &DlcInventory,
    session_uid: Option<i64>,
) -> Result<EntitlementsResolution, ProtocolError> {
    let persona_id = req.blaze_user_id.or(session_uid).unwrap_or(0);
    let mut records = inventory.entitlements_for_groups(&req.group_names, persona_id);

    if let Some(tag_filter) = &req.entitlement_tag {
        records.retain(|r| r.tag.eq_ignore_ascii_case(tag_filter));
    }
    if let Some(product_filter) = &req.product_id {
        records.retain(|r| r.product_id.eq_ignore_ascii_case(product_filter));
    }

    let granted_count = records.len();
    let reply = build_list_user_entitlements_reply(seq, &records)?;
    let buid_matches_session = match (req.blaze_user_id, session_uid) {
        (Some(buid), Some(uid)) => Some(buid == uid),
        _ => None,
    };

    Ok(EntitlementsResolution {
        reply,
        reported_buid: req.blaze_user_id,
        buid_matches_session,
        granted_count,
    })
}
