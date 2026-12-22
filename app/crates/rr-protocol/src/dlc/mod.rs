//! Official *Need for Speed Rivals* PC (`NFS14PC`) DLC catalog,
//! `Authentication.listUserEntitlements2` (`1/29`), and `ByteVault` `Unlocks`.

pub mod bytevault_unlocks;
pub mod catalog;
pub mod entitlements;

pub use bytevault_unlocks::{
    ByteVaultFormat, ByteVaultHttpReply, ByteVaultUnlockRecord, ByteVaultUnlocksQuery,
    ByteVaultUnlocksRoute, ByteVaultUnlocksService, MAX_UNLOCK_RECORD_BYTES, parse_unlocks_route,
};
pub use catalog::{
    BASE_GAME_OFFER_ID, COMPLETE_EDITION_DLCS, DEFAULT_GRANT_DATE, DlcDescriptor, DlcId,
    DlcInventory, EntitlementStatus, EntitlementType, GROUP_NFS14PC, OFFICIAL_DLC_CATALOG,
    descriptor,
};
pub use entitlements::{
    EntitlementRecord, EntitlementsResolution, ListUserEntitlementsRequest,
    build_list_user_entitlements_reply, parse_list_user_entitlements_request,
    resolve_list_user_entitlements,
};
