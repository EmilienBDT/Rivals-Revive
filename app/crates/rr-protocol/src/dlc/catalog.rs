//! Official *Need for Speed Rivals* PC (`NFS14PC`) DLC and entitlement catalog.
//!
//! Covers only official EA packs (third-party mods are intentionally excluded).
//! Note: `Origin.OFR.50.0000676` (base game) and `Origin.OFR.50.0000415`
//! (Concept Lamborghini Complete Pack) are confirmed public offer IDs, and the
//! `installerdata.xml` `<contentID>` entries come directly from the official
//! retail PC manifest. Secondary pack offer IDs follow the `Origin.OFR.50.*`
//! namespace and can be refined as live client manifests are captured.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::entitlements::EntitlementRecord;

/// Primary entitlement group for *Need for Speed Rivals* PC.
pub const GROUP_NFS14PC: &str = "NFS14PC";

/// Default grant timestamp emitted on `listUserEntitlements2` replies.
pub const DEFAULT_GRANT_DATE: &str = "2013-11-19T00:00Z";

/// Confirmed EA offer ID for the PC base game.
pub const BASE_GAME_OFFER_ID: &str = "Origin.OFR.50.0000676";

/// `EntitlementType` values from `NFS14.exe` `.rdata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EntitlementType {
    /// Unknown / unspecified type.
    Unknown = 0,
    /// Online multiplayer access entitlement.
    OnlineAccess = 1,
    /// Trial online access.
    TrialOnlineAccess = 2,
    /// Subscription entitlement.
    Subscriptions = 3,
    /// Parental approval entitlement.
    ParentalApproval = 4,
    /// Standard default DLC / add-on entitlement.
    Default = 5,
}

/// `EntitlementStatus` values from `NFS14.exe` `.rdata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EntitlementStatus {
    /// Unknown status.
    Unknown = 0,
    /// Active / valid entitlement.
    Active = 1,
    /// Disabled entitlement.
    Disabled = 2,
    /// Pending entitlement.
    Pending = 3,
    /// Deleted entitlement.
    Deleted = 4,
    /// Banned entitlement.
    Banned = 5,
}

/// Identifier for each official *Need for Speed Rivals* PC pack / entitlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DlcId {
    /// Base game online access (`ONLINE_ACCESS`).
    OnlineAccess,
    /// Ferrari Edizioni Speciali Complete Pack.
    FerrariEdizioniSpeciali,
    /// Simply Jaguar Complete Pack.
    SimplyJaguar,
    /// Concept Lamborghini Complete Pack.
    ConceptLamborghini,
    /// Complete Movie Pack.
    CompleteMoviePack,
    /// Koenigsegg One:1 Pack.
    KoenigseggOne1,
    /// Loaded Garage Pack (Ultimate Cop + Ultimate Racer + pre-order liveries).
    LoadedGarage,
    /// Timesaver Pack.
    Timesavers,
    /// `Overwatch` companion rewards (Maserati `GranTurismo` MC Stradale & Bentley Continental GT V8).
    Overwatch,
}

/// Static metadata describing an official `NFS14PC` entitlement or DLC pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DlcDescriptor {
    /// Logical DLC identifier.
    pub id: DlcId,
    /// Stable unique numeric entitlement ID emitted on the `Blaze` wire.
    pub entitlement_id: i64,
    /// `Blaze` entitlement group name (`NFS14PC`).
    pub group: &'static str,
    /// `Blaze` entitlement tag.
    pub tag: &'static str,
    /// EA / `Origin` offer identifier (`PRID`).
    pub product_id: &'static str,
    /// EA project identifier (`PJID`).
    pub project_id: &'static str,
    /// `EntitlementType` wire value.
    pub entitlement_type: EntitlementType,
    /// Human-readable pack name.
    pub display_name: &'static str,
    /// Default ISO-8601 grant date.
    pub grant_date: &'static str,
    /// Official `installerdata.xml` `<contentID>` values associated with this pack.
    pub content_ids: &'static [&'static str],
    /// `ByteVault` `Unlocks` record names associated with online recognition of this pack.
    pub bytevault_unlock_records: &'static [&'static str],
}

/// Complete catalog of official *Need for Speed Rivals* PC entitlements and DLC packs.
pub const OFFICIAL_DLC_CATALOG: &[DlcDescriptor] = &[
    DlcDescriptor {
        id: DlcId::OnlineAccess,
        entitlement_id: 1_000,
        group: GROUP_NFS14PC,
        tag: "ONLINE_ACCESS",
        product_id: BASE_GAME_OFFER_ID,
        project_id: "123071",
        entitlement_type: EntitlementType::OnlineAccess,
        display_name: "Need for Speed Rivals (Online Access)",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1004776"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::FerrariEdizioniSpeciali,
        entitlement_id: 1_001,
        group: GROUP_NFS14PC,
        tag: "FERRARI_EDIZIONI",
        product_id: "Origin.OFR.50.0000414",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Ferrari Edizioni Speciali Complete Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1012933"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::SimplyJaguar,
        entitlement_id: 1_002,
        group: GROUP_NFS14PC,
        tag: "SIMPLY_JAGUAR",
        product_id: "Origin.OFR.50.0000413",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Simply Jaguar Complete Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1012934"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::ConceptLamborghini,
        entitlement_id: 1_003,
        group: GROUP_NFS14PC,
        tag: "LAMBORGHINI_CONCEPT",
        product_id: "Origin.OFR.50.0000415",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Concept Lamborghini Complete Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1012935"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::CompleteMoviePack,
        entitlement_id: 1_004,
        group: GROUP_NFS14PC,
        tag: "MOVIE_PACK",
        product_id: "Origin.OFR.50.0000416",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Complete Movie Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1013163", "1013164", "1013165", "1013166"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::KoenigseggOne1,
        entitlement_id: 1_005,
        group: GROUP_NFS14PC,
        tag: "KOENIGSEGG_ONE",
        product_id: "Origin.OFR.50.0000417",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Koenigsegg One:1 Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1015289"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::LoadedGarage,
        entitlement_id: 1_006,
        group: GROUP_NFS14PC,
        tag: "LOADED_GARAGE",
        product_id: "Origin.OFR.50.0000418",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Loaded Garage Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1015290", "1015291"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::Timesavers,
        entitlement_id: 1_007,
        group: GROUP_NFS14PC,
        tag: "TIMESAVER_PACK",
        product_id: "Origin.OFR.50.0000419",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Timesaver Pack",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &["1015292"],
        bytevault_unlock_records: &[],
    },
    DlcDescriptor {
        id: DlcId::Overwatch,
        entitlement_id: 1_008,
        group: GROUP_NFS14PC,
        tag: "OVERWATCH_UNLOCKS",
        product_id: "Origin.OFR.50.0000421",
        project_id: "123071",
        entitlement_type: EntitlementType::Default,
        display_name: "Overwatch Rewards",
        grant_date: DEFAULT_GRANT_DATE,
        content_ids: &[],
        bytevault_unlock_records: &[
            "overwatch_maserati_granturismo_mc_stradale",
            "overwatch_bentley_continental_gt_v8",
        ],
    },
];

/// Complete Edition DLC packs included on top of [`DlcId::OnlineAccess`].
pub const COMPLETE_EDITION_DLCS: &[DlcId] = &[
    DlcId::FerrariEdizioniSpeciali,
    DlcId::SimplyJaguar,
    DlcId::ConceptLamborghini,
    DlcId::CompleteMoviePack,
    DlcId::KoenigseggOne1,
    DlcId::LoadedGarage,
];

/// Looks up the static descriptor for a [`DlcId`].
#[must_use]
pub fn descriptor(id: DlcId) -> &'static DlcDescriptor {
    for entry in OFFICIAL_DLC_CATALOG {
        if entry.id == id {
            return entry;
        }
    }
    &OFFICIAL_DLC_CATALOG[0]
}

/// Set of legitimately owned/detected official DLC entitlements for a player session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlcInventory {
    owned: BTreeSet<DlcId>,
}

impl Default for DlcInventory {
    fn default() -> Self {
        Self::base_game()
    }
}

impl DlcInventory {
    /// Creates an empty inventory with no entitlements (mostly for unit testing).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            owned: BTreeSet::new(),
        }
    }

    /// Creates an inventory containing only base-game `ONLINE_ACCESS`.
    #[must_use]
    pub fn base_game() -> Self {
        let mut owned = BTreeSet::new();
        owned.insert(DlcId::OnlineAccess);
        Self { owned }
    }

    /// Creates an inventory containing `ONLINE_ACCESS` plus the specified DLC packs.
    #[must_use]
    pub fn from_dlcs(dlcs: impl IntoIterator<Item = DlcId>) -> Self {
        let mut owned = BTreeSet::new();
        owned.insert(DlcId::OnlineAccess);
        owned.extend(dlcs);
        Self { owned }
    }

    /// Creates an inventory matching the official *Need for Speed Rivals: Complete Edition*.
    #[must_use]
    pub fn complete_edition() -> Self {
        Self::from_dlcs(COMPLETE_EDITION_DLCS.iter().copied())
    }

    /// Creates an inventory containing every official entitlement including `Timesavers` and `Overwatch`.
    #[must_use]
    pub fn all_official() -> Self {
        Self::from_dlcs(OFFICIAL_DLC_CATALOG.iter().map(|d| d.id))
    }

    /// Maps detected offer IDs, entitlement tags, or `installerdata.xml` content IDs to an inventory.
    #[must_use]
    pub fn from_detected_tokens(tokens: &[&str]) -> Self {
        let mut owned = BTreeSet::new();
        for raw in tokens {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("COMPLETE_EDITION") {
                owned.insert(DlcId::OnlineAccess);
                owned.extend(COMPLETE_EDITION_DLCS.iter().copied());
                continue;
            }
            for desc in OFFICIAL_DLC_CATALOG {
                let matched = desc.tag.eq_ignore_ascii_case(token)
                    || desc.product_id.eq_ignore_ascii_case(token)
                    || desc.content_ids.contains(&token);
                if matched {
                    owned.insert(desc.id);
                    owned.insert(DlcId::OnlineAccess);
                }
            }
        }
        Self { owned }
    }

    /// Returns `true` if `id` is present in this inventory.
    #[must_use]
    pub fn contains(&self, id: DlcId) -> bool {
        self.owned.contains(&id)
    }

    /// Returns the owned DLC identifier set.
    #[must_use]
    pub const fn owned(&self) -> &BTreeSet<DlcId> {
        &self.owned
    }

    /// Builds [`EntitlementRecord`] entries for the requested `Blaze` groups.
    #[must_use]
    pub fn entitlements_for_groups(
        &self,
        requested_groups: &[String],
        persona_id: i64,
    ) -> Vec<EntitlementRecord> {
        let filter_active = !requested_groups.is_empty();
        let mut out = Vec::new();
        for desc in OFFICIAL_DLC_CATALOG {
            if !self.owned.contains(&desc.id) {
                continue;
            }
            if filter_active && !requested_groups.iter().any(|g| g == desc.group) {
                continue;
            }
            out.push(EntitlementRecord::from_descriptor(desc, persona_id));
        }
        out
    }

    /// Returns all `ByteVault` `Unlocks` record names unlocked by this inventory.
    #[must_use]
    pub fn bytevault_unlock_records(&self) -> Vec<&'static str> {
        let mut records = Vec::new();
        for desc in OFFICIAL_DLC_CATALOG {
            if self.owned.contains(&desc.id) {
                records.extend_from_slice(desc.bytevault_unlock_records);
            }
        }
        records
    }
}
