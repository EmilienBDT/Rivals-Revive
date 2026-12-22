//! `Blaze` component IDs, command numbers, notification IDs, and protocol defaults
//! extracted from *Need for Speed Rivals* (`NFS14.exe`).

/// `Authentication` component (`1`).
pub const COMP_AUTHENTICATION: u16 = 1;
/// `GameManager` component (`4`).
pub const COMP_GAME_MANAGER: u16 = 4;
/// `Redirector` component (`5`).
pub const COMP_REDIRECTOR: u16 = 5;
/// `Stats` component (`7`).
pub const COMP_STATS: u16 = 7;
/// `Util` component (`9`).
pub const COMP_UTIL: u16 = 9;
/// `AssociationLists` component (`25`).
pub const COMP_ASSOCIATION_LISTS: u16 = 25;
/// `GameReporting` component (`28`).
pub const COMP_GAME_REPORTING: u16 = 28;
/// `NFS` custom Ghost Games component (`2050`).
pub const COMP_NFS: u16 = 2050;
/// `UserSessions` component (`0x7802`).
pub const COMP_USER_SESSIONS: u16 = 0x7802;

/// `Redirector.getServerInstance` (`5/1`).
pub const CMD_REDIRECTOR_GET_SERVER_INSTANCE: u16 = 1;

/// `Util.fetchClientConfig` (`9/1`).
pub const CMD_UTIL_FETCH_CLIENT_CONFIG: u16 = 1;
/// `Util.ping` (`9/2`).
pub const CMD_UTIL_PING: u16 = 2;
/// `Util.getTelemetryServer` (`9/5`).
pub const CMD_UTIL_GET_TELEMETRY_SERVER: u16 = 5;
/// `Util.preAuth` (`9/7`).
pub const CMD_UTIL_PRE_AUTH: u16 = 7;
/// `Util.postAuth` (`9/8`).
pub const CMD_UTIL_POST_AUTH: u16 = 8;
/// `Util.userSettingsLoad` (`9/10`).
pub const CMD_UTIL_USER_SETTINGS_LOAD: u16 = 10;
/// `Util.userSettingsSave` (`9/11`).
pub const CMD_UTIL_USER_SETTINGS_SAVE: u16 = 11;
/// `Util.userSettingsLoadAll` (`9/12`).
pub const CMD_UTIL_USER_SETTINGS_LOAD_ALL: u16 = 12;
/// `Util.filterForProfanity` (`9/20`).
pub const CMD_UTIL_FILTER_FOR_PROFANITY: u16 = 20;

/// `Authentication.listUserEntitlements2` (`1/29`).
pub const CMD_AUTH_LIST_USER_ENTITLEMENTS2: u16 = 29;
/// `Authentication.getAuthToken` (`1/36`).
pub const CMD_AUTH_GET_AUTH_TOKEN: u16 = 36;
/// `Authentication.originLogin` (`1/152`).
pub const CMD_AUTH_ORIGIN_LOGIN: u16 = 152;

/// `UserSessions.updateHardwareFlags` (`0x7802/0x08`).
pub const CMD_USER_SESSIONS_UPDATE_HARDWARE_FLAGS: u16 = 0x08;
/// `UserSessions.lookupUsers` (`0x7802/0x0D`).
pub const CMD_USER_SESSIONS_LOOKUP_USERS: u16 = 0x0D;
/// `UserSessions.updateNetworkInfo` (`0x7802/0x14`).
pub const CMD_USER_SESSIONS_UPDATE_NETWORK_INFO: u16 = 0x14;
/// `UserSessions.setUserInfoAttribute` (`0x7802/0x1A`).
pub const CMD_USER_SESSIONS_SET_USER_INFO_ATTR: u16 = 0x1A;
/// `UserSessions.resumeSession` (`0x7802/0x23`).
pub const CMD_USER_SESSIONS_RESUME_SESSION: u16 = 0x23;

/// `UserSessions` notification: `UserSessionExtendedDataUpdate` (`0x7802/1`).
pub const NOTIFY_USER_SESSION_EXTENDED_DATA_UPDATE: u16 = 1;
/// `UserSessions` notification: `UserAdded` (`0x7802/2`).
pub const NOTIFY_USER_ADDED: u16 = 2;
/// `UserSessions` notification: `UserAuthenticated` (`0x7802/8`).
pub const NOTIFY_USER_AUTHENTICATED: u16 = 8;

/// Standard EA redirector port.
pub const DEFAULT_REDIRECTOR_PORT: u16 = 42_127;
/// Default local `Blaze` TCP/`TLS` port.
pub const DEFAULT_BLAZE_PORT: u16 = 14_219;
/// Default `QoS` HTTP/UDP port (also opens `DEFAULT_QOS_PORT + 1` on UDP).
pub const DEFAULT_QOS_PORT: u16 = 17_502;
/// Default `DirtySDK` P2P gameplay UDP port.
pub const DEFAULT_GAME_UDP_PORT: u16 = 3_659;

/// Default service identifier for *Need for Speed Rivals* PC.
pub const DEFAULT_SERVICE_NAME: &str = "nfs-rivals-pc";
/// Hostname matching the `OTG3` leaf certificate CN (never return a raw IP).
pub const DEFAULT_BLAZE_HOST: &str = "gosredirector.ea.com";
/// Default `Blaze` SDK version string sent in `Util.preAuth`.
pub const DEFAULT_BLAZE_VERSION: &str = "Blaze 3.15.08.0 (CL# 1058939)";
/// Default `enUS` numeric locale expected in `UserIdentification.ALOC`.
pub const DEFAULT_ACCOUNT_LOCALE: i64 = 1_701_729_619;
/// Default advertised player bandwidth (bit/s, symmetric) in `QDAT`/`NQOS`.
pub const DEFAULT_SESSION_BPS: i64 = 10_000_000;
/// `UserDataFlags`: `SUBSCRIBED (1) | ONLINE (2)`.
pub const USER_DATA_FLAGS_ONLINE: i64 = 3;
/// Error code returned when `UserSessions.resumeSession` cannot resume a session key.
pub const RESUME_REFUSED_ERROR: u16 = 1;
/// Default email placeholder when no external email is needed.
pub const DEFAULT_PLAYER_EMAIL: &str = "player@nfsrivals.local";
/// Default hosted `Blaze` component IDs reported by `Util.preAuth`.
pub const DEFAULT_COMPONENT_IDS: &[i64] = &[1, 4, 5, 7, 9, 11, 15, 21, 25, 30, 63, 2000];

/// Returns a readable `Component.command` name for logging and diagnostics.
#[must_use]
pub fn rpc_name(component: u16, command: u16) -> String {
    match (component, command) {
        (COMP_REDIRECTOR, CMD_REDIRECTOR_GET_SERVER_INSTANCE) => {
            "Redirector.getServerInstance".to_owned()
        }
        (COMP_UTIL, CMD_UTIL_FETCH_CLIENT_CONFIG) => "Util.fetchClientConfig".to_owned(),
        (COMP_UTIL, CMD_UTIL_PING) => "Util.ping".to_owned(),
        (COMP_UTIL, CMD_UTIL_GET_TELEMETRY_SERVER) => "Util.getTelemetryServer".to_owned(),
        (COMP_UTIL, CMD_UTIL_PRE_AUTH) => "Util.preAuth".to_owned(),
        (COMP_UTIL, CMD_UTIL_POST_AUTH) => "Util.postAuth".to_owned(),
        (COMP_UTIL, CMD_UTIL_USER_SETTINGS_LOAD) => "Util.userSettingsLoad".to_owned(),
        (COMP_UTIL, CMD_UTIL_USER_SETTINGS_SAVE) => "Util.userSettingsSave".to_owned(),
        (COMP_UTIL, CMD_UTIL_USER_SETTINGS_LOAD_ALL) => "Util.userSettingsLoadAll".to_owned(),
        (COMP_UTIL, CMD_UTIL_FILTER_FOR_PROFANITY) => "Util.filterForProfanity".to_owned(),
        (COMP_AUTHENTICATION, CMD_AUTH_LIST_USER_ENTITLEMENTS2) => {
            "Authentication.listUserEntitlements2".to_owned()
        }
        (COMP_AUTHENTICATION, CMD_AUTH_GET_AUTH_TOKEN) => "Authentication.getAuthToken".to_owned(),
        (COMP_AUTHENTICATION, CMD_AUTH_ORIGIN_LOGIN) => "Authentication.originLogin".to_owned(),
        (COMP_USER_SESSIONS, CMD_USER_SESSIONS_UPDATE_HARDWARE_FLAGS) => {
            "UserSessions.updateHardwareFlags".to_owned()
        }
        (COMP_USER_SESSIONS, CMD_USER_SESSIONS_LOOKUP_USERS) => {
            "UserSessions.lookupUsers".to_owned()
        }
        (COMP_USER_SESSIONS, CMD_USER_SESSIONS_UPDATE_NETWORK_INFO) => {
            "UserSessions.updateNetworkInfo".to_owned()
        }
        (COMP_USER_SESSIONS, CMD_USER_SESSIONS_SET_USER_INFO_ATTR) => {
            "UserSessions.setUserInfoAttribute".to_owned()
        }
        (COMP_USER_SESSIONS, CMD_USER_SESSIONS_RESUME_SESSION) => {
            "UserSessions.resumeSession".to_owned()
        }
        _ => format!("Component({component})#{command}"),
    }
}
