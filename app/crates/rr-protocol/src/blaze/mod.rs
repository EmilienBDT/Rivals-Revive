//! `Blaze` Core protocol components: `Redirector`, `Util`, `Authentication`,
//! and `UserSessions`.

pub mod auth;
pub mod common;
pub mod constants;
pub mod redirector;
pub mod router;
pub mod user_sessions;
pub mod util;

pub use auth::{LoginRequest, build_get_auth_token_reply, build_login_reply, parse_login_request};
pub use common::{
    IpPairAddr, NETADDR_IP_PAIR, f_extended_data, f_qos_settings, f_user_identification,
    i64_to_ipv4, ipv4_to_i64, now_unix_secs, parse_session_key, session_key_for_uid,
};
pub use constants::*;
pub use redirector::{RedirectorConfig, build_get_server_instance_reply};
pub use router::{
    BlazeCoreConfig, BlazeCoreOutcome, BlazeCoreRouter, BlazeSessionState, KnownPlayer,
};
pub use user_sessions::{
    LookupUserRecord, build_login_notification_triad, build_lookup_users_reply,
    build_notify_extended_data_update, build_notify_user_added, build_notify_user_authenticated,
    build_resume_session_ok_reply, build_resume_session_refused_reply, parse_lookup_users_request,
    parse_resume_session_request, parse_update_network_info_request,
};
pub use util::{
    PreAuthConfig, build_fetch_client_config_reply, build_filter_profanity_reply, build_ping_reply,
    build_post_auth_reply, build_pre_auth_reply, build_telemetry_server_reply,
    build_user_settings_load_all_reply, build_user_settings_load_reply, default_client_config,
    parse_filter_profanity_request, parse_user_settings_load_request,
};
