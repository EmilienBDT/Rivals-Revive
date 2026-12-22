//! Reusable `Blaze` Core dispatcher for `Redirector`, `Util`, `Authentication`,
//! and `UserSessions` requests.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::auth::{build_get_auth_token_reply, build_login_reply, parse_login_request};
use super::common::{IpPairAddr, parse_session_key};
use super::constants::{
    CMD_AUTH_GET_AUTH_TOKEN, CMD_AUTH_LIST_USER_ENTITLEMENTS2, CMD_AUTH_ORIGIN_LOGIN,
    CMD_REDIRECTOR_GET_SERVER_INSTANCE, CMD_USER_SESSIONS_LOOKUP_USERS,
    CMD_USER_SESSIONS_RESUME_SESSION, CMD_USER_SESSIONS_SET_USER_INFO_ATTR,
    CMD_USER_SESSIONS_UPDATE_HARDWARE_FLAGS, CMD_USER_SESSIONS_UPDATE_NETWORK_INFO,
    CMD_UTIL_FETCH_CLIENT_CONFIG, CMD_UTIL_FILTER_FOR_PROFANITY, CMD_UTIL_GET_TELEMETRY_SERVER,
    CMD_UTIL_PING, CMD_UTIL_POST_AUTH, CMD_UTIL_PRE_AUTH, CMD_UTIL_USER_SETTINGS_LOAD,
    CMD_UTIL_USER_SETTINGS_LOAD_ALL, CMD_UTIL_USER_SETTINGS_SAVE, COMP_AUTHENTICATION,
    COMP_REDIRECTOR, COMP_USER_SESSIONS, COMP_UTIL, DEFAULT_PLAYER_EMAIL, DEFAULT_QOS_PORT,
};
use super::redirector::{RedirectorConfig, build_get_server_instance_reply};
use super::user_sessions::{
    LookupUserRecord, build_login_notification_triad, build_lookup_users_reply,
    build_resume_session_ok_reply, build_resume_session_refused_reply, parse_lookup_users_request,
    parse_resume_session_request, parse_update_network_info_request,
};
use super::util::{
    PreAuthConfig, build_fetch_client_config_reply, build_filter_profanity_reply, build_ping_reply,
    build_post_auth_reply, build_pre_auth_reply, build_telemetry_server_reply,
    build_user_settings_load_all_reply, build_user_settings_load_reply,
    parse_filter_profanity_request, parse_user_settings_load_request,
};
use crate::ProtocolError;
use crate::dlc::{
    DlcInventory, parse_list_user_entitlements_request, resolve_list_user_entitlements,
};
use crate::fire2::Fire2Frame;

/// Configuration for [`BlazeCoreRouter`].
#[derive(Debug, Clone)]
pub struct BlazeCoreConfig {
    /// Redirector endpoint details returned on `5/1`.
    pub redirector: RedirectorConfig,
    /// Hostname/IP returned in `QOSS` for non-loopback clients.
    pub remote_qos_host: String,
    /// `QoS` HTTP/UDP port.
    pub qos_port: u16,
    /// `QoS` site alias.
    pub qos_alias: String,
    /// IP returned in `postAuth` telemetry/PSS/ticker blocks.
    pub telemetry_ip: String,
    /// Whether to advertise `bytevault*` keys in `Util.preAuth`.
    pub include_bytevault: bool,
}

impl Default for BlazeCoreConfig {
    fn default() -> Self {
        Self {
            redirector: RedirectorConfig::default(),
            remote_qos_host: "127.0.0.1".to_owned(),
            qos_port: DEFAULT_QOS_PORT,
            qos_alias: "ams".to_owned(),
            telemetry_ip: "127.0.0.1".to_owned(),
            include_bytevault: true,
        }
    }
}

/// Known player record used by `lookupUsers` and `resumeSession`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPlayer {
    /// Primary `Blaze` user ID.
    pub uid: i64,
    /// Display nickname.
    pub persona: String,
    /// Contact email placeholder.
    pub email: String,
    /// Last valid network address pair.
    pub addr: IpPairAddr,
    /// Optional alternate IDs (e.g. career save `PersonaId`) resolving to this player.
    pub aliases: Vec<i64>,
}

/// Per-connection mutable state tracked across `Blaze` Core RPCs.
#[derive(Debug, Clone)]
pub struct BlazeSessionState {
    /// Peer IPv4 address.
    pub client_ip: Ipv4Addr,
    /// Authenticated `Blaze` user ID, if logged in or resumed.
    pub uid: Option<i64>,
    /// Reported `BUID` / `PersonaId` extracted from `listUserEntitlements2` (`1/29`).
    pub persona_id: Option<i64>,
    /// Display nickname for this session.
    pub persona: Option<String>,
    /// Placeholder email emitted in `FullLoginResponse` / `UserAuthenticated`.
    pub email: String,
    /// Latest valid network address pair reported by the client.
    pub addr: IpPairAddr,
    /// Next sequence number for outbound asynchronous notifications.
    pub next_notify_seq: u16,
    /// Stored per-user settings (`Util.userSettingsLoad*`).
    pub settings: BTreeMap<String, String>,
    /// Detected official DLC entitlements for this player session.
    pub dlc_inventory: DlcInventory,
}

impl BlazeSessionState {
    /// Creates a new unauthenticated session state for `client_ip`.
    #[must_use]
    pub fn new(client_ip: Ipv4Addr) -> Self {
        Self {
            client_ip,
            uid: None,
            persona_id: None,
            persona: None,
            email: DEFAULT_PLAYER_EMAIL.to_owned(),
            addr: IpPairAddr::default(),
            next_notify_seq: 1,
            settings: BTreeMap::new(),
            dlc_inventory: DlcInventory::base_game(),
        }
    }

    fn alloc_triad_seq(&mut self) -> u16 {
        let start = self.next_notify_seq;
        self.next_notify_seq = self.next_notify_seq.wrapping_add(3);
        start
    }
}

/// Reply frame and ordered asynchronous notifications produced by handling a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlazeCoreOutcome {
    /// Direct reply frame matching the request's `seq`.
    pub reply: Fire2Frame,
    /// Asynchronous notifications to deliver after `reply`.
    pub notifications: Vec<Fire2Frame>,
}

impl BlazeCoreOutcome {
    const fn reply_only(reply: Fire2Frame) -> Self {
        Self {
            reply,
            notifications: Vec::new(),
        }
    }
}

/// Stateful dispatcher handling `Redirector`, `Util`, `Authentication`, and `UserSessions`.
#[derive(Debug, Clone)]
pub struct BlazeCoreRouter {
    config: BlazeCoreConfig,
    players: BTreeMap<i64, KnownPlayer>,
    next_fallback_uid: i64,
}

impl BlazeCoreRouter {
    /// Creates a new router initialized with `config`.
    #[must_use]
    pub fn new(config: BlazeCoreConfig) -> Self {
        Self {
            config,
            players: BTreeMap::new(),
            next_fallback_uid: 10_001,
        }
    }

    /// Registers or updates a known player (used by login, `lookupUsers`, and `resumeSession`).
    pub fn register_player(&mut self, player: KnownPlayer) {
        self.players.insert(player.uid, player);
    }

    /// Resolves a `Blaze` ID or registered alias to a [`LookupUserRecord`].
    #[must_use]
    pub fn resolve_player(&self, asked_id: i64) -> Option<LookupUserRecord> {
        if let Some(player) = self.players.get(&asked_id) {
            return Some(LookupUserRecord {
                blaze_id: asked_id,
                persona: player.persona.clone(),
                addr: player.addr,
            });
        }
        self.players
            .values()
            .find(|p| p.aliases.contains(&asked_id))
            .map(|player| LookupUserRecord {
                blaze_id: asked_id,
                persona: player.persona.clone(),
                addr: player.addr,
            })
    }

    /// Dispatches a `Blaze` Core request frame.
    ///
    /// Returns `Ok(None)` when the `(component, command)` belongs to another component
    /// (such as `GameManager`, `NFS`, or `listUserEntitlements2`).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if decoding a request or encoding a reply fails.
    pub fn handle_frame(
        &mut self,
        session: &mut BlazeSessionState,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<Option<BlazeCoreOutcome>, ProtocolError> {
        let outcome = match (frame.component, frame.command) {
            (COMP_REDIRECTOR, CMD_REDIRECTOR_GET_SERVER_INSTANCE) => BlazeCoreOutcome::reply_only(
                build_get_server_instance_reply(frame.seq, &self.config.redirector)?,
            ),
            (COMP_UTIL, CMD_UTIL_PRE_AUTH) => {
                let mut pre = PreAuthConfig::for_client(
                    session.client_ip,
                    &self.config.remote_qos_host,
                    &self.config.redirector.blaze_host,
                    self.config.redirector.blaze_port,
                    self.config.qos_port,
                );
                pre.qos_alias.clone_from(&self.config.qos_alias);
                pre.include_bytevault = self.config.include_bytevault;
                BlazeCoreOutcome::reply_only(build_pre_auth_reply(frame.seq, &pre)?)
            }
            (COMP_UTIL, CMD_UTIL_POST_AUTH) => BlazeCoreOutcome::reply_only(build_post_auth_reply(
                frame.seq,
                session.uid.unwrap_or(0),
                &self.config.telemetry_ip,
            )?),
            (COMP_UTIL, CMD_UTIL_PING) => {
                BlazeCoreOutcome::reply_only(build_ping_reply(frame.seq, now_secs)?)
            }
            (COMP_UTIL, CMD_UTIL_FETCH_CLIENT_CONFIG) => BlazeCoreOutcome::reply_only(
                build_fetch_client_config_reply(frame.seq, &BTreeMap::new())?,
            ),
            (COMP_UTIL, CMD_UTIL_GET_TELEMETRY_SERVER) => BlazeCoreOutcome::reply_only(
                build_telemetry_server_reply(frame.seq, &self.config.telemetry_ip, 9988)?,
            ),
            (COMP_UTIL, CMD_UTIL_USER_SETTINGS_LOAD) => {
                let key = parse_user_settings_load_request(&frame.payload)?;
                let val = session.settings.get(&key).map_or("", String::as_str);
                BlazeCoreOutcome::reply_only(build_user_settings_load_reply(frame.seq, &key, val)?)
            }
            (COMP_UTIL, CMD_UTIL_USER_SETTINGS_SAVE) => {
                BlazeCoreOutcome::reply_only(Fire2Frame::reply(
                    COMP_UTIL,
                    CMD_UTIL_USER_SETTINGS_SAVE,
                    frame.seq,
                    Vec::new(),
                ))
            }
            (COMP_UTIL, CMD_UTIL_USER_SETTINGS_LOAD_ALL) => BlazeCoreOutcome::reply_only(
                build_user_settings_load_all_reply(frame.seq, &session.settings)?,
            ),
            (COMP_UTIL, CMD_UTIL_FILTER_FOR_PROFANITY) => {
                let texts = parse_filter_profanity_request(&frame.payload)?;
                BlazeCoreOutcome::reply_only(build_filter_profanity_reply(frame.seq, &texts)?)
            }
            (COMP_AUTHENTICATION, CMD_AUTH_ORIGIN_LOGIN) => {
                self.handle_login(session, frame, now_secs)?
            }
            (COMP_AUTHENTICATION, CMD_AUTH_GET_AUTH_TOKEN) => {
                let uid = session.uid.unwrap_or(0);
                BlazeCoreOutcome::reply_only(build_get_auth_token_reply(
                    frame.seq,
                    &format!("RR_AUTH_{uid}"),
                )?)
            }
            (COMP_AUTHENTICATION, CMD_AUTH_LIST_USER_ENTITLEMENTS2) => {
                let req = parse_list_user_entitlements_request(&frame.payload)?;
                let resolved = resolve_list_user_entitlements(
                    frame.seq,
                    &req,
                    &session.dlc_inventory,
                    session.uid,
                )?;
                if let Some(buid) = resolved.reported_buid {
                    session.persona_id = Some(buid);
                }
                BlazeCoreOutcome::reply_only(resolved.reply)
            }
            (COMP_USER_SESSIONS, CMD_USER_SESSIONS_UPDATE_NETWORK_INFO) => {
                self.handle_update_network_info(session, frame)?
            }
            (
                COMP_USER_SESSIONS,
                CMD_USER_SESSIONS_UPDATE_HARDWARE_FLAGS | CMD_USER_SESSIONS_SET_USER_INFO_ATTR,
            ) => BlazeCoreOutcome::reply_only(Fire2Frame::reply(
                frame.component,
                frame.command,
                frame.seq,
                Vec::new(),
            )),
            (COMP_USER_SESSIONS, CMD_USER_SESSIONS_LOOKUP_USERS) => {
                self.handle_lookup_users(frame)?
            }
            (COMP_USER_SESSIONS, CMD_USER_SESSIONS_RESUME_SESSION) => {
                self.handle_resume_session(session, frame, now_secs)?
            }
            _ => return Ok(None),
        };
        Ok(Some(outcome))
    }

    fn handle_login(
        &mut self,
        session: &mut BlazeSessionState,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<BlazeCoreOutcome, ProtocolError> {
        let _req = parse_login_request(&frame.payload)?;
        let uid = session.uid.unwrap_or_else(|| {
            let assigned = self.next_fallback_uid;
            self.next_fallback_uid += 1;
            assigned
        });
        let persona = session
            .persona
            .clone()
            .unwrap_or_else(|| format!("Racer{uid}"));
        session.uid = Some(uid);
        session.persona = Some(persona.clone());

        self.players
            .entry(uid)
            .and_modify(|p| {
                p.persona.clone_from(&persona);
                p.addr = session.addr;
            })
            .or_insert_with(|| KnownPlayer {
                uid,
                persona: persona.clone(),
                email: session.email.clone(),
                addr: session.addr,
                aliases: Vec::new(),
            });

        let reply = build_login_reply(frame.seq, uid, &persona, &session.email, now_secs)?;
        let seq_start = session.alloc_triad_seq();
        let triad = build_login_notification_triad(
            uid,
            &persona,
            &session.email,
            session.addr,
            now_secs,
            seq_start,
        )?;
        Ok(BlazeCoreOutcome {
            reply,
            notifications: triad.to_vec(),
        })
    }

    fn handle_update_network_info(
        &mut self,
        session: &mut BlazeSessionState,
        frame: &Fire2Frame,
    ) -> Result<BlazeCoreOutcome, ProtocolError> {
        if let Some(addr) = parse_update_network_info_request(&frame.payload)? {
            session.addr = addr;
            if let Some(uid) = session.uid
                && let Some(player) = self.players.get_mut(&uid)
            {
                player.addr = addr;
            }
        }
        Ok(BlazeCoreOutcome::reply_only(Fire2Frame::reply(
            COMP_USER_SESSIONS,
            CMD_USER_SESSIONS_UPDATE_NETWORK_INFO,
            frame.seq,
            Vec::new(),
        )))
    }

    fn handle_lookup_users(&self, frame: &Fire2Frame) -> Result<BlazeCoreOutcome, ProtocolError> {
        let asked_ids = parse_lookup_users_request(&frame.payload)?;
        let users: Vec<LookupUserRecord> = asked_ids
            .into_iter()
            .filter_map(|id| self.resolve_player(id))
            .collect();
        Ok(BlazeCoreOutcome::reply_only(build_lookup_users_reply(
            frame.seq, &users,
        )?))
    }

    fn handle_resume_session(
        &self,
        session: &mut BlazeSessionState,
        frame: &Fire2Frame,
        now_secs: i64,
    ) -> Result<BlazeCoreOutcome, ProtocolError> {
        let key = parse_resume_session_request(&frame.payload)?;
        let Some(uid) = parse_session_key(&key) else {
            return Ok(BlazeCoreOutcome::reply_only(
                build_resume_session_refused_reply(frame.seq),
            ));
        };
        if session.uid == Some(uid) {
            return Ok(BlazeCoreOutcome::reply_only(build_resume_session_ok_reply(
                frame.seq,
            )));
        }
        if session.uid.is_some() {
            return Ok(BlazeCoreOutcome::reply_only(
                build_resume_session_refused_reply(frame.seq),
            ));
        }
        let Some(player) = self.players.get(&uid) else {
            return Ok(BlazeCoreOutcome::reply_only(
                build_resume_session_refused_reply(frame.seq),
            ));
        };

        session.uid = Some(player.uid);
        session.persona = Some(player.persona.clone());
        session.email.clone_from(&player.email);
        session.addr = player.addr;

        let triad = build_login_notification_triad(
            player.uid,
            &player.persona,
            &player.email,
            player.addr,
            now_secs,
            session.alloc_triad_seq(),
        )?;
        Ok(BlazeCoreOutcome {
            reply: build_resume_session_ok_reply(frame.seq),
            notifications: triad.to_vec(),
        })
    }
}
