//! Pure Elm state machine for the Settings tab (Profile, Avatar, Updates, Info & Bug Report).

use std::path::PathBuf;

use rr_core::{AppConfig, AppPaths, LocalAvatarManager};

/// Pair of processed avatar artifacts `(ui_png, game_jpeg)`.
pub type ProcessedAvatarPair = (Vec<u8>, Vec<u8>);

/// Messages handled by [`SettingsState::apply`].
#[derive(Debug, Clone)]
pub enum SettingsMessage {
    /// Nickname input changed.
    NicknameChanged(String),
    /// Save the independent display nickname.
    SaveNickname,
    /// Open the native file picker to add or replace the profile logo.
    PickAvatarClicked,
    /// File picker finished returning an image path.
    AvatarPicked(Result<PathBuf, String>),
    /// Background image validation/encoding completed.
    AvatarProcessed(Result<Option<ProcessedAvatarPair>, String>),
    /// Remove the stored profile logo locally and propagate deletion to any connected host.
    RemoveAvatarClicked,
    /// Toggle automatic update checks.
    ToggleAutoCheck(bool),
    /// Generate and copy a redacted diagnostic bug report.
    ReportBugClicked,
    /// Bug report generation finished.
    BugReportGenerated(Result<String, String>),
    /// Open the local logs folder in the OS file manager.
    OpenLogsFolder,
}

/// Side effects requested by [`SettingsState::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsEffect {
    /// Persist custom nickname (or reset to EA default when `None`).
    PersistNickname(Option<String>),
    /// Launch native Windows file picker for PNG/JPEG/WebP images.
    OpenAvatarFilePicker,
    /// Validate, crop, strip metadata, and persist dual avatar artifacts from `PathBuf`.
    ProcessAvatarFile(PathBuf),
    /// Delete local avatar files and clear `config.profile.avatar_file`.
    RemoveLocalAvatar,
    /// Propagate avatar add/replace (`Some(jpeg)`) or removal (`None`) to connected host.
    SyncAvatarToHost(Option<Vec<u8>>),
    /// Persist automatic update check preference.
    PersistAutoCheck(bool),
    /// Generate a redacted bug report from the in-memory `LogBuffer`.
    GenerateBugReport,
    /// Copy generated text to clipboard.
    CopyToClipboard(String),
    /// Open the logs folder in the OS file manager.
    OpenLogsFolder,
}

/// Pure Elm state backing the Settings tab.
#[derive(Debug)]
pub struct SettingsState {
    /// Independent display nickname input text.
    pub nickname_input: String,
    /// Default nickname detected from EA logs, if found.
    pub ea_default_nickname: Option<String>,
    /// EA Account ID detected locally (for host moderation/bans).
    pub ea_account_id: Option<String>,
    /// Career Save ID (`PersonaId`) detected locally.
    pub persona_id: Option<i64>,
    /// Stored UI PNG thumbnail (`128x128`) when configured.
    pub avatar_ui_png: Option<Vec<u8>>,
    /// Stored `ByteVault` JPEG avatar (`256x256`, `<= 16 KiB`) when configured.
    pub avatar_game_jpeg: Option<Vec<u8>>,
    /// Status/error feedback shown under Profile actions.
    pub avatar_feedback: Option<String>,
    /// Whether automatic update checks are enabled.
    pub auto_check: bool,
    /// Unix timestamp (seconds) of the last completed update check.
    pub last_checked_unix: Option<i64>,
    /// Status feedback shown after generating a bug report.
    pub bug_report_feedback: Option<String>,
}

impl SettingsState {
    /// Initializes Settings state from persisted [`AppConfig`] and local avatar files.
    #[must_use]
    pub fn from_config(config: &AppConfig, paths: &AppPaths) -> Self {
        let manager = LocalAvatarManager::new(paths.clone());
        let avatar_ui_png = manager.load_ui_png().ok().flatten();
        let avatar_game_jpeg = manager.load_game_jpeg().ok().flatten();
        let nickname_input = config.profile.nickname.clone().unwrap_or_default();

        Self {
            nickname_input,
            ea_default_nickname: None,
            ea_account_id: None,
            persona_id: None,
            avatar_ui_png,
            avatar_game_jpeg,
            avatar_feedback: None,
            auto_check: config.updates.auto_check,
            last_checked_unix: None,
            bug_report_feedback: None,
        }
    }

    /// Returns the effective player display name sent in host handshakes.
    #[must_use]
    pub fn effective_display_name(&self) -> String {
        let custom = self.nickname_input.trim();
        if !custom.is_empty() {
            return custom.to_owned();
        }
        self.ea_default_nickname
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Racer")
            .to_owned()
    }

    /// Applies detected EA identity without overwriting an explicit custom nickname.
    pub fn apply_ea_identity(
        &mut self,
        ea_nickname: Option<String>,
        ea_account_id: Option<String>,
        persona_id: Option<i64>,
    ) {
        self.ea_default_nickname.clone_from(&ea_nickname);
        self.ea_account_id = ea_account_id;
        self.persona_id = persona_id;
        if self.nickname_input.trim().is_empty()
            && let Some(name) = ea_nickname
        {
            self.nickname_input = name;
        }
    }

    /// Applies one [`SettingsMessage`] and returns requested side effects.
    pub fn apply(&mut self, msg: SettingsMessage) -> Vec<SettingsEffect> {
        match msg {
            SettingsMessage::NicknameChanged(val) => {
                self.nickname_input = val;
                Vec::new()
            }
            SettingsMessage::SaveNickname => {
                let trimmed = self.nickname_input.trim();
                let persisted = (!trimmed.is_empty()).then(|| trimmed.to_owned());
                self.avatar_feedback = Some("Nickname saved.".to_owned());
                vec![SettingsEffect::PersistNickname(persisted)]
            }
            SettingsMessage::PickAvatarClicked => vec![SettingsEffect::OpenAvatarFilePicker],
            SettingsMessage::AvatarPicked(Ok(path)) => vec![SettingsEffect::ProcessAvatarFile(path)],
            SettingsMessage::AvatarPicked(Err(err)) => {
                if !err.is_empty() {
                    self.avatar_feedback = Some(err);
                }
                Vec::new()
            }
            SettingsMessage::AvatarProcessed(Ok(Some((ui_png, game_jpeg)))) => {
                self.avatar_ui_png = Some(ui_png);
                self.avatar_game_jpeg = Some(game_jpeg.clone());
                self.avatar_feedback = Some("Avatar updated.".to_owned());
                vec![SettingsEffect::SyncAvatarToHost(Some(game_jpeg))]
            }
            SettingsMessage::AvatarProcessed(Ok(None)) => {
                self.avatar_ui_png = None;
                self.avatar_game_jpeg = None;
                self.avatar_feedback = Some("Avatar removed.".to_owned());
                vec![SettingsEffect::SyncAvatarToHost(None)]
            }
            SettingsMessage::AvatarProcessed(Err(err)) => {
                self.avatar_feedback = Some(err);
                Vec::new()
            }
            SettingsMessage::RemoveAvatarClicked => {
                self.avatar_ui_png = None;
                self.avatar_game_jpeg = None;
                vec![
                    SettingsEffect::RemoveLocalAvatar,
                    SettingsEffect::SyncAvatarToHost(None),
                ]
            }
            SettingsMessage::ToggleAutoCheck(enabled) => {
                self.auto_check = enabled;
                vec![SettingsEffect::PersistAutoCheck(enabled)]
            }
            SettingsMessage::ReportBugClicked => vec![SettingsEffect::GenerateBugReport],
            SettingsMessage::BugReportGenerated(Ok(report)) => {
                self.bug_report_feedback =
                    Some("Redacted bug report copied to clipboard.".to_owned());
                vec![SettingsEffect::CopyToClipboard(report)]
            }
            SettingsMessage::BugReportGenerated(Err(err)) => {
                self.bug_report_feedback = Some(err);
                Vec::new()
            }
            SettingsMessage::OpenLogsFolder => vec![SettingsEffect::OpenLogsFolder],
        }
    }
}
