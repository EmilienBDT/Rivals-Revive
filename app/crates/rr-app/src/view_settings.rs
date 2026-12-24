//! Raw, unpolished `iced` view for the Settings tab (Profile, Updates, Customization, Info).

use iced::widget::{button, checkbox, column, image, row, rule, text, text_input};
use iced::{Alignment, Element, Length};
use rr_core::{CloseBehavior, FluentArg, ThemePreference};

use crate::join::format_local_datetime_hm;
use crate::selectable_text::selectable_text;
use crate::settings::SettingsMessage;
use crate::state::{AppState, Message};

/// Renders the complete Settings tab.
#[must_use]
pub fn view_settings(state: &AppState) -> Element<'_, Message> {
    let (name, version, author, license) = AppState::app_metadata();
    let logs_path = state.paths.logs_dir().display().to_string();
    let locale = state.i18n.active_locale();

    let mut root = column![
        view_profile_section(state),
        rule::horizontal(1),
        view_updates_section(state, locale),
        rule::horizontal(1),
        view_customization_section(state),
        rule::horizontal(1),
        selectable_text("Info & Data Security").size(16),
        selectable_text(format!("{name} v{version} · Author: {author} · License: {license}")),
        row![
            button(text("Report a Bug"))
                .on_press(Message::Settings(SettingsMessage::ReportBugClicked)),
            button(text("Open Logs Folder"))
                .on_press(Message::Settings(SettingsMessage::OpenLogsFolder)),
        ]
        .spacing(8),
        selectable_text(state.i18n.t_args(
            "settings-info-logs-location",
            &[("path", FluentArg::from(logs_path))]
        )),
        selectable_text(state.i18n.t("settings-info-security-body")),
    ]
    .spacing(10);

    if let Some(feedback) = &state.settings.bug_report_feedback {
        root = root.push(selectable_text(feedback));
    }
    if let Some(err) = &state.last_shell_error {
        root = root.push(rule::horizontal(1));
        root = root.push(selectable_text(err));
    }

    root.into()
}

fn view_profile_section(state: &AppState) -> Element<'_, Message> {
    let settings = &state.settings;
    let avatar: Element<'_, Message> = if let Some(png_bytes) = &settings.avatar_ui_png {
        image(image::Handle::from_bytes(png_bytes.clone()))
            .width(Length::Fixed(44.0))
            .height(Length::Fixed(44.0))
            .into()
    } else {
        let name = settings.effective_display_name();
        let initials: String = name.chars().take(2).collect::<String>().to_ascii_uppercase();
        selectable_text(format!("({initials})")).size(18).into()
    };

    let mut section = column![
        selectable_text("Profile").size(16),
        row![
            avatar,
            column![
                selectable_text("Nickname (independent from EA)"),
                text_input("", &settings.nickname_input)
                    .on_input(|val| Message::Settings(SettingsMessage::NicknameChanged(val)))
                    .on_submit(Message::Settings(SettingsMessage::SaveNickname)),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Save")).on_press(Message::Settings(SettingsMessage::SaveNickname)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            button(text("Add / Change Avatar"))
                .on_press(Message::Settings(SettingsMessage::PickAvatarClicked)),
            button(text("Remove"))
                .on_press_maybe(settings.avatar_ui_png.is_some().then_some(Message::Settings(SettingsMessage::RemoveAvatarClicked))),
        ]
        .spacing(8),
    ]
    .spacing(8);

    if let Some(feedback) = &settings.avatar_feedback {
        section = section.push(selectable_text(feedback));
    }

    section.into()
}

fn view_updates_section<'a>(state: &'a AppState, locale: &'a str) -> Element<'a, Message> {
    let last_checked = state.settings.last_checked_unix.map_or_else(
        || "--".to_owned(),
        |ts| format_local_datetime_hm(ts, locale),
    );
    let mut col = column![
        selectable_text("Updates").size(16),
        checkbox(state.settings.auto_check)
            .label("Automatic update checks (notify once per version)")
            .on_toggle(|enabled| Message::Settings(SettingsMessage::ToggleAutoCheck(enabled))),
        row![
            button(text("Check Now"))
                .on_press_maybe((!state.checking_updates).then_some(Message::CheckUpdatesManual)),
            selectable_text(format!("Last checked: {last_checked}")),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    if let Some(status_text) = &state.update_status_text {
        col = col.push(selectable_text(status_text));
    }
    col.into()
}

fn view_customization_section(state: &AppState) -> Element<'_, Message> {
    column![
        selectable_text("Customization").size(16),
        selectable_text(state.i18n.t("settings-theme-label")),
        row![
            theme_button(state, ThemePreference::System, "settings-theme-system"),
            theme_button(state, ThemePreference::Light, "settings-theme-light"),
            theme_button(state, ThemePreference::Dark, "settings-theme-dark"),
        ]
        .spacing(8),
        selectable_text(state.i18n.t("settings-close-behavior-label")),
        row![
            close_button(
                state,
                CloseBehavior::MinimizeToTray,
                "settings-close-minimize-tray"
            ),
            close_button(state, CloseBehavior::Exit, "settings-close-exit"),
        ]
        .spacing(8),
    ]
    .spacing(8)
    .into()
}

fn theme_button<'a>(
    state: &'a AppState,
    pref: ThemePreference,
    label_key: &str,
) -> Element<'a, Message> {
    let selected = state.config.appearance.theme == pref;
    let label = if selected {
        format!("* {}", state.i18n.t(label_key))
    } else {
        state.i18n.t(label_key)
    };
    button(text(label))
        .on_press(Message::SetThemePreference(pref))
        .into()
}

fn close_button<'a>(
    state: &'a AppState,
    behavior: CloseBehavior,
    label_key: &str,
) -> Element<'a, Message> {
    let selected = state.config.appearance.close_behavior == behavior;
    let label = if selected {
        format!("* {}", state.i18n.t(label_key))
    } else {
        state.i18n.t(label_key)
    };
    button(text(label))
        .on_press(Message::SetCloseBehavior(behavior))
        .into()
}
