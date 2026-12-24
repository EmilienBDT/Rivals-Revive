//! Raw, unpolished `iced` views for the Rivals Revive desktop shell (`Host` | `Join` | `Settings`).
//!
//! Styling is intentionally kept minimal until every interactive workflow is wired and validated.

use iced::widget::{button, column, container, row, rule, scrollable, text};
use iced::{Alignment, Element, Length};
use rr_core::{CloseBehavior, FluentArg, ThemePreference};

use crate::state::{AppState, Message, Tab, UpdateBanner};

/// Renders the complete shell view: centered tab pills, optional update banner, and active tab.
#[must_use]
pub fn view(state: &AppState) -> Element<'_, Message> {
    let nav = container(
        row![
            tab_button(state, Tab::Host, "tab-host"),
            tab_button(state, Tab::Join, "tab-join"),
            tab_button(state, Tab::Settings, "tab-settings"),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .center_x(Length::Fill)
    .padding(12);

    let mut content = column![nav, rule::horizontal(1)].spacing(0);

    if let Some(banner) = &state.update_banner {
        content = content.push(update_banner_view(state, banner));
        content = content.push(rule::horizontal(1));
    }

    let body: Element<'_, Message> = match state.active_tab {
        Tab::Host => view_host_placeholder(state),
        Tab::Join => view_join_placeholder(state),
        Tab::Settings => view_settings(state),
    };

    let scrollable_body = scrollable(container(body).width(Length::Fill).padding(16));
    content.push(scrollable_body).into()
}

fn tab_button<'a>(state: &'a AppState, tab: Tab, label_key: &str) -> Element<'a, Message> {
    let active = state.active_tab == tab;
    let label = if active {
        format!("[ {} ]", state.i18n.t(label_key))
    } else {
        state.i18n.t(label_key)
    };
    let btn = button(text(label)).padding([6, 14]);
    if active {
        btn.into()
    } else {
        btn.on_press(Message::SelectTab(tab)).into()
    }
}

fn update_banner_view<'a>(
    state: &'a AppState,
    banner: &'a UpdateBanner,
) -> Element<'a, Message> {
    let msg = state.i18n.t_args(
        "settings-updates-available",
        &[("version", FluentArg::from(banner.version.clone()))],
    );
    container(
        row![
            text(msg).width(Length::Fill),
            button(text(state.i18n.t("action-close"))).on_press(Message::DismissUpdateBanner),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([8, 16])
    .into()
}

fn view_host_placeholder(state: &AppState) -> Element<'_, Message> {
    column![
        text(state.i18n.t("tab-host")).size(20),
        text(state.i18n.t("host-visibility-label")),
        text(format!(
            "{} — {}",
            state.i18n.t("host-status-stopped"),
            state.i18n.t("app-tagline")
        )),
    ]
    .spacing(10)
    .into()
}

fn view_join_placeholder(state: &AppState) -> Element<'_, Message> {
    column![
        text(state.i18n.t("tab-join")).size(20),
        text(state.i18n.t("join-public-title")),
        text(state.i18n.t("join-status-disconnected")),
    ]
    .spacing(10)
    .into()
}

fn view_settings(state: &AppState) -> Element<'_, Message> {
    let (name, version, author, license) = AppState::app_metadata();
    let logs_path = state.paths.logs_dir().display().to_string();

    let theme_row = row![
        theme_button(state, ThemePreference::System, "settings-theme-system"),
        theme_button(state, ThemePreference::Light, "settings-theme-light"),
        theme_button(state, ThemePreference::Dark, "settings-theme-dark"),
    ]
    .spacing(8);

    let close_row = row![
        close_button(
            state,
            CloseBehavior::MinimizeToTray,
            "settings-close-minimize-tray"
        ),
        close_button(state, CloseBehavior::Exit, "settings-close-exit"),
    ]
    .spacing(8);

    let mut updates_col = column![
        text(state.i18n.t("settings-updates-title")).size(16),
        button(text(state.i18n.t("settings-updates-check-now")))
            .on_press_maybe((!state.checking_updates).then_some(Message::CheckUpdatesManual)),
    ]
    .spacing(8);

    if let Some(status_text) = &state.update_status_text {
        updates_col = updates_col.push(text(status_text));
    }

    let mut root = column![
        text(state.i18n.t("settings-personalization-title")).size(16),
        text(state.i18n.t("settings-theme-label")),
        theme_row,
        text(state.i18n.t("settings-close-behavior-label")),
        close_row,
        rule::horizontal(1),
        updates_col,
        rule::horizontal(1),
        text(state.i18n.t("settings-info-title")).size(16),
        text(format!("{name} v{version} — {author} ({license})")),
        text(state.i18n.t_args(
            "settings-info-logs-location",
            &[("path", FluentArg::from(logs_path))]
        )),
        text(state.i18n.t("settings-info-security-title")),
        text(state.i18n.t("settings-info-security-body")),
    ]
    .spacing(10);

    if let Some(err) = &state.last_shell_error {
        root = root.push(rule::horizontal(1));
        root = root.push(text(err));
    }

    root.into()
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
