//! Raw, unpolished `iced` view for the Host tab following every finalized behavior rule.

use iced::widget::{button, column, container, progress_bar, row, rule, scrollable, text, text_input};
use iced::{Alignment, Element, Length};
use rr_api_types::ServerVisibility;
use rr_core::FluentArg;
use rr_server::{ServerStatusBadge, UserRemediation, format_uptime};

use crate::host::{ConsoleLevelFilter, HostMessage, HostState, PendingBanTarget};
use crate::selectable_text::selectable_text;
use crate::state::{AppState, Message};

/// Renders the complete Host tab.
#[must_use]
pub fn view_host(state: &AppState) -> Element<'_, Message> {
    let host = &state.host;
    let content = column![
        view_server_config(state, host),
        rule::horizontal(1),
        view_activity_and_sessions(state, host),
        rule::horizontal(1),
        view_console_section(host),
    ]
    .spacing(12);

    content.into()
}

fn view_server_config<'a>(state: &'a AppState, host: &'a HostState) -> Element<'a, Message> {
    let is_private = host.visibility == ServerVisibility::Private;
    let locked = host.is_running() || host.is_transitioning();

    let visibility_row = row![
        vis_button(
            state.i18n.t("host-visibility-public"),
            ServerVisibility::Public,
            host.visibility,
            locked
        ),
        vis_button(
            state.i18n.t("host-visibility-private"),
            ServerVisibility::Private,
            host.visibility,
            locked
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let name_input = text_input("", &host.server_name);
    let name_field = column![
        selectable_text(state.i18n.t("host-server-name-label")),
        if locked {
            name_input
        } else {
            name_input.on_input(|val| Message::Host(HostMessage::ServerNameChanged(val)))
        }
    ]
    .spacing(4)
    .width(Length::FillPortion(2));

    let max_input = text_input("0", &host.max_players_input);
    let max_field = column![
        selectable_text("Max Players (0 = Unlimited)"),
        if locked {
            max_input
        } else {
            max_input.on_input(|val| Message::Host(HostMessage::MaxPlayersChanged(val)))
        }
    ]
    .spacing(4)
    .width(Length::FillPortion(1));

    let mut section = column![
        row![selectable_text("Server Configuration").size(16).width(Length::Fill), visibility_row]
            .spacing(8)
            .align_y(Alignment::Center),
        row![name_field, max_field].spacing(10),
    ]
    .spacing(8);

    if is_private {
        let mut pwd_input = text_input("", host.password.as_str()).secure(!host.show_password);
        if !locked {
            pwd_input = pwd_input.on_input(|val| Message::Host(HostMessage::PasswordChanged(val)));
        }
        let eye_label = if host.show_password { "Hide" } else { "Show" };
        let copy_label = if host.copied_password_secs > 0 {
            "✓"
        } else {
            "⧉"
        };
        section = section.push(
            column![
                selectable_text("Password"),
                row![
                    pwd_input.width(Length::Fill),
                    button(text(eye_label)).on_press(Message::Host(HostMessage::ToggleShowPassword)),
                    button(text(copy_label)).on_press(Message::Host(HostMessage::CopyPassword)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(4),
        );
    }

    let action_row = build_action_row(state, host);
    section = section.push(action_row);

    if host.is_running() || host.is_transitioning() {
        section = section.push(progress_bar(0.0..=1.0, host.startup_progress()));
    }

    if host.confirm_stop_open {
        section = section.push(
            container(
                row![
                    selectable_text(state.i18n.t("host-stop-confirm")).width(Length::Fill),
                    button(text(state.i18n.t("label-no")))
                        .on_press(Message::Host(HostMessage::CancelStop)),
                    button(text("Stop")).on_press(Message::Host(HostMessage::ConfirmStop)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(8),
        );
    }

    if let Some(err) = &host.error {
        section = section.push(view_error_box(state, err));
    }

    if let Some(note) = &host.remediation_feedback {
        section = section.push(selectable_text(note));
    }

    section.into()
}

fn build_action_row<'a>(state: &'a AppState, host: &'a HostState) -> Element<'a, Message> {
    let mut actions = row![].spacing(10).align_y(Alignment::Center);

    if host.is_running() {
        actions = actions.push(
            button(text(state.i18n.t("host-stop-button")))
                .on_press(Message::Host(HostMessage::RequestStop)),
        );
        let refresh_label = if host.ping_cooldown_secs > 0 {
            format!("Refresh Ping ({}s)", host.ping_cooldown_secs)
        } else {
            "Refresh Ping".to_owned()
        };
        actions = actions.push(
            button(text(refresh_label)).on_press_maybe(
                (host.ping_cooldown_secs == 0)
                    .then_some(Message::Host(HostMessage::RefreshPingClicked)),
            ),
        );
        let status_label = match host.status_badge {
            ServerStatusBadge::Degraded => state.i18n.t("host-status-degraded"),
            _ => state.i18n.t("host-status-running"),
        };
        let ping_text = host
            .latest_ping_ms
            .map_or_else(|| "--".to_owned(), |ms| format!("{ms} ms"));
        actions = actions.push(selectable_text(format!(
            "{status_label} · Uptime {} · Ping {ping_text}",
            format_uptime(host.uptime_secs)
        )));
    } else if host.is_stopping() {
        actions = actions.push(button(text(state.i18n.t("host-stopping-button"))));
    } else if host.is_starting() {
        actions = actions.push(button(text(state.i18n.t("host-status-starting"))));
    } else {
        actions = actions.push(
            button(text(state.i18n.t("host-start-button")))
                .on_press(Message::Host(HostMessage::StartClicked)),
        );
        if host.stopped_notice_secs > 0 {
            actions = actions.push(selectable_text(state.i18n.t("host-status-stopped")));
        }
    }

    actions.into()
}

fn view_error_box<'a>(
    state: &'a AppState,
    err: &'a crate::host::HostErrorBanner,
) -> Element<'a, Message> {
    let mut buttons = row![
        button(text(state.i18n.t("host-open-logs")))
            .on_press(Message::Host(HostMessage::OpenLogsFolder)),
        button(text(state.i18n.t("action-retry")))
            .on_press(Message::Host(HostMessage::StartClicked)),
    ]
    .spacing(8);

    match err.remediation {
        UserRemediation::AllowFirewall => {
            buttons = buttons.push(
                button(text(state.i18n.t("host-fix-firewall")))
                    .on_press(Message::Host(HostMessage::FixFirewallClicked)),
            );
        }
        UserRemediation::CheckNetworkConnection
            if state.host.visibility == ServerVisibility::Public =>
        {
            buttons = buttons.push(
                button(text(state.i18n.t("host-switch-private")))
                    .on_press(Message::Host(HostMessage::SwitchToPrivateAndClearError)),
            );
        }
        _ => {}
    }

    let detail_note = if err.user_fixable {
        "Check the logs folder for technical details."
    } else {
        "Internal error — check the logs folder for technical details before reporting."
    };

    container(
        column![
            selectable_text(&err.summary),
            selectable_text(detail_note),
            buttons
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding(8)
    .into()
}

fn view_activity_and_sessions<'a>(
    state: &'a AppState,
    host: &'a HostState,
) -> Element<'a, Message> {
    let ban_toggle_label = if host.show_banlist {
        format!("Hide Banlist ({})", host.bans.len())
    } else {
        format!("Banlist ({})", host.bans.len())
    };

    let mut section = column![
        row![
            column![
                selectable_text("Activity & Sessions").size(16),
                selectable_text(format!(
                    "{} online · {} sessions",
                    host.online_players, host.active_sessions
                )),
            ]
            .width(Length::Fill),
            button(text(ban_toggle_label)).on_press(Message::Host(HostMessage::ToggleBanlist)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    if let Some(target) = &host.pending_ban {
        let prompt = state.i18n.t_args(
            "host-ban-confirm-simple",
            &[("player", FluentArg::from(target.display_name.clone()))],
        );
        section = section.push(
            container(
                row![
                    selectable_text(prompt).width(Length::Fill),
                    button(text(state.i18n.t("label-no")))
                        .on_press(Message::Host(HostMessage::CancelBan)),
                    button(text(state.i18n.t("host-action-ban")))
                        .on_press(Message::Host(HostMessage::ConfirmBan)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(8),
        );
    }

    if host.sessions.is_empty() {
        section = section.push(selectable_text("No active sessions."));
    } else {
        for session in &host.sessions {
            let mut card = column![
                row![
                    selectable_text(format!("{} #{}", session.name, session.gid)).width(Length::Fill),
                    selectable_text(format!("{}/{}", session.player_count, session.max_players)),
                ]
                .spacing(8),
            ]
            .spacing(4);

            for player in &session.players {
                let initials = avatar_initials(&player.display_name);
                let host_tag = if player.is_host { " [Host]" } else { "" };
                let target = PendingBanTarget {
                    uid: player.uid,
                    display_name: player.display_name.clone(),
                    ea_account_id: host.ea_account_id_for(player.uid),
                };
                card = card.push(
                    row![
                        selectable_text(format!("({initials})")),
                        selectable_text(format!("{}{host_tag}", player.display_name)).width(Length::Fill),
                        button(text(state.i18n.t("host-action-kick")))
                            .on_press(Message::Host(HostMessage::KickPlayer(player.uid))),
                        button(text(state.i18n.t("host-action-ban")))
                            .on_press(Message::Host(HostMessage::RequestBan(target))),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }

            section = section.push(container(card).padding(8));
        }
    }

    if host.show_banlist {
        section = section.push(view_banlist(state, host));
    }

    if !host.activity.is_empty() {
        section = section.push(selectable_text("Recent Activity").size(14));
        for event in host.activity.iter().rev().take(8) {
            let (_level, line) = event.to_console_line();
            section = section.push(selectable_text(line));
        }
    }

    section.into()
}

fn view_banlist<'a>(state: &'a AppState, host: &'a HostState) -> Element<'a, Message> {
    let mut col = column![selectable_text(state.i18n.t("host-banlist-title")).size(14)].spacing(6);
    if host.bans.is_empty() {
        col = col.push(selectable_text(state.i18n.t("host-banlist-empty")));
    } else {
        for ban in &host.bans {
            col = col.push(
                row![
                    selectable_text(format!("{} [{}]", ban.last_display_name, ban.ea_account_id))
                        .width(Length::Fill),
                    button(text(state.i18n.t("host-action-unban"))).on_press(Message::Host(
                        HostMessage::UnbanAccount(ban.ea_account_id.clone())
                    )),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
    }
    col.into()
}

fn view_console_section(host: &HostState) -> Element<'_, Message> {
    let toggle_label = if host.show_console { "Hide" } else { "Show" };
    let mut section = column![
        row![
            selectable_text("Console / History").size(16).width(Length::Fill),
            button(text(toggle_label)).on_press(Message::Host(HostMessage::ToggleConsole)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    if host.show_console {
        let copy_label = if host.copied_console_secs > 0 {
            "Copied ✓"
        } else {
            "Copy"
        };
        let controls = row![
            level_button("All", ConsoleLevelFilter::All, host.console_level),
            level_button("Info", ConsoleLevelFilter::Info, host.console_level),
            level_button("Warn", ConsoleLevelFilter::Warn, host.console_level),
            level_button("Error", ConsoleLevelFilter::Error, host.console_level),
            text_input("Search logs...", &host.console_search)
                .on_input(|val| Message::Host(HostMessage::ConsoleSearchChanged(val)))
                .width(Length::Fill),
            button(text("Clear")).on_press(Message::Host(HostMessage::ClearConsole)),
            button(text(copy_label)).on_press(Message::Host(HostMessage::CopyConsole)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let entries = host.filtered_console_entries();
        let mut lines = column![].spacing(2);
        if entries.is_empty() {
            lines = lines.push(selectable_text("No log entries."));
        } else {
            for entry in entries.iter().rev().take(200).rev() {
                lines = lines.push(selectable_text(entry.format_line()));
            }
        }

        section = section.push(controls);
        section = section.push(container(scrollable(lines).height(Length::Fixed(180.0))).padding(6));
    }

    section.into()
}

fn vis_button(
    label: String,
    target: ServerVisibility,
    current: ServerVisibility,
    locked: bool,
) -> Element<'static, Message> {
    let text_label = if target == current {
        format!("* {label}")
    } else {
        label
    };
    let btn = button(text(text_label));
    if locked || target == current {
        btn.into()
    } else {
        btn.on_press(Message::Host(HostMessage::SetVisibility(target)))
            .into()
    }
}

fn level_button(
    label: &'static str,
    target: ConsoleLevelFilter,
    current: ConsoleLevelFilter,
) -> Element<'static, Message> {
    let text_label = if target == current {
        format!("* {label}")
    } else {
        label.to_owned()
    };
    button(text(text_label))
        .on_press(Message::Host(HostMessage::SetConsoleLevel(target)))
        .into()
}

fn avatar_initials(name: &str) -> String {
    let initials: String = name.chars().take(2).collect();
    if initials.is_empty() {
        "?".to_owned()
    } else {
        initials.to_ascii_uppercase()
    }
}
