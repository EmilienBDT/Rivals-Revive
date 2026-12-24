//! Raw, unpolished `iced` view for the Join tab matching the finalized section order:
//! 1. Session Browser & Launch
//! 2. Public Servers (search, Official first, max 5 per page, 60s auto-refresh)
//! 3. Join Private Server (no input placeholders, show/hide + icon-only copy)

use iced::widget::{button, column, container, row, rule, text, text_input};
use iced::{Alignment, Element, Length};
use rr_api_types::ServerStatus;
use rr_network::PingStatus;

use crate::join::{
    JoinConnectionStatus, JoinMessage, JoinState, SessionSelection, format_local_time_hm,
};
use crate::selectable_text::selectable_text;
use crate::state::{AppState, Message};

/// Widget ID attached to the FPS Cap input so blur commits the preview cleanly.
pub const FPS_CAP_INPUT_ID: &str = "join-fps-cap-input";

/// Renders the complete Join tab in finalized section order.
#[must_use]
pub fn view_join(state: &AppState) -> Element<'_, Message> {
    let join = &state.join;
    column![
        view_session_browser(state, join),
        rule::horizontal(1),
        view_public_servers(state, join),
        rule::horizontal(1),
        view_join_private(join),
    ]
    .spacing(12)
    .into()
}

fn view_session_browser<'a>(state: &'a AppState, join: &'a JoinState) -> Element<'a, Message> {
    let refresh_label = if join.sessions_refresh_cooldown_secs > 0 {
        format!("Refresh ({}s)", join.sessions_refresh_cooldown_secs)
    } else {
        "Refresh".to_owned()
    };
    let can_refresh = join.is_connected() && join.sessions_refresh_cooldown_secs == 0;
    let connected_to_local = matches!(
        &join.connection,
        JoinConnectionStatus::Connected(snap) if snap.is_local_host
    );

    let mut header_actions = row![].spacing(6);
    if state.host.is_running() && !connected_to_local {
        header_actions = header_actions.push(
            button(text("Join My Hosted Server"))
                .on_press(Message::Join(JoinMessage::JoinLocalHostClicked)),
        );
    }
    header_actions = header_actions.push(
        button(text(refresh_label)).on_press_maybe(
            can_refresh.then_some(Message::Join(JoinMessage::RefreshSessionsClicked)),
        ),
    );
    if join.is_connected() {
        header_actions = header_actions.push(
            button(text("Disconnect")).on_press(Message::Join(JoinMessage::DisconnectClicked)),
        );
    }

    let mut section = column![
        row![
            column![
                selectable_text("Session Browser & Launch").size(16),
                selectable_text("Choose a session before starting Need for Speed Rivals"),
            ]
            .width(Length::Fill),
            header_actions,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    section = section.push(view_connection_status(join));
    section = section.push(view_session_quick_choices(join));

    if matches!(
        join.selected_session,
        SessionSelection::NewPublic | SessionSelection::NewPrivate
    ) {
        section = section.push(view_new_session_form(join));
    }

    if let JoinConnectionStatus::Connected(snap) = &join.connection {
        section = section.push(view_connected_players(snap));

        let public_sessions: Vec<_> = snap.sessions.iter().filter(|s| s.is_public).collect();
        let private_sessions: Vec<_> = snap.sessions.iter().filter(|s| !s.is_public).collect();

        if public_sessions.is_empty() {
            section = section.push(selectable_text("No active public sessions."));
        } else {
            for session in public_sessions {
                section = section.push(view_session_card(join, session, false));
            }
        }

        if !private_sessions.is_empty() {
            section = section.push(rule::horizontal(1));
            section = section.push(selectable_text("Private Sessions").size(14));
            for session in private_sessions {
                section = section.push(view_session_card(join, session, true));
            }
        }
    }

    let adv_label = if join.show_advanced_launch {
        "Hide Advanced Options"
    } else {
        "Advanced Options"
    };
    section = section.push(
        row![
            button(text("Launch Game"))
                .on_press_maybe(join.is_connected().then_some(Message::Join(JoinMessage::LaunchGameClicked))),
            button(text(adv_label))
                .on_press(Message::Join(JoinMessage::ToggleAdvancedLaunch)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );

    if join.show_advanced_launch {
        section = section.push(view_advanced_launch(join));
    }

    if let Some(feedback) = &join.launch_feedback {
        section = section.push(selectable_text(feedback));
    }

    section.into()
}

fn view_session_card<'a>(
    join: &'a JoinState,
    session: &'a rr_api_types::WireSessionSummary,
    is_private: bool,
) -> Element<'a, Message> {
    let selected = join.selected_session == SessionSelection::Existing(session.gid);
    let select_label = if selected { "Selected ✓" } else { "Select" };
    let visibility_tag = if is_private { " [Private]" } else { "" };
    let mut card = column![
        row![
            selectable_text(format!(
                "{} #{}{visibility_tag} · {}/{}",
                session.name, session.gid, session.player_count, session.max_players
            ))
            .width(Length::Fill),
            button(text(select_label)).on_press(Message::Join(JoinMessage::SelectSession(
                SessionSelection::Existing(session.gid)
            ))),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(4);

    let mut players_row = row![].spacing(8);
    for player in &session.players {
        let initials = avatar_initials(&player.display_name);
        let host_tag = if player.is_host { " [Host]" } else { "" };
        players_row = players_row.push(selectable_text(format!(
            "({initials}) {}{host_tag}",
            player.display_name
        )));
    }
    card = card.push(players_row);

    if is_private {
        if let Some(host_pw) = session.host_password.as_deref() {
            let revealed = join.show_host_session_password_gids.contains(&session.gid);
            let shown_pw = if revealed { host_pw } else { "••••••••" };
            let eye_label = if revealed { "Hide" } else { "Show" };
            let copied = matches!(join.copied_host_session_password, Some((gid, s)) if gid == session.gid && s > 0);
            let copy_label = if copied { "✓" } else { "⧉" };
            let is_editing = join.editing_host_password_gid == Some(session.gid);

            let mut host_row = row![
                selectable_text(format!("Password: {shown_pw}")).width(Length::Fill),
                button(text(eye_label))
                    .on_press(Message::Join(JoinMessage::ToggleShowHostSessionPassword(session.gid))),
                button(text(copy_label))
                    .on_press(Message::Join(JoinMessage::CopyHostSessionPassword(session.gid))),
            ]
            .spacing(6)
            .align_y(Alignment::Center);
            if !is_editing {
                host_row = host_row.push(
                    button(text("Change"))
                        .on_press(Message::Join(JoinMessage::StartEditHostSessionPassword(session.gid))),
                );
            }
            card = card.push(host_row);

            if is_editing {
                let edit_eye = if join.show_edit_host_password { "Hide" } else { "Show" };
                let save_btn = button(text("Save")).on_press_maybe(
                    (!join.updating_host_password)
                        .then_some(Message::Join(JoinMessage::SaveHostSessionPassword(session.gid))),
                );
                card = card.push(
                    row![
                        text_input("", join.edit_host_password_input.as_str())
                            .secure(!join.show_edit_host_password)
                            .on_input(|val| {
                                Message::Join(JoinMessage::EditHostSessionPasswordChanged(val))
                            })
                            .width(Length::Fill),
                        button(text(edit_eye))
                            .on_press(Message::Join(JoinMessage::ToggleShowEditHostSessionPassword)),
                        save_btn,
                        button(text("Cancel"))
                            .on_press(Message::Join(JoinMessage::CancelEditHostSessionPassword)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }
        } else if selected {
            let eye_label = if join.show_join_session_password { "Hide" } else { "Show" };
            let copy_label = if join.copied_join_session_password_secs > 0 { "✓" } else { "⧉" };
            card = card.push(
                column![
                    selectable_text("Session Password"),
                    row![
                        text_input("", join.join_session_password.as_str())
                            .secure(!join.show_join_session_password)
                            .on_input(|val| Message::Join(JoinMessage::JoinSessionPasswordChanged(val)))
                            .width(Length::Fill),
                        button(text(eye_label))
                            .on_press(Message::Join(JoinMessage::ToggleShowJoinSessionPassword)),
                        button(text(copy_label))
                            .on_press(Message::Join(JoinMessage::CopyJoinSessionPassword)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                ]
                .spacing(4),
            );
        }
    }

    container(card).padding(8).into()
}

fn view_connected_players(snap: &crate::join::ConnectedServerSnapshot) -> Element<'_, Message> {
    let mut online_block =
        column![selectable_text(format!("Connected Players ({})", snap.online_players))].spacing(4);
    if snap.players.is_empty() {
        online_block = online_block.push(selectable_text("No players listed yet."));
    } else {
        for player in &snap.players {
            let initials = avatar_initials(&player.display_name);
            let you_tag = if player.peer_slot == snap.local_peer_slot && snap.local_peer_slot != 0 {
                " (You)"
            } else {
                ""
            };
            let status_text = match (player.in_game, player.session_gid) {
                (true, Some(gid)) => format!("In Session #{gid}"),
                (true, None) => "In Game".to_owned(),
                (false, _) => "In Lobby".to_owned(),
            };
            online_block = online_block.push(selectable_text(format!(
                "({initials}) {}{you_tag} · {status_text}",
                player.display_name
            )));
        }
    }
    container(online_block).padding(8).into()
}

fn view_connection_status(join: &JoinState) -> Element<'_, Message> {
    let label = match &join.connection {
        JoinConnectionStatus::Disconnected => "Status: Disconnected".to_owned(),
        JoinConnectionStatus::Connecting(name) => format!("Connecting to {name}..."),
        JoinConnectionStatus::Connected(snap) => {
            format!("Connected to {}", snap.server_name)
        }
        JoinConnectionStatus::Blocked(msg) | JoinConnectionStatus::Error(msg) => msg.clone(),
    };
    selectable_text(label).into()
}

fn view_session_quick_choices(join: &JoinState) -> Element<'_, Message> {
    row![
        choice_button("Auto (First Available)", SessionSelection::Auto, join.selected_session),
        choice_button("+ New Public Session", SessionSelection::NewPublic, join.selected_session),
        choice_button("+ New Private Session", SessionSelection::NewPrivate, join.selected_session),
    ]
    .spacing(6)
    .into()
}

fn view_new_session_form(join: &JoinState) -> Element<'_, Message> {
    let name_col = column![
        selectable_text("Session Name (optional)"),
        text_input("", &join.new_session_name)
            .on_input(|val| Message::Join(JoinMessage::NewSessionNameChanged(val))),
    ]
    .spacing(4)
    .width(Length::Fill);

    if join.selected_session == SessionSelection::NewPrivate {
        let eye_label = if join.show_new_session_password {
            "Hide"
        } else {
            "Show"
        };
        let copy_label = if join.copied_new_session_password_secs > 0 {
            "✓"
        } else {
            "⧉"
        };
        let pwd_col = column![
            selectable_text("Session Password"),
            row![
                text_input("", join.new_session_password.as_str())
                    .secure(!join.show_new_session_password)
                    .on_input(|val| Message::Join(JoinMessage::NewSessionPasswordChanged(val)))
                    .width(Length::Fill),
                button(text(eye_label))
                    .on_press(Message::Join(JoinMessage::ToggleShowNewSessionPassword)),
                button(text(copy_label))
                    .on_press(Message::Join(JoinMessage::CopyNewSessionPassword)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(4)
        .width(Length::Fill);
        return row![name_col, pwd_col].spacing(10).into();
    }

    name_col.into()
}

fn view_advanced_launch(join: &JoinState) -> Element<'_, Message> {
    let fps_col = column![
        selectable_text("FPS Cap"),
        text_input("", &join.fps_cap_input)
            .id(iced::widget::Id::new(FPS_CAP_INPUT_ID))
            .on_input(|val| Message::Join(JoinMessage::FpsCapChanged(val)))
            .on_submit(Message::Join(JoinMessage::CommitFpsCap)),
        selectable_text(join.fps_preview_text()),
    ]
    .spacing(4)
    .width(Length::Fill);

    let args_col = column![
        selectable_text("Custom Arguments"),
        text_input("", &join.custom_args)
            .on_input(|val| Message::Join(JoinMessage::CustomArgsChanged(val))),
    ]
    .spacing(4)
    .width(Length::Fill);

    let mut col = column![row![fps_col, args_col].spacing(10)].spacing(6);
    if let Some(err) = &join.fps_cap_error {
        col = col.push(selectable_text(err));
    }
    container(col).padding(8).into()
}

fn view_public_servers<'a>(state: &'a AppState, join: &'a JoinState) -> Element<'a, Message> {
    let locale = state.i18n.active_locale();
    let last_text = join.last_public_refresh_unix.map_or_else(
        || "--:--".to_owned(),
        |ts| format_local_time_hm(ts, locale),
    );
    let refresh_label = if join.public_refresh_cooldown_secs > 0 {
        format!("Refresh ({}s)", join.public_refresh_cooldown_secs)
    } else {
        "Refresh".to_owned()
    };
    let can_refresh = join.public_refresh_cooldown_secs == 0 && !join.loading_public;

    let mut section = column![
        row![
            column![
                selectable_text("Public Servers").size(16),
                selectable_text(format!("Auto-refresh every minute · Last: {last_text}")),
            ]
            .width(Length::Fill),
            button(text(refresh_label))
                .on_press_maybe(can_refresh.then_some(Message::Join(JoinMessage::RefreshPublicClicked))),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        text_input("Search server name...", &join.search_query)
            .on_input(|val| Message::Join(JoinMessage::SearchChanged(val))),
    ]
    .spacing(8);

    if let Some(err) = &join.public_error {
        section = section.push(selectable_text(format!("Directory error: {err}")));
    }

    let page_items = join.page_slice();
    if page_items.is_empty() {
        section = section.push(selectable_text(if join.loading_public {
            "Loading public servers..."
        } else {
            "No public servers available."
        }));
    } else {
        for srv in page_items {
            section = section.push(view_server_row(srv));
        }
    }

    let total_pages = join.total_pages();
    let current = join.current_page.clamp(1, total_pages);
    let mut pager = row![
        button(text("<")).on_press_maybe(
            (current > 1).then_some(Message::Join(JoinMessage::SelectPage(current - 1)))
        ),
        page_button(1, current),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    if total_pages >= 2 {
        pager = pager.push(page_button(2, current));
    }
    pager = pager.push(
        text_input("1", &join.custom_page_input)
            .width(Length::Fixed(52.0))
            .on_input(|val| Message::Join(JoinMessage::CustomPageInputChanged(val)))
            .on_submit(Message::Join(JoinMessage::CommitCustomPage)),
    );
    if total_pages > 2 {
        pager = pager.push(page_button(total_pages, current));
    }
    pager = pager.push(
        button(text(">")).on_press_maybe(
            (current < total_pages).then_some(Message::Join(JoinMessage::SelectPage(current + 1)))
        ),
    );

    section.push(container(pager).center_x(Length::Fill)).into()
}

fn view_server_row(srv: &rr_client::PublicServerListing) -> Element<'_, Message> {
    let official_tag = if srv.entry.official { " [Official]" } else { "" };
    let players_text = if srv.entry.max_players == 0 {
        format!("{}", srv.entry.current_players)
    } else {
        format!("{}/{}", srv.entry.current_players, srv.entry.max_players)
    };
    let ping_text = match srv.ping {
        Some(PingStatus::Reachable { rtt_ms }) => format!("{rtt_ms} ms"),
        _ => "--".to_owned(),
    };
    let action: Element<'_, Message> = match srv.entry.status {
        ServerStatus::Online => {
            let id = srv.entry.id.clone();
            button(text("Join"))
                .on_press(Message::Join(JoinMessage::JoinPublicClicked(id)))
                .into()
        }
        ServerStatus::Full => selectable_text("Full").into(),
        ServerStatus::Offline | ServerStatus::Maintenance => selectable_text("Offline").into(),
    };

    container(
        row![
            column![
                selectable_text(format!("{}{official_tag}", srv.entry.name)),
                selectable_text(format!("{players_text} · {ping_text}")),
            ]
            .width(Length::Fill),
            action,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding(8)
    .into()
}

fn view_join_private(join: &JoinState) -> Element<'_, Message> {
    let eye_label = if join.show_private_password {
        "Hide"
    } else {
        "Show"
    };
    let copy_label = if join.copied_private_password_secs > 0 {
        "✓"
    } else {
        "⧉"
    };

    // Intentionally zero placeholders inside inputs in Join Private Server.
    let name_col = column![
        selectable_text("Server Name"),
        text_input("", &join.private_name)
            .on_input(|val| Message::Join(JoinMessage::PrivateNameChanged(val))),
    ]
    .spacing(4)
    .width(Length::Fill);

    let pwd_col = column![
        selectable_text("Password"),
        row![
            text_input("", join.private_password.as_str())
                .secure(!join.show_private_password)
                .on_input(|val| Message::Join(JoinMessage::PrivatePasswordChanged(val)))
                .width(Length::Fill),
            button(text(eye_label))
                .on_press(Message::Join(JoinMessage::ToggleShowPrivatePassword)),
            button(text(copy_label)).on_press(Message::Join(JoinMessage::CopyPrivatePassword)),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    ]
    .spacing(4)
    .width(Length::Fill);

    column![
        selectable_text("Join Private Server").size(16),
        row![name_col, pwd_col].spacing(10),
        button(text("Join Private")).on_press(Message::Join(JoinMessage::JoinPrivateClicked)),
    ]
    .spacing(8)
    .into()
}

fn choice_button(
    label: &'static str,
    target: SessionSelection,
    current: SessionSelection,
) -> Element<'static, Message> {
    let text_label = if target == current {
        format!("* {label}")
    } else {
        label.to_owned()
    };
    button(text(text_label))
        .on_press(Message::Join(JoinMessage::SelectSession(target)))
        .into()
}

fn page_button(page: usize, current: usize) -> Element<'static, Message> {
    let label = if page == current {
        format!("[{page}]")
    } else {
        page.to_string()
    };
    button(text(label))
        .on_press(Message::Join(JoinMessage::SelectPage(page)))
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
