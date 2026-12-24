//! Raw, unpolished `iced` shell view wiring `Host`, `Join`, and `Settings` tabs.

use iced::widget::{button, column, container, row, rule, scrollable, text};
use iced::{Alignment, Element, Length};
use rr_core::FluentArg;

use crate::selectable_text::selectable_text;
use crate::state::{AppState, Message, Tab, UpdateBanner};

/// Renders the complete shell view: centered tab bar, optional update banner, and active tab.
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
        Tab::Host => crate::view_host::view_host(state),
        Tab::Join => crate::view_join::view_join(state),
        Tab::Settings => crate::view_settings::view_settings(state),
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
            selectable_text(msg).width(Length::Fill),
            button(text(state.i18n.t("action-close"))).on_press(Message::DismissUpdateBanner),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([8, 16])
    .into()
}
