//! Windows System Tray integration (`tray-icon`) with localized tooltip and Open / Quit menu.

use std::fmt;

use rr_core::I18n;

/// Commands emitted by clicking the tray icon or selecting a context menu item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    /// Restore and focus the main Rivals Revive window.
    OpenWindow,
    /// Cleanly shut down servers/redirects and exit the application.
    QuitApp,
}

/// High-level runtime status reflected in the system tray tooltip.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrayStatus {
    /// Neither hosting nor connected to a server.
    #[default]
    Idle,
    /// Local server is running.
    Hosting,
    /// Connected to a remote host server.
    Connected,
}

/// Builds the localized tooltip displayed when hovering over the system tray icon.
#[must_use]
pub fn tray_tooltip_text(status: TrayStatus, i18n: &I18n) -> String {
    let app_name = i18n.t("app-name");
    let status_key = match status {
        TrayStatus::Idle => "tray-status-idle",
        TrayStatus::Hosting => "tray-status-hosting",
        TrayStatus::Connected => "tray-status-connected",
    };
    format!("{app_name} — {}", i18n.t(status_key))
}

#[cfg(windows)]
mod platform {
    use std::fmt;

    use rr_core::I18n;
    use tokio::sync::mpsc;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    use super::{TrayCommand, TrayStatus, tray_tooltip_text};
    use crate::icons;

    /// Active Windows system tray handle removed automatically when dropped.
    pub struct SystemTray {
        tray: TrayIcon,
    }

    impl fmt::Debug for SystemTray {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SystemTray").finish_non_exhaustive()
        }
    }

    impl SystemTray {
        /// Creates the system tray icon, menu (`Open` / `Quit`), and forwards events to `tx`.
        ///
        /// # Errors
        ///
        /// Returns a diagnostic string if the icon cannot be decoded or tray creation fails.
        pub fn create(
            i18n: &I18n,
            tx: mpsc::UnboundedSender<TrayCommand>,
        ) -> Result<Self, String> {
            let (rgba, width, height) = icons::decode_tray_icon_rgba()
                .ok_or_else(|| "failed to decode embedded tray icon PNG".to_owned())?;
            let icon = Icon::from_rgba(rgba, width, height)
                .map_err(|err| format!("failed to build tray icon: {err}"))?;

            let menu = Menu::new();
            let open_item = MenuItem::new(i18n.t("tray-open"), true, None);
            let quit_item = MenuItem::new(i18n.t("tray-quit"), true, None);
            let open_id = open_item.id().clone();
            let quit_id = quit_item.id().clone();

            menu.append(&open_item)
                .map_err(|err| format!("failed to append tray Open item: {err}"))?;
            menu.append(&PredefinedMenuItem::separator())
                .map_err(|err| format!("failed to append tray separator: {err}"))?;
            menu.append(&quit_item)
                .map_err(|err| format!("failed to append tray Quit item: {err}"))?;

            let click_tx = tx.clone();
            TrayIconEvent::set_event_handler(Some(move |event| match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => {
                    let _ = click_tx.send(TrayCommand::OpenWindow);
                }
                _ => {}
            }));

            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
                if event.id == open_id {
                    let _ = tx.send(TrayCommand::OpenWindow);
                } else if event.id == quit_id {
                    let _ = tx.send(TrayCommand::QuitApp);
                }
            })));

            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip(tray_tooltip_text(TrayStatus::Idle, i18n))
                .with_icon(icon)
                .build()
                .map_err(|err| format!("failed to initialize system tray: {err}"))?;

            Ok(Self { tray })
        }

        /// Updates the tray icon tooltip to reflect the latest application status.
        pub fn set_status(&self, status: TrayStatus, i18n: &I18n) {
            let _ = self
                .tray
                .set_tooltip(Some(tray_tooltip_text(status, i18n)));
        }
    }

    impl Drop for SystemTray {
        fn drop(&mut self) {
            TrayIconEvent::set_event_handler(None::<fn(TrayIconEvent)>);
            MenuEvent::set_event_handler(None);
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::fmt;

    use rr_core::I18n;
    use tokio::sync::mpsc;

    use super::{TrayCommand, TrayStatus};

    /// No-op system tray stub for non-Windows builds.
    pub struct SystemTray;

    impl fmt::Debug for SystemTray {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("SystemTray").finish()
        }
    }

    impl SystemTray {
        /// No-op constructor on non-Windows targets.
        ///
        /// # Errors
        ///
        /// Never fails on non-Windows targets.
        pub fn create(
            _i18n: &I18n,
            _tx: mpsc::UnboundedSender<TrayCommand>,
        ) -> Result<Self, String> {
            Ok(Self)
        }

        /// No-op tooltip updater on non-Windows targets.
        pub fn set_status(&self, _status: TrayStatus, _i18n: &I18n) {}
    }
}

pub use platform::SystemTray;

thread_local! {
    static LOCAL_TRAY: std::cell::RefCell<Option<SystemTray>> = const { std::cell::RefCell::new(None) };
}

/// Stores the active [`SystemTray`] handle on the UI main thread so tooltips can
/// be updated safely without crossing thread boundaries.
pub fn install_local_tray(tray: SystemTray) {
    LOCAL_TRAY.with(|slot| {
        *slot.borrow_mut() = Some(tray);
    });
}

/// Updates the tooltip on the main-thread [`SystemTray`], if installed.
pub fn update_local_tooltip(status: TrayStatus, i18n: &I18n) {
    LOCAL_TRAY.with(|slot| {
        if let Some(tray) = slot.borrow().as_ref() {
            tray.set_status(status, i18n);
        }
    });
}

/// Drops the main-thread [`SystemTray`] handle immediately so the icon disappears on exit.
pub fn clear_local_tray() {
    LOCAL_TRAY.with(|slot| {
        let _ = slot.borrow_mut().take();
    });
}

impl fmt::Display for TrayStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => f.write_str("idle"),
            Self::Hosting => f.write_str("hosting"),
            Self::Connected => f.write_str("connected"),
        }
    }
}
