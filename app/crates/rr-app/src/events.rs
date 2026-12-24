//! Event bridge forwarding system tray commands and single-instance wakeup signals
//! into `iced::Subscription` without busy-polling.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use iced::Subscription;
use iced::futures::SinkExt as _;
use iced::stream;
use rr_core::LoggingHandle;
use rr_system::SingleInstanceGuard;
use tokio::sync::mpsc;

use crate::tray::TrayCommand;

/// External OS/tray event delivered to the `iced` Elm loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellEvent {
    /// Action triggered from the Windows system tray icon or menu.
    Tray(TrayCommand),
    /// A secondary instance attempted to start and requested restoring this window.
    ExternalWakeup,
}

struct ShellChannels {
    tray_rx: Option<mpsc::UnboundedReceiver<TrayCommand>>,
    wake_rx: Option<mpsc::UnboundedReceiver<()>>,
    stop_flag: Arc<AtomicBool>,
}

static SHELL_CHANNELS: OnceLock<Mutex<ShellChannels>> = OnceLock::new();
static TRAY_SENDER: OnceLock<mpsc::UnboundedSender<TrayCommand>> = OnceLock::new();
static WAKE_SENDER: OnceLock<mpsc::UnboundedSender<()>> = OnceLock::new();
static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static LOGGING_HANDLE: OnceLock<LoggingHandle> = OnceLock::new();

/// Installs the process-wide [`LoggingHandle`] used for redacted bug reports.
pub fn install_logging_handle(handle: LoggingHandle) {
    let _ = LOGGING_HANDLE.set(handle);
}

/// Returns a cloned handle to the installed [`LoggingHandle`], if initialized.
#[must_use]
pub fn logging_handle() -> Option<LoggingHandle> {
    LOGGING_HANDLE.get().cloned()
}

fn ensure_channels() -> (
    mpsc::UnboundedSender<TrayCommand>,
    mpsc::UnboundedSender<()>,
    Arc<AtomicBool>,
) {
    let _ = SHELL_CHANNELS.get_or_init(|| {
        let (tray_tx, tray_rx) = mpsc::unbounded_channel();
        let (wake_tx, wake_rx) = mpsc::unbounded_channel();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let _ = TRAY_SENDER.set(tray_tx);
        let _ = WAKE_SENDER.set(wake_tx);
        let _ = STOP_FLAG.set(Arc::clone(&stop_flag));
        Mutex::new(ShellChannels {
            tray_rx: Some(tray_rx),
            wake_rx: Some(wake_rx),
            stop_flag,
        })
    });

    let tray_tx = TRAY_SENDER.get().cloned().unwrap_or_else(|| mpsc::unbounded_channel().0);
    let wake_tx = WAKE_SENDER.get().cloned().unwrap_or_else(|| mpsc::unbounded_channel().0);
    let stop_flag = STOP_FLAG
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    (tray_tx, wake_tx, stop_flag)
}

/// Initializes (idempotently) and returns the sender used by [`crate::tray::SystemTray`].
#[must_use]
pub fn tray_command_sender() -> mpsc::UnboundedSender<TrayCommand> {
    ensure_channels().0
}

/// Signals background shell listener threads (e.g. single-instance wakeup) to stop cleanly.
pub fn signal_shutdown() {
    if let Some(flag) = STOP_FLAG.get() {
        flag.store(true, Ordering::Release);
    }
}

/// Spawns the lightweight background thread waiting on the OS single-instance wakeup event.
pub fn start_wakeup_listener(guard: SingleInstanceGuard) {
    let (_, wake_tx, stop_flag) = ensure_channels();
    let _ = thread::Builder::new()
        .name("rr-wakeup-listener".to_owned())
        .spawn(move || {
            let guard = guard;
            while !stop_flag.load(Ordering::Acquire) {
                if guard.wait_for_activation_signal(Duration::from_millis(250)) {
                    let _ = wake_tx.send(());
                }
            }
        });
}

/// Returns the `iced::Subscription` listening for tray commands and secondary-launch wakeups.
pub fn shell_events_subscription() -> Subscription<ShellEvent> {
    let _ = ensure_channels();
    Subscription::run(shell_event_stream)
}

fn shell_event_stream() -> impl iced::futures::Stream<Item = ShellEvent> {
    stream::channel(64, async |mut output| {
        let (mut tray_rx, mut wake_rx, stop_flag) = {
            let Some(cell) = SHELL_CHANNELS.get() else {
                return;
            };
            let Ok(mut guard) = cell.lock() else {
                return;
            };
            (
                guard.tray_rx.take(),
                guard.wake_rx.take(),
                Arc::clone(&guard.stop_flag),
            )
        };

        while !stop_flag.load(Ordering::Acquire) {
            tokio::select! {
                tray_ev = recv_opt(&mut tray_rx) => {
                    match tray_ev {
                        Some(cmd) => {
                            if output.send(ShellEvent::Tray(cmd)).await.is_err() {
                                break;
                            }
                        }
                        None => tray_rx = None,
                    }
                }
                wake_ev = recv_opt(&mut wake_rx) => {
                    match wake_ev {
                        Some(()) => {
                            if output.send(ShellEvent::ExternalWakeup).await.is_err() {
                                break;
                            }
                        }
                        None => wake_rx = None,
                    }
                }
            }
            if tray_rx.is_none() && wake_rx.is_none() {
                break;
            }
        }
    })
}

async fn recv_opt<T>(rx: &mut Option<mpsc::UnboundedReceiver<T>>) -> Option<T> {
    match rx {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}
