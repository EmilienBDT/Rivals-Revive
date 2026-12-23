//! Startup progress state machine and cooperative shutdown token.

use tokio::sync::watch;

/// Ordered phases reported during server startup and shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartupPhase {
    /// Server is stopped.
    Stopped,
    /// Validating configuration and probing local listener ports.
    CheckingPorts,
    /// Loading or generating the local `OTG3` `TLS 1.1` certificate.
    PreparingCert,
    /// Binding the encrypted `iroh` P2P/DERP endpoint.
    StartingIroh,
    /// Binding local `Redirector`, `Blaze/ByteVault`, and `QoS` listeners.
    BindingListeners,
    /// Registering with the Cloudflare Worker directory (when configured).
    RegisteringWorker,
    /// Server is running and ready to accept connections.
    Running,
    /// Graceful shutdown is in progress.
    Stopping,
    /// Startup or runtime encountered an error.
    Error,
}

/// Snapshot emitted over `watch::Receiver<LifecycleSnapshot>` for the UI/CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleSnapshot {
    /// Current lifecycle phase.
    pub phase: StartupPhase,
    /// Optional human-readable progress detail.
    pub detail: Option<String>,
    /// Error summary when `phase == StartupPhase::Error`.
    pub error: Option<String>,
    /// Whether the reported error can be resolved by the user directly.
    pub user_fixable: bool,
}

impl Default for LifecycleSnapshot {
    fn default() -> Self {
        Self::new(StartupPhase::Stopped, None)
    }
}

impl LifecycleSnapshot {
    /// Builds a non-error lifecycle snapshot.
    #[must_use]
    pub fn new(phase: StartupPhase, detail: Option<String>) -> Self {
        Self {
            phase,
            detail,
            error: None,
            user_fixable: false,
        }
    }

    /// Builds an error lifecycle snapshot carrying actionability metadata.
    #[must_use]
    pub fn error(message: impl Into<String>, user_fixable: bool) -> Self {
        Self {
            phase: StartupPhase::Error,
            detail: None,
            error: Some(message.into()),
            user_fixable,
        }
    }
}

/// Lightweight cooperative cancellation token backed by `tokio::sync::watch`.
#[derive(Debug, Clone)]
pub struct ShutdownToken {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl Default for ShutdownToken {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownToken {
    /// Creates an active (non-cancelled) shutdown token.
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, rx }
    }

    /// Signals cancellation to all clones waiting on [`ShutdownToken::cancelled`].
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if [`ShutdownToken::cancel`] has already been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Waits asynchronously until [`ShutdownToken::cancel`] is invoked.
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        let _ = self.rx.changed().await;
    }
}
