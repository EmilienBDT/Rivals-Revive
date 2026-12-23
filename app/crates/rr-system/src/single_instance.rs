//! Single-instance enforcement backed by a Win32 Named Mutex
//! (`Local\RivalsReviveSingleInstance`) and an auto-reset wakeup event so a
//! second launch immediately restores and focuses the existing window.

use std::time::Duration;

use crate::error::SystemError;

/// Default Win32 Named Mutex enforcing one running Rivals Revive instance per user session.
pub const DEFAULT_INSTANCE_MUTEX: &str = r"Local\RivalsReviveSingleInstance";
/// Default Win32 auto-reset event signaled by a second instance to restore the primary window.
pub const DEFAULT_WAKE_EVENT: &str = r"Local\RivalsReviveWakeEvent";

/// Result of attempting to acquire the single-instance lock at startup.
#[derive(Debug)]
pub enum InstanceAcquisition {
    /// This process is the primary instance and holds the RAII guard until exit.
    Primary(SingleInstanceGuard),
    /// Another instance is already running (and was signaled when possible).
    AlreadyRunning {
        /// `true` if the wakeup signal was delivered to the primary instance.
        signaled_existing: bool,
    },
}

/// RAII handle owning the single-instance lock and wakeup event.
#[derive(Debug)]
pub struct SingleInstanceGuard {
    inner: PlatformGuard,
}

impl SingleInstanceGuard {
    /// Acquires the default Rivals Revive single-instance guard.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::SingleInstance`] if creating OS synchronization objects fails.
    pub fn acquire() -> Result<InstanceAcquisition, SystemError> {
        Self::acquire_named(DEFAULT_INSTANCE_MUTEX, DEFAULT_WAKE_EVENT)
    }

    /// Acquires a named single-instance guard and associated wakeup event.
    ///
    /// # Errors
    ///
    /// Returns [`SystemError::SingleInstance`] if names are empty or OS creation fails.
    pub fn acquire_named(
        mutex_name: &str,
        wake_event_name: &str,
    ) -> Result<InstanceAcquisition, SystemError> {
        if mutex_name.trim().is_empty() || wake_event_name.trim().is_empty() {
            return Err(SystemError::SingleInstance(
                "single-instance mutex and event names must be non-empty".to_owned(),
            ));
        }
        platform::acquire(mutex_name, wake_event_name).map(|acq| match acq {
            PlatformAcquisition::Primary(inner) => InstanceAcquisition::Primary(Self { inner }),
            PlatformAcquisition::AlreadyRunning { signaled_existing } => {
                InstanceAcquisition::AlreadyRunning { signaled_existing }
            }
        })
    }

    /// Blocks up to `timeout` waiting for a secondary launch to signal window restoration.
    /// Returns `true` when woken by a signal, or `false` on timeout.
    #[must_use]
    pub fn wait_for_activation_signal(&self, timeout: Duration) -> bool {
        platform::wait_for_signal(&self.inner, timeout)
    }
}

enum PlatformAcquisition {
    Primary(PlatformGuard),
    AlreadyRunning { signaled_existing: bool },
}

#[cfg(windows)]
use win_instance::{PlatformGuard, platform};

#[cfg(not(windows))]
use fallback_instance::{PlatformGuard, platform};

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_instance {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{EVENT_MODIFY_STATE, OpenEventW, SetEvent};
    use windows::core::PCWSTR;

    use super::PlatformAcquisition;

    #[derive(Debug)]
    pub struct PlatformGuard {
        mutex: HANDLE,
        wake_event: HANDLE,
    }

    // SAFETY: Win32 kernel mutex/event handles are safe to transfer across threads.
    unsafe impl Send for PlatformGuard {}
    // SAFETY: Operations on these kernel handles (`WaitForSingleObject`, `CloseHandle`) are thread-safe.
    unsafe impl Sync for PlatformGuard {}

    impl Drop for PlatformGuard {
        fn drop(&mut self) {
            if !self.wake_event.is_invalid() {
                // SAFETY: Valid handle created by `CreateEventW`.
                let _ = unsafe { CloseHandle(self.wake_event) };
            }
            if !self.mutex.is_invalid() {
                // SAFETY: Valid handle created by `CreateMutexW`.
                let _ = unsafe { CloseHandle(self.mutex) };
            }
        }
    }

    pub mod platform {
        use std::time::Duration;

        use windows::Win32::Foundation::{
            CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0,
        };
        use windows::Win32::System::Threading::{CreateEventW, CreateMutexW, WaitForSingleObject};
        use windows::core::PCWSTR;

        use super::{PlatformAcquisition, PlatformGuard, signal_existing_event};
        use crate::error::SystemError;

        pub fn acquire(
            mutex_name: &str,
            wake_event_name: &str,
        ) -> Result<PlatformAcquisition, SystemError> {
            let mutex_w: Vec<u16> = mutex_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let event_w: Vec<u16> = wake_event_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: Valid NUL-terminated UTF-16 name and default security attributes.
            let mutex =
                unsafe { CreateMutexW(None, false, PCWSTR(mutex_w.as_ptr())) }.map_err(|err| {
                    SystemError::SingleInstance(format!("CreateMutexW failed: {err}"))
                })?;
            // SAFETY: Immediate check of thread-local Win32 last error after CreateMutexW.
            let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;

            if already_exists {
                // SAFETY: Release duplicate handle immediately before signaling primary instance.
                let _ = unsafe { CloseHandle(mutex) };
                let signaled_existing = signal_existing_event(&event_w);
                return Ok(PlatformAcquisition::AlreadyRunning { signaled_existing });
            }

            // SAFETY: Creates an auto-reset, initially non-signaled event for wakeup signaling.
            let wake_event =
                match unsafe { CreateEventW(None, false, false, PCWSTR(event_w.as_ptr())) } {
                    Ok(handle) => handle,
                    Err(err) => {
                        // SAFETY: Clean up mutex handle if event creation fails.
                        let _ = unsafe { CloseHandle(mutex) };
                        return Err(SystemError::SingleInstance(format!(
                            "CreateEventW failed: {err}"
                        )));
                    }
                };

            Ok(PlatformAcquisition::Primary(PlatformGuard {
                mutex,
                wake_event,
            }))
        }

        pub fn wait_for_signal(guard: &PlatformGuard, timeout: Duration) -> bool {
            let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: Valid auto-reset event handle owned by `guard`.
            unsafe { WaitForSingleObject(guard.wake_event, ms) == WAIT_OBJECT_0 }
        }
    }

    fn signal_existing_event(event_w: &[u16]) -> bool {
        // SAFETY: Valid NUL-terminated UTF-16 event name.
        let Ok(handle) =
            (unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(event_w.as_ptr())) })
        else {
            return false;
        };
        // SAFETY: Valid handle opened with `EVENT_MODIFY_STATE`.
        let signaled = unsafe { SetEvent(handle) }.is_ok();
        // SAFETY: Closing handle opened above.
        let _ = unsafe { CloseHandle(handle) };
        signaled
    }
}

#[cfg(not(windows))]
mod fallback_instance {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Condvar, Mutex, OnceLock};

    use super::PlatformAcquisition;

    type Registry = Mutex<BTreeMap<String, Arc<(Mutex<bool>, Condvar)>>>;

    fn registry() -> &'static Registry {
        static REG: OnceLock<Registry> = OnceLock::new();
        REG.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    #[derive(Debug)]
    pub struct PlatformGuard {
        key: String,
        signal: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Drop for PlatformGuard {
        fn drop(&mut self) {
            if let Ok(mut reg) = registry().lock() {
                let _ = reg.remove(&self.key);
            }
        }
    }

    pub mod platform {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;

        use super::{PlatformAcquisition, PlatformGuard, registry};
        use crate::error::SystemError;

        pub fn acquire(
            mutex_name: &str,
            wake_event_name: &str,
        ) -> Result<PlatformAcquisition, SystemError> {
            let key = format!("{mutex_name}::{wake_event_name}");
            let mut reg = registry().lock().map_err(|_| {
                SystemError::SingleInstance("instance registry poisoned".to_owned())
            })?;
            if let Some(signal) = reg.get(&key) {
                let signaled_existing = if let Ok(mut flag) = signal.0.lock() {
                    *flag = true;
                    signal.1.notify_one();
                    true
                } else {
                    false
                };
                return Ok(PlatformAcquisition::AlreadyRunning { signaled_existing });
            }
            let signal = Arc::new((Mutex::new(false), Condvar::new()));
            reg.insert(key.clone(), Arc::clone(&signal));
            Ok(PlatformAcquisition::Primary(PlatformGuard { key, signal }))
        }

        pub fn wait_for_signal(guard: &PlatformGuard, timeout: Duration) -> bool {
            let Ok(flag) = guard.signal.0.lock() else {
                return false;
            };
            if *flag {
                drop(flag);
                if let Ok(mut reset) = guard.signal.0.lock() {
                    *reset = false;
                }
                return true;
            }
            let Ok((mut flag, _)) = guard
                .signal
                .1
                .wait_timeout_while(flag, timeout, |signaled| !*signaled)
            else {
                return false;
            };
            if *flag {
                *flag = false;
                true
            } else {
                false
            }
        }
    }
}
