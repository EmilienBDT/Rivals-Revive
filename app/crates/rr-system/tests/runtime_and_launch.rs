//! Tests for single-instance enforcement, EA App game launch planning,
//! UAC / Built-in Administrator classification, and Windows theme/locale detection.

use std::error::Error;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rr_system::{
    GameLaunchOptions, InstanceAcquisition, LaunchCommandPlan, LaunchPreflight, PrivilegeLevel,
    SingleInstanceGuard, SystemError, SystemTheme, classify_privilege_signals,
    detect_privilege_status, detect_system_locale, detect_system_theme, normalize_locale_tag,
    parse_and_validate_args, plan_game_launch, theme_from_apps_use_light_dword,
};

type TestResult = Result<(), Box<dyn Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn single_instance_blocks_second_instance_and_wakes_primary() -> TestResult {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mutex_name = format!(r"Local\RRTestMutex_{}_{nanos}_{seq}", std::process::id());
    let event_name = format!(r"Local\RRTestWake_{}_{nanos}_{seq}", std::process::id());

    let primary = match SingleInstanceGuard::acquire_named(&mutex_name, &event_name)? {
        InstanceAcquisition::Primary(guard) => guard,
        InstanceAcquisition::AlreadyRunning { .. } => {
            return Err("expected first acquire to succeed as Primary".into());
        }
    };

    match SingleInstanceGuard::acquire_named(&mutex_name, &event_name)? {
        InstanceAcquisition::AlreadyRunning { signaled_existing } => {
            assert!(signaled_existing);
        }
        InstanceAcquisition::Primary(_) => {
            return Err("expected second acquire to report AlreadyRunning".into());
        }
    }

    assert!(primary.wait_for_activation_signal(Duration::from_millis(250)));
    assert!(!primary.wait_for_activation_signal(Duration::from_millis(20)));

    drop(primary);

    // After releasing the primary guard, a new launch becomes primary cleanly.
    let reacquired = SingleInstanceGuard::acquire_named(&mutex_name, &event_name)?;
    assert!(matches!(reacquired, InstanceAcquisition::Primary(_)));
    Ok(())
}

#[test]
fn ea_launch_plan_enforces_preconditions_and_builds_advanced_options() -> TestResult {
    let ready = LaunchPreflight {
        server_connected: true,
        hosts_redirect_active: true,
        ea_app_running: true,
        game_already_running: false,
    };

    // Blocked when disconnected or hosts inactive.
    assert!(matches!(
        plan_game_launch(
            &LaunchPreflight {
                server_connected: false,
                ..ready
            },
            &GameLaunchOptions::default(),
            None,
            true,
        ),
        Err(SystemError::LaunchPrecondition(_))
    ));
    assert!(matches!(
        plan_game_launch(
            &LaunchPreflight {
                hosts_redirect_active: false,
                ..ready
            },
            &GameLaunchOptions::default(),
            None,
            true,
        ),
        Err(SystemError::LaunchPrecondition(_))
    ));

    // Already running short-circuits cleanly.
    assert_eq!(
        plan_game_launch(
            &LaunchPreflight {
                game_already_running: true,
                ..ready
            },
            &GameLaunchOptions::default(),
            None,
            true,
        )?,
        LaunchCommandPlan::AlreadyRunning
    );

    // EA App URI with FPS cap and custom args.
    let opts = GameLaunchOptions {
        offer_id: Some("1004776".to_owned()),
        fps_cap: Some(60),
        custom_args: "-RenderDevice.VSyncEnable 0 -custom \"hello world\"".to_owned(),
        allow_steam_fallback: false,
        prefer_direct_exe: false,
    };
    let plan = plan_game_launch(&ready, &opts, None, true)?;
    match plan {
        LaunchCommandPlan::EaAppUri {
            uri,
            offer_id,
            effective_args,
        } => {
            assert_eq!(offer_id, "1004776");
            assert!(uri.starts_with("origin2://game/launch?offerIds=1004776&cmdParams="));
            assert!(uri.contains("GameTime.MaxSimFps%2060"));
            assert!(effective_args.contains(&"hello world".to_owned()));
        }
        other => return Err(format!("expected EaAppUri, got {other:?}").into()),
    }

    // Steam fallback when EA App is absent.
    let steam_plan = plan_game_launch(
        &ready,
        &GameLaunchOptions {
            allow_steam_fallback: true,
            ..GameLaunchOptions::default()
        },
        None,
        false,
    )?;
    assert_eq!(
        steam_plan,
        LaunchCommandPlan::SteamUri {
            uri: "steam://rungameid/1262600".to_owned()
        }
    );

    // Direct exe mode.
    let exe_plan = plan_game_launch(
        &ready,
        &GameLaunchOptions {
            prefer_direct_exe: true,
            ..GameLaunchOptions::default()
        },
        Some(Path::new(r"C:\Jeux\NFS14.exe")),
        false,
    )?;
    assert!(matches!(
        exe_plan,
        LaunchCommandPlan::DirectExecutable { .. }
    ));

    // Injection rejected.
    assert!(parse_and_validate_args("-foo\n-bar").is_err());
    assert!(parse_and_validate_args("-unterminated \"quote").is_err());
    Ok(())
}

#[test]
fn ea_launch_plan_rejects_out_of_range_fps_cap() {
    let ready = LaunchPreflight {
        server_connected: true,
        hosts_redirect_active: true,
        ea_app_running: true,
        game_already_running: false,
    };
    assert!(
        plan_game_launch(
            &ready,
            &GameLaunchOptions {
                fps_cap: Some(15),
                ..GameLaunchOptions::default()
            },
            None,
            true,
        )
        .is_err()
    );
}

#[test]
fn privilege_classifier_covers_all_uac_and_builtin_admin_states() -> TestResult {
    let std_user = classify_privilege_signals(false, false, false);
    assert_eq!(std_user.level, PrivilegeLevel::StandardUser);
    assert!(!std_user.can_modify_system_files);
    assert!(std_user.needs_uac_elevation);

    let split_admin = classify_privilege_signals(false, false, true);
    assert_eq!(split_admin.level, PrivilegeLevel::UnelevatedAdmin);
    assert!(!split_admin.can_modify_system_files);
    assert!(split_admin.needs_uac_elevation);

    let elevated = classify_privilege_signals(true, false, false);
    assert_eq!(elevated.level, PrivilegeLevel::ElevatedAdmin);
    assert!(elevated.can_modify_system_files);
    assert!(!elevated.needs_uac_elevation);

    let builtin = classify_privilege_signals(false, true, false);
    assert_eq!(builtin.level, PrivilegeLevel::BuiltInAdministrator);
    assert!(builtin.is_builtin_administrator);
    assert!(builtin.can_modify_system_files);
    assert!(!builtin.needs_uac_elevation);

    // Live OS token query must succeed without error.
    let live = detect_privilege_status()?;
    assert!(matches!(
        live.level,
        PrivilegeLevel::StandardUser
            | PrivilegeLevel::UnelevatedAdmin
            | PrivilegeLevel::ElevatedAdmin
            | PrivilegeLevel::BuiltInAdministrator
    ));
    Ok(())
}

#[test]
fn theme_and_locale_normalization_and_live_windows_detection() {
    assert_eq!(theme_from_apps_use_light_dword(Some(0)), SystemTheme::Dark);
    assert_eq!(theme_from_apps_use_light_dword(Some(1)), SystemTheme::Light);
    assert_eq!(theme_from_apps_use_light_dword(None), SystemTheme::Light);

    assert_eq!(normalize_locale_tag(" fr_FR "), "fr-FR");
    assert_eq!(normalize_locale_tag(""), "en-US");

    let _theme = detect_system_theme();
    let locale = detect_system_locale();
    assert_ne!(locale, "");
}
