//! Integration tests for Project Fluent internationalization in `rr-core`.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rr_core::{
    CoreError, DEFAULT_LOCALE, EN_FTL, FluentArg, I18n, normalize_locale_tag, validate_ftl_source,
};

fn unique_temp_dir(label: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rivals-revive-i18n-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn embedded_en_ftl_parses_cleanly_and_contains_all_core_sections() {
    let ids = validate_ftl_source(EN_FTL).expect("en.ftl must parse with zero errors");
    let id_set: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    assert!(
        id_set.len() >= 100,
        "expected full catalog, got {}",
        id_set.len()
    );

    let required_keys = [
        // Shell & tabs & tray
        "app-name",
        "app-single-instance-title",
        "tab-host",
        "tab-join",
        "tab-settings",
        "tray-open",
        "tray-quit",
        // Host tab
        "host-visibility-public",
        "host-visibility-private",
        "host-start-button",
        "host-stop-button",
        "host-step-starting-iroh",
        "host-step-registering-worker",
        "host-status-running",
        "host-uptime-label",
        "host-ping-label",
        "host-ping-refresh",
        "host-players-count",
        "host-players-count-unlimited",
        "host-error-port-in-use",
        "host-error-port-in-use-fix",
        "host-error-firewall-blocked-fix",
        "host-activity-player-joined",
        "host-action-kick",
        "host-action-ban",
        "host-ban-confirm",
        "host-console-title",
        // Join tab
        "join-public-title",
        "join-public-refresh",
        "join-action-join",
        "join-action-full",
        "join-action-blocked",
        "join-private-title",
        "join-players-unlimited",
        "join-sessions-title",
        "join-session-auto",
        "join-session-create-public",
        "join-session-create-private",
        "join-status-connected",
        "join-error-hosts-permission-fix",
        "join-error-cert-trust-fix",
        "join-ready-banner",
        "join-launch-game-button",
        "join-launch-ea-args-label",
        // Settings tab
        "settings-profile-nickname-label",
        "settings-profile-avatar-add",
        "settings-updates-auto-check",
        "settings-updates-available",
        "settings-updates-admin-note",
        "settings-theme-system",
        "settings-close-minimize-tray",
        "settings-language-auto",
        "settings-info-version",
        "settings-info-author",
        "settings-info-license",
        "settings-info-logs-location",
        "settings-info-security-body",
    ];

    let i18n = I18n::from_selection(Some(DEFAULT_LOCALE), None).expect("build English i18n");
    for key in required_keys {
        assert!(id_set.contains(key), "missing key in en.ftl: {key}");
        assert!(i18n.has_key(key), "i18n.has_key failed for {key}");
    }
}

#[test]
fn resolves_plain_and_parameterized_messages_without_bidi_isolates() {
    let i18n = I18n::from_selection(None, None).expect("build default i18n");

    assert_eq!(i18n.t("app-name"), "Rivals Revive");
    assert_eq!(i18n.t("tab-host"), "Host");
    assert_eq!(i18n.t("tab-join"), "Join");
    assert_eq!(i18n.t("tab-settings"), "Settings");

    let players = i18n.t_args(
        "host-players-count",
        &[
            ("current", FluentArg::from(4u32)),
            ("max", FluentArg::from(12usize)),
        ],
    );
    assert_eq!(players, "Players: 4 / 12");

    let ping = i18n.t_args("host-ping-label", &[("ms", FluentArg::from(23i64))]);
    assert_eq!(ping, "Ping: 23 ms");

    let port_err = i18n.t_args(
        "host-error-port-in-use",
        &[("port", FluentArg::from(42127u16))],
    );
    assert_eq!(
        port_err,
        "Local port 42127 is already in use by another application."
    );

    let ban_prompt = i18n.t_args(
        "host-ban-confirm",
        &[
            ("player", FluentArg::from("Racer42")),
            ("ea_id", FluentArg::from("1000999888")),
        ],
    );
    assert_eq!(
        ban_prompt,
        "Ban Racer42 (EA ID: 1000999888) from this server?"
    );

    let update_msg = i18n.t_args(
        "settings-updates-available",
        &[("version", FluentArg::from("0.2.0"))],
    );
    assert!(update_msg.contains("0.2.0"));

    for rendered in [players, ping, port_err, ban_prompt, update_msg] {
        assert!(!rendered.contains('\u{2068}'));
        assert!(!rendered.contains('\u{2069}'));
    }
}

#[test]
fn missing_key_falls_back_to_key_name_without_panicking() {
    let i18n = I18n::from_selection(Some("en"), None).expect("build i18n");
    assert!(!i18n.has_key("does-not-exist"));
    assert_eq!(i18n.t("does-not-exist"), "does-not-exist");
    assert_eq!(
        i18n.t_args("does-not-exist", &[("x", FluentArg::from("y"))]),
        "does-not-exist"
    );
}

#[test]
fn normalizes_locale_tags_and_rejects_invalid() {
    assert_eq!(normalize_locale_tag("en-US").as_deref(), Some("en-US"));
    assert_eq!(
        normalize_locale_tag("fr_FR.UTF-8").as_deref(),
        Some("fr-FR")
    );
    assert_eq!(normalize_locale_tag("fr_FR@euro").as_deref(), Some("fr-FR"));
    assert_eq!(
        normalize_locale_tag("zh-Hans-CN").as_deref(),
        Some("zh-Hans-CN")
    );
    assert_eq!(normalize_locale_tag(""), None);
    assert_eq!(normalize_locale_tag("   "), None);
    assert_eq!(normalize_locale_tag("not valid!!"), None);
}

#[test]
fn first_launch_auto_selects_supported_os_locale_or_falls_back_to_en() {
    let embedded_only = I18n::from_selection(None, Some("fr-FR")).expect("fallback to en");
    assert_eq!(embedded_only.active_locale(), "en");
    assert_eq!(embedded_only.available_locales(), vec!["en"]);

    let fr_ftl = "tab-host = Héberger\ntab-join = Rejoindre\n";
    let auto_fr = I18n::with_catalogs(None, Some("fr-FR"), &[("en", EN_FTL), ("fr", fr_ftl)])
        .expect("auto select fr");
    assert_eq!(auto_fr.active_locale(), "fr");
    assert_eq!(auto_fr.available_locales(), vec!["en", "fr"]);

    let explicit_en =
        I18n::with_catalogs(Some("en"), Some("fr-FR"), &[("en", EN_FTL), ("fr", fr_ftl)])
            .expect("explicit en override");
    assert_eq!(explicit_en.active_locale(), "en");
}

#[test]
fn per_key_fallback_from_partial_locale_to_english() {
    let fr_ftl = "tab-host = Héberger\n";
    let i18n = I18n::with_catalogs(None, Some("fr_FR"), &[("en", EN_FTL), ("fr", fr_ftl)])
        .expect("partial fr catalog");

    assert_eq!(i18n.active_locale(), "fr");
    assert_eq!(i18n.t("tab-host"), "Héberger");
    assert_eq!(i18n.t("tab-settings"), "Settings");
    assert!(i18n.has_key("tab-settings"));
}

#[test]
fn load_from_dir_discovers_external_ftl_catalogs() {
    let dir = unique_temp_dir("locales").expect("create temp dir");
    fs::write(dir.join("fr.ftl"), "tab-host = Héberger\n").expect("write fr.ftl");
    fs::write(dir.join("notes.txt"), "ignored").expect("write notes.txt");

    let i18n = I18n::load_from_dir(&dir, None, Some("fr-FR")).expect("load locales dir");
    assert_eq!(i18n.active_locale(), "fr");
    assert_eq!(i18n.t("tab-host"), "Héberger");
    assert_eq!(i18n.t("tab-join"), "Join");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_invalid_ftl_syntax_and_duplicate_keys() {
    let bad_syntax = "broken-message = { $unclosed";
    assert!(matches!(
        validate_ftl_source(bad_syntax),
        Err(CoreError::I18n(_))
    ));

    let duplicate_keys = "dup-key = First\ndup-key = Second\n";
    assert!(matches!(
        validate_ftl_source(duplicate_keys),
        Err(CoreError::I18n(_))
    ));

    assert!(matches!(
        I18n::with_catalogs(None, None, &[("fr", "tab-host = Héberger\n")]),
        Err(CoreError::I18n(_))
    ));
}
