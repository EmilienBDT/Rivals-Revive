//! Internationalization (i18n) powered by Project Fluent.
//!
//! English (`en`) is embedded at compile time as the authoritative fallback
//! catalog so the standalone executable always works regardless of the working
//! directory. Additional locales (`fr`, `es`, `zh`, `ru`, `ja`) can be supplied
//! either from disk or embedded later, with automatic OS locale detection on
//! first launch and seamless per-key fallback to English.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use unic_langid::LanguageIdentifier;

use crate::CoreError;

/// Default fallback locale shipped with the application.
pub const DEFAULT_LOCALE: &str = "en";

/// Embedded English Fluent catalog compiled directly into `rr-core`.
pub const EN_FTL: &str = include_str!("../../../assets/locales/en.ftl");

/// Roadmap locales intended to be supported as community translations arrive.
pub const PLANNED_LOCALES: &[&str] = &["en", "fr", "es", "zh", "ru", "ja"];

/// Typed interpolation argument accepted by [`I18n::t_args`].
#[derive(Debug, Clone, PartialEq)]
pub enum FluentArg<'a> {
    /// Text string argument.
    Str(Cow<'a, str>),
    /// Signed integer argument.
    Int(i64),
    /// Unsigned integer argument.
    Uint(u64),
    /// Floating-point numeric argument.
    Float(f64),
}

impl<'a> FluentArg<'a> {
    fn to_fluent_value(&self) -> FluentValue<'a> {
        match self {
            Self::Str(s) => FluentValue::String(s.clone()),
            Self::Int(i) => FluentValue::from(*i),
            Self::Uint(u) => FluentValue::from(*u),
            Self::Float(f) => FluentValue::from(*f),
        }
    }
}

impl<'a> From<&'a str> for FluentArg<'a> {
    fn from(value: &'a str) -> Self {
        Self::Str(Cow::Borrowed(value))
    }
}

impl From<String> for FluentArg<'_> {
    fn from(value: String) -> Self {
        Self::Str(Cow::Owned(value))
    }
}

impl From<i64> for FluentArg<'_> {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<u64> for FluentArg<'_> {
    fn from(value: u64) -> Self {
        Self::Uint(value)
    }
}

impl From<u32> for FluentArg<'_> {
    fn from(value: u32) -> Self {
        Self::Uint(u64::from(value))
    }
}

impl From<u16> for FluentArg<'_> {
    fn from(value: u16) -> Self {
        Self::Uint(u64::from(value))
    }
}

impl From<usize> for FluentArg<'_> {
    fn from(value: usize) -> Self {
        Self::Uint(value as u64)
    }
}

impl From<f64> for FluentArg<'_> {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

/// Normalizes a raw OS or user-supplied locale string into a canonical `BCP-47` tag.
///
/// Handles POSIX encodings/modifiers (`.UTF-8`, `@euro`) and underscores
/// (`fr_FR` -> `fr-FR`). Returns `None` for empty or malformed tags.
#[must_use]
pub fn normalize_locale_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let without_encoding = trimmed.split('.').next().unwrap_or(trimmed);
    let without_modifier = without_encoding
        .split('@')
        .next()
        .unwrap_or(without_encoding);
    let hyphenated = without_modifier.replace('_', "-");

    let langid: LanguageIdentifier = hyphenated.parse().ok()?;
    Some(langid.to_string())
}

/// Detects the active operating system locale and normalizes it as a `BCP-47` tag.
#[must_use]
pub fn detect_system_locale() -> Option<String> {
    let raw = sys_locale::get_locale()?;
    normalize_locale_tag(&raw)
}

/// Strictly validates a `Fluent` (`.ftl`) catalog source and returns all top-level message IDs.
///
/// Rejects syntax errors and duplicate message identifiers.
///
/// # Errors
///
/// Returns [`CoreError::I18n`] if parsing fails or duplicate message IDs exist.
pub fn validate_ftl_source(source: &str) -> Result<Vec<String>, CoreError> {
    let resource = FluentResource::try_new(source.to_owned()).map_err(|(_, errors)| {
        let summary = errors
            .iter()
            .map(|err| format!("{err:?}"))
            .collect::<Vec<_>>()
            .join("; ");
        CoreError::I18n(format!("FTL syntax error(s): {summary}"))
    })?;

    let langid: LanguageIdentifier = DEFAULT_LOCALE
        .parse()
        .map_err(|err| CoreError::I18n(format!("invalid default locale: {err}")))?;
    let mut bundle = FluentBundle::new_concurrent(vec![langid]);
    bundle.set_use_isolating(false);
    bundle.add_resource(resource).map_err(|errors| {
        let summary = errors
            .iter()
            .map(|err| format!("{err:?}"))
            .collect::<Vec<_>>()
            .join("; ");
        CoreError::I18n(format!("FTL resource error(s): {summary}"))
    })?;

    Ok(extract_message_ids(source))
}

fn extract_message_ids(source: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in source.lines() {
        // Top-level Fluent message entries begin in column 0 with an ASCII letter.
        let Some(first) = line.chars().next() else {
            continue;
        };
        if !first.is_ascii_alphabetic() {
            continue;
        }
        if let Some((candidate, _rest)) = line.split_once('=') {
            let id = candidate.trim_end();
            if !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                ids.push(id.to_owned());
            }
        }
    }
    ids
}

fn build_bundle(
    locale_tag: &str,
    source: &str,
) -> Result<(String, FluentBundle<FluentResource>), CoreError> {
    let canonical = normalize_locale_tag(locale_tag)
        .ok_or_else(|| CoreError::I18n(format!("invalid locale tag '{locale_tag}'")))?;
    let langid: LanguageIdentifier = canonical
        .parse()
        .map_err(|err| CoreError::I18n(format!("invalid locale '{canonical}': {err}")))?;
    let resource = FluentResource::try_new(source.to_owned()).map_err(|(_, errors)| {
        let summary = errors
            .iter()
            .map(|err| format!("{err:?}"))
            .collect::<Vec<_>>()
            .join("; ");
        CoreError::I18n(format!("FTL syntax error(s) in '{canonical}': {summary}"))
    })?;

    let mut bundle = FluentBundle::new_concurrent(vec![langid]);
    bundle.set_use_isolating(false);
    bundle.add_resource(resource).map_err(|errors| {
        let summary = errors
            .iter()
            .map(|err| format!("{err:?}"))
            .collect::<Vec<_>>()
            .join("; ");
        CoreError::I18n(format!("FTL resource error(s) in '{canonical}': {summary}"))
    })?;

    Ok((canonical, bundle))
}

fn match_available_locale(
    bundles: &BTreeMap<String, FluentBundle<FluentResource>>,
    candidate: &str,
) -> Option<String> {
    let normalized = normalize_locale_tag(candidate)?;
    if bundles.contains_key(&normalized) {
        return Some(normalized);
    }

    let langid: LanguageIdentifier = normalized.parse().ok()?;
    let primary = langid.language.as_str();
    if bundles.contains_key(primary) {
        return Some(primary.to_owned());
    }

    bundles
        .keys()
        .find(|available| {
            available
                .parse::<LanguageIdentifier>()
                .is_ok_and(|id| id.language.as_str() == primary)
        })
        .cloned()
}

/// Thread-safe internationalization catalog supporting per-key fallback to English.
pub struct I18n {
    active_locale: String,
    bundles: BTreeMap<String, FluentBundle<FluentResource>>,
}

impl fmt::Debug for I18n {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("I18n")
            .field("active_locale", &self.active_locale)
            .field("available_locales", &self.available_locales())
            .finish_non_exhaustive()
    }
}

impl I18n {
    /// Initializes localization using the embedded catalogs and the current OS locale.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::I18n`] if the embedded English catalog fails to parse.
    pub fn new(configured_locale: Option<&str>) -> Result<Self, CoreError> {
        let system_locale = detect_system_locale();
        Self::from_selection(configured_locale, system_locale.as_deref())
    }

    /// Initializes localization using the embedded catalogs and an explicit OS locale hint.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::I18n`] if the embedded English catalog fails to parse.
    pub fn from_selection(
        configured_locale: Option<&str>,
        os_locale: Option<&str>,
    ) -> Result<Self, CoreError> {
        Self::with_catalogs(configured_locale, os_locale, &[(DEFAULT_LOCALE, EN_FTL)])
    }

    /// Builds an [`I18n`] instance from arbitrary `(locale_tag, ftl_source)` catalogs.
    ///
    /// The `"en"` fallback catalog must be present. Locale resolution order is:
    /// `configured_locale` -> `os_locale` -> `"en"`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::I18n`] if any catalog is malformed, contains duplicate
    /// keys, or if the mandatory `"en"` fallback catalog is missing.
    pub fn with_catalogs(
        configured_locale: Option<&str>,
        os_locale: Option<&str>,
        catalogs: &[(&str, &str)],
    ) -> Result<Self, CoreError> {
        let mut bundles = BTreeMap::new();
        for (locale_tag, source) in catalogs {
            let (canonical, bundle) = build_bundle(locale_tag, source)?;
            bundles.insert(canonical, bundle);
        }

        if !bundles.contains_key(DEFAULT_LOCALE) {
            return Err(CoreError::I18n(format!(
                "mandatory fallback catalog '{DEFAULT_LOCALE}' is missing"
            )));
        }

        let active_locale = configured_locale
            .and_then(|tag| match_available_locale(&bundles, tag))
            .or_else(|| os_locale.and_then(|tag| match_available_locale(&bundles, tag)))
            .unwrap_or_else(|| DEFAULT_LOCALE.to_owned());

        Ok(Self {
            active_locale,
            bundles,
        })
    }

    /// Loads the embedded English catalog and overlays any valid `*.ftl` files found in `locales_dir`.
    ///
    /// If `locales_dir` does not exist, only the embedded English catalog is loaded.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] on unreadable directory/files or [`CoreError::I18n`]
    /// if a discovered `.ftl` file fails validation.
    pub fn load_from_dir(
        locales_dir: &Path,
        configured_locale: Option<&str>,
        os_locale: Option<&str>,
    ) -> Result<Self, CoreError> {
        let mut owned_catalogs: BTreeMap<String, String> = BTreeMap::new();
        owned_catalogs.insert(DEFAULT_LOCALE.to_owned(), EN_FTL.to_owned());

        if locales_dir.is_dir() {
            let entries = fs::read_dir(locales_dir).map_err(|source| CoreError::Io {
                path: locales_dir.to_path_buf(),
                source,
            })?;
            for entry in entries {
                let entry = entry.map_err(|source| CoreError::Io {
                    path: locales_dir.to_path_buf(),
                    source,
                })?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let is_ftl = path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("ftl"));
                if !is_ftl {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(canonical) = normalize_locale_tag(stem) else {
                    continue;
                };
                let contents = fs::read_to_string(&path).map_err(|source| CoreError::Io {
                    path: path.clone(),
                    source,
                })?;
                owned_catalogs.insert(canonical, contents);
            }
        }

        let refs: Vec<(&str, &str)> = owned_catalogs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        Self::with_catalogs(configured_locale, os_locale, &refs)
    }

    /// Returns the canonical active locale tag.
    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_locale
    }

    /// Returns the sorted list of loaded locale tags.
    #[must_use]
    pub fn available_locales(&self) -> Vec<&str> {
        self.bundles.keys().map(String::as_str).collect()
    }

    /// Returns `true` if `key` is defined in the active locale or the English fallback.
    #[must_use]
    pub fn has_key(&self, key: &str) -> bool {
        self.lookup_bundle_with_key(key).is_some()
    }

    /// Translates `key` without arguments, falling back to English and then to `key`.
    #[must_use]
    pub fn t(&self, key: &str) -> String {
        self.format_message(key, None)
    }

    /// Translates `key` with named interpolation arguments, falling back to English and then to `key`.
    #[must_use]
    pub fn t_args(&self, key: &str, args: &[(&str, FluentArg<'_>)]) -> String {
        let mut fluent_args = FluentArgs::with_capacity(args.len());
        for (name, value) in args {
            fluent_args.set(*name, value.to_fluent_value());
        }
        self.format_message(key, Some(&fluent_args))
    }

    fn lookup_bundle_with_key(&self, key: &str) -> Option<&FluentBundle<FluentResource>> {
        if let Some(active) = self.bundles.get(&self.active_locale)
            && active
                .get_message(key)
                .and_then(|msg| msg.value())
                .is_some()
        {
            return Some(active);
        }

        if self.active_locale != DEFAULT_LOCALE
            && let Some(fallback) = self.bundles.get(DEFAULT_LOCALE)
            && fallback
                .get_message(key)
                .and_then(|msg| msg.value())
                .is_some()
        {
            return Some(fallback);
        }

        None
    }

    fn format_message(&self, key: &str, args: Option<&FluentArgs<'_>>) -> String {
        let Some(bundle) = self.lookup_bundle_with_key(key) else {
            return key.to_owned();
        };
        let Some(pattern) = bundle.get_message(key).and_then(|msg| msg.value()) else {
            return key.to_owned();
        };

        let mut errors = Vec::new();
        bundle
            .format_pattern(pattern, args, &mut errors)
            .into_owned()
    }
}
