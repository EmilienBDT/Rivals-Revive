//! Secure user avatar/logo validation, metadata stripping, resizing, and local storage.
//!
//! Produces two clean artifacts from validated PNG, JPEG, or WebP inputs:
//! - A crisp `128x128` RGBA PNG (`profile_ui.png`) for the desktop interface.
//! - A `256x256` RGB JPEG (`profile_game.jpg`) strictly `<= 16 384` bytes using
//!   adaptive quality encoding so `ByteVault` responses always fit inside a single
//!   `TLS 1.1` record.

use std::fmt;
use std::fs::{self, File};
use std::io::{Cursor, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::{CompressionType, FilterType as PngFilterType, PngEncoder};
use image::imageops::{FilterType, blur};
use image::{
    DynamicImage, ExtendedColorType, ImageEncoder as _, ImageFormat, ImageReader, Limits, Rgb,
    RgbImage, RgbaImage,
};

use crate::config::AppConfig;
use crate::error::CoreError;
use crate::paths::AppPaths;
use crate::security::restrict_path_to_current_user;

/// Maximum accepted raw input avatar file size (`16 MiB`).
pub const MAX_AVATAR_RAW_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted input width or height in pixels (anti-decompression-bomb guard).
pub const MAX_AVATAR_INPUT_DIM: u32 = 8_192;
/// Maximum accepted input pixel count (`32 MP`, anti-decompression-bomb guard).
pub const MAX_AVATAR_INPUT_PIXELS: u64 = 33_554_432;
/// Maximum memory allocation allowed while decoding one image (`160 MiB`).
pub const MAX_DECODE_ALLOC_BYTES: u64 = 160 * 1024 * 1024;

/// Output width and height in pixels of the in-game `ByteVault` JPEG avatar.
pub const GAME_AVATAR_DIM: u32 = 256;
/// Strict byte ceiling for the in-game `ByteVault` JPEG avatar (single `TLS` record safety).
pub const MAX_GAME_AVATAR_JPEG_BYTES: usize = 16_384;
/// Output width and height in pixels of the UI PNG avatar.
pub const UI_AVATAR_DIM: u32 = 128;

/// Stored filename inside `avatars/` for the clean UI PNG thumbnail.
pub const PROFILE_AVATAR_UI_FILE: &str = "profile_ui.png";
/// Stored filename inside `avatars/` for the `<= 16 KiB` `ByteVault` JPEG avatar.
pub const PROFILE_AVATAR_GAME_FILE: &str = "profile_game.jpg";

/// Leading magic bytes of a valid `JPEG` file.
pub const JPEG_MAGIC: [u8; 3] = [0xFF, 0xD8, 0xFF];
/// Leading magic bytes of a valid `PNG` file.
pub const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', b'\x1A', b'\n'];

/// Neutral dark backdrop used when compositing transparent pixels into the RGB JPEG.
const JPEG_BACKDROP_RGB: [u8; 3] = [23, 29, 38];
/// Initial high-quality JPEG target tried before binary search.
const JPEG_FAST_PATH_QUALITY: u8 = 90;
/// Progressive Gaussian blur sigmas used only if pure high-entropy noise exceeds 16 KiB at `q=1`.
const FALLBACK_BLUR_SIGMAS: [f32; 4] = [0.8, 1.5, 2.5, 4.0];

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Dual-artifact avatar output produced by [`process_avatar_bytes`] or [`process_avatar_file`].
#[derive(Clone, PartialEq, Eq)]
pub struct ProcessedAvatar {
    /// Metadata-free `128x128` RGBA PNG thumbnail for `rr-app`.
    pub ui_png: Vec<u8>,
    /// Metadata-free `256x256` RGB JPEG strictly `<= 16 384` bytes for `ByteVault`.
    pub game_jpeg: Vec<u8>,
    /// Final JPEG quality parameter (`1..=90`) selected by adaptive encoding.
    pub game_jpeg_quality: u8,
    /// Original validated source image width in pixels.
    pub source_width: u32,
    /// Original validated source image height in pixels.
    pub source_height: u32,
}

impl fmt::Debug for ProcessedAvatar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessedAvatar")
            .field("ui_png_len", &self.ui_png.len())
            .field("game_jpeg_len", &self.game_jpeg.len())
            .field("game_jpeg_quality", &self.game_jpeg_quality)
            .field("source_width", &self.source_width)
            .field("source_height", &self.source_height)
            .finish()
    }
}

/// Summary of avatar artifacts persisted locally under `avatars/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAvatarInfo {
    /// Path to `profile_ui.png`.
    pub ui_png_path: PathBuf,
    /// Path to `profile_game.jpg`.
    pub game_jpeg_path: PathBuf,
    /// Size of the stored PNG artifact in bytes.
    pub ui_png_bytes: usize,
    /// Size of the stored JPEG artifact in bytes (`<= 16 384`).
    pub game_jpeg_bytes: usize,
    /// Selected JPEG quality parameter (`1..=90`).
    pub game_jpeg_quality: u8,
}

/// Manages local persistence and cleanup of the user's profile avatar.
#[derive(Debug, Clone)]
pub struct LocalAvatarManager {
    paths: AppPaths,
}

impl LocalAvatarManager {
    /// Creates a manager storing avatar files under `paths.avatars_dir()`.
    #[must_use]
    pub const fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    /// Path to the local UI PNG thumbnail (`avatars/profile_ui.png`).
    #[must_use]
    pub fn ui_png_path(&self) -> PathBuf {
        self.paths.avatars_dir().join(PROFILE_AVATAR_UI_FILE)
    }

    /// Path to the local `ByteVault` JPEG avatar (`avatars/profile_game.jpg`).
    #[must_use]
    pub fn game_jpeg_path(&self) -> PathBuf {
        self.paths.avatars_dir().join(PROFILE_AVATAR_GAME_FILE)
    }

    /// Validates, processes, and atomically persists an avatar from raw bytes,
    /// updating `config.profile.avatar_file` and saving `config.json`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Avatar`] if validation or encoding fails, or
    /// [`CoreError::Io`] / [`CoreError::Serialize`] if persistence fails.
    pub fn set_from_bytes(
        &self,
        raw_bytes: &[u8],
        config: &mut AppConfig,
    ) -> Result<StoredAvatarInfo, CoreError> {
        let processed = process_avatar_bytes(raw_bytes)?;
        let avatars_dir = self.paths.avatars_dir();
        fs::create_dir_all(&avatars_dir).map_err(|source| CoreError::Io {
            path: avatars_dir.clone(),
            source,
        })?;
        let _ = restrict_path_to_current_user(&avatars_dir);

        let ui_png_path = self.ui_png_path();
        let game_jpeg_path = self.game_jpeg_path();
        write_atomic(&ui_png_path, &processed.ui_png)?;
        write_atomic(&game_jpeg_path, &processed.game_jpeg)?;

        config.profile.avatar_file = Some(PROFILE_AVATAR_UI_FILE.to_owned());
        config.save(&self.paths)?;

        Ok(StoredAvatarInfo {
            ui_png_path,
            game_jpeg_path,
            ui_png_bytes: processed.ui_png.len(),
            game_jpeg_bytes: processed.game_jpeg.len(),
            game_jpeg_quality: processed.game_jpeg_quality,
        })
    }

    /// Validates, processes, and atomically persists an avatar from a filesystem path.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Avatar`] if the file is oversized, unsupported, or corrupt,
    /// or [`CoreError::Io`] / [`CoreError::Serialize`] if filesystem operations fail.
    pub fn set_from_file(
        &self,
        source_path: &Path,
        config: &mut AppConfig,
    ) -> Result<StoredAvatarInfo, CoreError> {
        let raw_bytes = read_bounded_avatar_file(source_path)?;
        self.set_from_bytes(&raw_bytes, config)
    }

    /// Loads the stored UI PNG avatar if present and valid.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] on unexpected filesystem errors or [`CoreError::Avatar`]
    /// if the stored file does not start with valid PNG magic bytes.
    pub fn load_ui_png(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let path = self.ui_png_path();
        let bytes = match fs::read(&path) {
            Ok(data) => data,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(CoreError::Io { path, source }),
        };
        if !bytes.starts_with(&PNG_MAGIC) {
            return Err(CoreError::Avatar(
                "stored UI avatar does not start with PNG magic bytes".to_owned(),
            ));
        }
        Ok(Some(bytes))
    }

    /// Loads the stored `ByteVault` JPEG avatar if present, valid, and within `16 384` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] on unexpected filesystem errors or [`CoreError::Avatar`]
    /// if the stored file violates JPEG header or size invariants.
    pub fn load_game_jpeg(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let path = self.game_jpeg_path();
        let bytes = match fs::read(&path) {
            Ok(data) => data,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(CoreError::Io { path, source }),
        };
        if !bytes.starts_with(&JPEG_MAGIC) || bytes.len() > MAX_GAME_AVATAR_JPEG_BYTES {
            return Err(CoreError::Avatar(format!(
                "stored game avatar is invalid or exceeds {MAX_GAME_AVATAR_JPEG_BYTES} bytes"
            )));
        }
        Ok(Some(bytes))
    }

    /// Removes stored avatar artifacts (including any legacy safe single-segment filename
    /// referenced by `config.profile.avatar_file`), clears `config.profile.avatar_file`,
    /// and saves `config.json`.
    ///
    /// Returns `true` if at least one file was deleted from disk.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] on unexpected deletion errors or [`CoreError::Serialize`]
    /// if saving the updated configuration fails.
    pub fn remove(&self, config: &mut AppConfig) -> Result<bool, CoreError> {
        let mut removed_any = false;
        removed_any |= remove_if_exists(&self.ui_png_path())?;
        removed_any |= remove_if_exists(&self.game_jpeg_path())?;

        if let Some(legacy_name) = config.profile.avatar_file.as_deref()
            && is_safe_single_filename(legacy_name)
            && legacy_name != PROFILE_AVATAR_UI_FILE
            && legacy_name != PROFILE_AVATAR_GAME_FILE
        {
            let legacy_path = self.paths.avatars_dir().join(legacy_name);
            removed_any |= remove_if_exists(&legacy_path)?;
        }

        config.profile.avatar_file = None;
        config.save(&self.paths)?;
        Ok(removed_any)
    }
}

/// Validates and processes an avatar file from disk without reading files over
/// [`MAX_AVATAR_RAW_BYTES`] into memory.
///
/// # Errors
///
/// Returns [`CoreError::Avatar`] if the file exceeds size limits, uses an unsupported
/// format, fails anti-bomb checks, or is corrupted.
pub fn process_avatar_file(path: &Path) -> Result<ProcessedAvatar, CoreError> {
    let raw_bytes = read_bounded_avatar_file(path)?;
    process_avatar_bytes(&raw_bytes)
}

/// Validates raw PNG, JPEG, or WebP bytes against corruption and decompression-bomb
/// limits, strips all metadata, center-crops to a square, and encodes both a clean
/// `128x128` UI PNG and a `256x256` JPEG strictly `<= 16 384` bytes.
///
/// # Errors
///
/// Returns [`CoreError::Avatar`] on empty/oversized input, unsupported format,
/// invalid or excessive dimensions, decode failure, or encoding failure.
pub fn process_avatar_bytes(raw_bytes: &[u8]) -> Result<ProcessedAvatar, CoreError> {
    if raw_bytes.is_empty() {
        return Err(CoreError::Avatar("image payload is empty".to_owned()));
    }
    if raw_bytes.len() > MAX_AVATAR_RAW_BYTES {
        return Err(CoreError::Avatar(format!(
            "image payload exceeds maximum size of {MAX_AVATAR_RAW_BYTES} bytes ({} bytes)",
            raw_bytes.len()
        )));
    }

    let format = image::guess_format(raw_bytes)
        .map_err(|err| CoreError::Avatar(format!("unrecognized or corrupt image header: {err}")))?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return Err(CoreError::Avatar(format!(
            "unsupported image format {format:?}; allowed formats are PNG, JPEG, and WebP"
        )));
    }

    let (source_width, source_height) = validate_header_dimensions(raw_bytes, format)?;

    let mut decode_reader = ImageReader::with_format(Cursor::new(raw_bytes), format);
    decode_reader.limits(decoder_limits());
    let decoded = decode_reader
        .decode()
        .map_err(|err| CoreError::Avatar(format!("failed to decode avatar image: {err}")))?;

    let square = center_crop_square(&decoded);
    let ui_png = encode_ui_png(&square)?;
    let (game_jpeg, game_jpeg_quality) = encode_game_jpeg(&square)?;

    Ok(ProcessedAvatar {
        ui_png,
        game_jpeg,
        game_jpeg_quality,
        source_width,
        source_height,
    })
}

fn read_bounded_avatar_file(path: &Path) -> Result<Vec<u8>, CoreError> {
    let meta = fs::metadata(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let max_bytes = u64::try_from(MAX_AVATAR_RAW_BYTES).unwrap_or(u64::MAX);
    if meta.len() > max_bytes {
        return Err(CoreError::Avatar(format!(
            "image file exceeds maximum size of {MAX_AVATAR_RAW_BYTES} bytes ({} bytes)",
            meta.len()
        )));
    }
    fs::read(path).map_err(|source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn decoder_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_AVATAR_INPUT_DIM);
    limits.max_image_height = Some(MAX_AVATAR_INPUT_DIM);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);
    limits
}

fn validate_header_dimensions(raw_bytes: &[u8], format: ImageFormat) -> Result<(u32, u32), CoreError> {
    let mut dim_reader = ImageReader::with_format(Cursor::new(raw_bytes), format);
    dim_reader.limits(decoder_limits());
    let (width, height) = dim_reader
        .into_dimensions()
        .map_err(|err| CoreError::Avatar(format!("invalid or corrupt image dimensions: {err}")))?;

    if width == 0 || height == 0 {
        return Err(CoreError::Avatar(
            "image dimensions must be non-zero".to_owned(),
        ));
    }
    if width > MAX_AVATAR_INPUT_DIM || height > MAX_AVATAR_INPUT_DIM {
        return Err(CoreError::Avatar(format!(
            "image dimensions {width}x{height} exceed maximum {MAX_AVATAR_INPUT_DIM}x{MAX_AVATAR_INPUT_DIM}"
        )));
    }
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_AVATAR_INPUT_PIXELS {
        return Err(CoreError::Avatar(format!(
            "image pixel count ({pixels}) exceeds maximum {MAX_AVATAR_INPUT_PIXELS}"
        )));
    }
    Ok((width, height))
}

fn center_crop_square(img: &DynamicImage) -> DynamicImage {
    let width = img.width();
    let height = img.height();
    let side = width.min(height);
    if width == height {
        return img.clone();
    }
    let x = (width - side) / 2;
    let y = (height - side) / 2;
    img.crop_imm(x, y, side, side)
}

fn encode_ui_png(square: &DynamicImage) -> Result<Vec<u8>, CoreError> {
    let rgba = square
        .resize_exact(UI_AVATAR_DIM, UI_AVATAR_DIM, FilterType::Lanczos3)
        .to_rgba8();
    let mut out = Vec::new();
    let encoder = PngEncoder::new_with_quality(
        &mut out,
        CompressionType::Default,
        PngFilterType::Adaptive,
    );
    encoder
        .write_image(
            rgba.as_raw(),
            UI_AVATAR_DIM,
            UI_AVATAR_DIM,
            ExtendedColorType::Rgba8,
        )
        .map_err(|err| CoreError::Avatar(format!("failed to encode UI PNG avatar: {err}")))?;
    if !out.starts_with(&PNG_MAGIC) {
        return Err(CoreError::Avatar(
            "encoded UI PNG failed header verification".to_owned(),
        ));
    }
    Ok(out)
}

fn encode_game_jpeg(square: &DynamicImage) -> Result<(Vec<u8>, u8), CoreError> {
    let rgba = square
        .resize_exact(GAME_AVATAR_DIM, GAME_AVATAR_DIM, FilterType::Lanczos3)
        .to_rgba8();
    let rgb = composite_rgba_to_rgb(&rgba, JPEG_BACKDROP_RGB);

    if let Some((jpeg, quality)) = encode_jpeg_within_limit(&rgb, JPEG_FAST_PATH_QUALITY)? {
        return Ok((jpeg, quality));
    }

    // Defense-in-depth for extreme high-entropy noise images that still exceed 16 KiB at q=1.
    for sigma in FALLBACK_BLUR_SIGMAS {
        let softened = blur(&rgb, sigma);
        if let Some((jpeg, quality)) = encode_jpeg_within_limit(&softened, 85)? {
            return Ok((jpeg, quality));
        }
    }

    Err(CoreError::Avatar(format!(
        "could not compress avatar JPEG within {MAX_GAME_AVATAR_JPEG_BYTES} bytes"
    )))
}

fn encode_jpeg_within_limit(
    rgb: &RgbImage,
    top_quality: u8,
) -> Result<Option<(Vec<u8>, u8)>, CoreError> {
    let fast_bytes = try_encode_jpeg(rgb, top_quality)?;
    if fast_bytes.len() <= MAX_GAME_AVATAR_JPEG_BYTES {
        verify_game_jpeg_invariant(&fast_bytes)?;
        return Ok(Some((fast_bytes, top_quality)));
    }

    let mut low = 1u8;
    let mut high = top_quality.saturating_sub(1).max(1);
    let mut best: Option<(Vec<u8>, u8)> = None;

    while low <= high {
        let mid = low + (high - low) / 2;
        let candidate = try_encode_jpeg(rgb, mid)?;
        if candidate.len() <= MAX_GAME_AVATAR_JPEG_BYTES {
            verify_game_jpeg_invariant(&candidate)?;
            best = Some((candidate, mid));
            if mid == u8::MAX {
                break;
            }
            low = mid + 1;
        } else {
            if mid == 1 {
                break;
            }
            high = mid - 1;
        }
    }

    Ok(best)
}

fn try_encode_jpeg(rgb: &RgbImage, quality: u8) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    let mut encoder = JpegEncoder::new_with_quality(&mut out, quality);
    encoder
        .encode(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            ExtendedColorType::Rgb8,
        )
        .map_err(|err| CoreError::Avatar(format!("failed to encode game JPEG avatar: {err}")))?;
    Ok(out)
}

fn verify_game_jpeg_invariant(bytes: &[u8]) -> Result<(), CoreError> {
    if !bytes.starts_with(&JPEG_MAGIC) {
        return Err(CoreError::Avatar(
            "encoded game JPEG failed SOI header verification".to_owned(),
        ));
    }
    if bytes.len() > MAX_GAME_AVATAR_JPEG_BYTES {
        return Err(CoreError::Avatar(format!(
            "encoded game JPEG exceeds {MAX_GAME_AVATAR_JPEG_BYTES} bytes ({} bytes)",
            bytes.len()
        )));
    }
    Ok(())
}

fn composite_rgba_to_rgb(rgba: &RgbaImage, bg: [u8; 3]) -> RgbImage {
    let (width, height) = rgba.dimensions();
    let mut rgb = RgbImage::new(width, height);
    for (x, y, pixel) in rgba.enumerate_pixels() {
        let [red, green, blue, alpha_byte] = pixel.0;
        let out = if alpha_byte == u8::MAX {
            [red, green, blue]
        } else if alpha_byte == 0 {
            bg
        } else {
            let alpha = u16::from(alpha_byte);
            let inv = u16::from(u8::MAX - alpha_byte);
            let blend = |fg: u8, back: u8| -> u8 {
                let sum = (u16::from(fg) * alpha + u16::from(back) * inv + 127) / 255;
                u8::try_from(sum).unwrap_or(u8::MAX)
            };
            [blend(red, bg[0]), blend(green, bg[1]), blend(blue, bg[2])]
        };
        rgb.put_pixel(x, y, Rgb(out));
    }
    rgb
}

fn is_safe_single_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn remove_if_exists(path: &Path) -> Result<bool, CoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| CoreError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("avatar");
    let tmp_path = parent.join(format!(".{name}.{pid}.{seq}.tmp"));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io {
            path: tmp_path,
            source,
        });
    }

    if let Err(source) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io {
            path: target.to_path_buf(),
            source,
        });
    }
    let _ = restrict_path_to_current_user(target);
    Ok(())
}
