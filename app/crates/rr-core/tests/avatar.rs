//! Security, size-ceiling, metadata-stripping, and persistence tests for `rr_core::avatar`.

use std::error::Error;
use std::fs::{self, File};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::codecs::webp::WebPEncoder;
use image::{ExtendedColorType, ImageEncoder as _, ImageFormat, ImageReader, Rgb, RgbImage, Rgba, RgbaImage};
use rr_core::{
    AppConfig, AppPaths, CoreError, GAME_AVATAR_DIM, JPEG_MAGIC, LocalAvatarManager,
    MAX_AVATAR_RAW_BYTES, MAX_GAME_AVATAR_JPEG_BYTES, PNG_MAGIC, PROFILE_AVATAR_UI_FILE,
    UI_AVATAR_DIM, process_avatar_bytes, process_avatar_file,
};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rivals-revive-avatar-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u8(&mut self) -> u8 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        u8::try_from(x & 0xFF).unwrap_or(0)
    }
}

fn gradient_rgba(width: u32, height: u32, transparent_border: bool) -> RgbaImage {
    let mut img = RgbaImage::new(width, height);
    for (x, y, px) in img.enumerate_pixels_mut() {
        let r = u8::try_from((x * 255) / width.max(1)).unwrap_or(0);
        let g = u8::try_from((y * 255) / height.max(1)).unwrap_or(0);
        let b = r.wrapping_add(g);
        let a = if transparent_border && (x == 0 || y == 0 || x + 1 == width || y + 1 == height) {
            0
        } else {
            255
        };
        *px = Rgba([r, g, b, a]);
    }
    img
}

fn noisy_rgb(width: u32, height: u32, seed: u64) -> RgbImage {
    let mut rng = Xorshift64(seed);
    let mut img = RgbImage::new(width, height);
    for px in img.pixels_mut() {
        *px = Rgb([rng.next_u8(), rng.next_u8(), rng.next_u8()]);
    }
    img
}

fn encode_png_rgba(img: &RgbaImage) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::new();
    PngEncoder::new(&mut out).write_image(
        img.as_raw(),
        img.width(),
        img.height(),
        ExtendedColorType::Rgba8,
    )?;
    Ok(out)
}

fn encode_png_rgb(img: &RgbImage) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::new();
    PngEncoder::new(&mut out).write_image(
        img.as_raw(),
        img.width(),
        img.height(),
        ExtendedColorType::Rgb8,
    )?;
    Ok(out)
}

fn encode_jpeg_rgb(img: &RgbImage, quality: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, quality).encode(
        img.as_raw(),
        img.width(),
        img.height(),
        ExtendedColorType::Rgb8,
    )?;
    Ok(out)
}

fn encode_webp_rgba(img: &RgbaImage) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Vec::new();
    WebPEncoder::new_lossless(&mut out).encode(
        img.as_raw(),
        img.width(),
        img.height(),
        ExtendedColorType::Rgba8,
    )?;
    Ok(out)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320_u32 & mask);
        }
    }
    !crc
}

fn synthetic_png_bomb(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PNG_MAGIC);
    let mut ihdr = Vec::with_capacity(17);
    ihdr.extend_from_slice(b"IHDR");
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let len = u32::try_from(ihdr.len() - 4).unwrap_or(13);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&ihdr);
    out.extend_from_slice(&crc32_ieee(&ihdr).to_be_bytes());
    out
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_decoded_dims(bytes: &[u8], format: ImageFormat, expected: (u32, u32)) -> TestResult {
    let dims = ImageReader::with_format(Cursor::new(bytes), format).into_dimensions()?;
    assert_eq!(dims, expected);
    Ok(())
}

#[test]
fn small_png_jpeg_and_webp_produce_clean_dual_artifacts() -> TestResult {
    let rgba = gradient_rgba(80, 40, true);
    let rgb = gradient_rgba(40, 80, false);
    let mut rgb_only = RgbImage::new(rgb.width(), rgb.height());
    for (x, y, px) in rgb.enumerate_pixels() {
        rgb_only.put_pixel(x, y, Rgb([px.0[0], px.0[1], px.0[2]]));
    }

    let inputs = [
        ("png", encode_png_rgba(&rgba)?, (80, 40)),
        ("jpeg", encode_jpeg_rgb(&rgb_only, 90)?, (40, 80)),
        ("webp", encode_webp_rgba(&rgba)?, (80, 40)),
    ];

    for (label, raw, (w, h)) in inputs {
        let processed = process_avatar_bytes(&raw)?;
        assert_eq!((processed.source_width, processed.source_height), (w, h), "{label}");
        assert!(processed.ui_png.starts_with(&PNG_MAGIC), "{label} ui magic");
        assert!(processed.game_jpeg.starts_with(&JPEG_MAGIC), "{label} game magic");
        assert!(
            processed.game_jpeg.len() <= MAX_GAME_AVATAR_JPEG_BYTES,
            "{label} jpeg too large: {}",
            processed.game_jpeg.len()
        );
        assert_decoded_dims(&processed.ui_png, ImageFormat::Png, (UI_AVATAR_DIM, UI_AVATAR_DIM))?;
        assert_decoded_dims(
            &processed.game_jpeg,
            ImageFormat::Jpeg,
            (GAME_AVATAR_DIM, GAME_AVATAR_DIM),
        )?;
    }
    Ok(())
}

#[test]
fn detailed_over_5mb_png_is_compressed_within_16kb() -> TestResult {
    let img = noisy_rgb(1400, 1400, 0xCAFE_BABE_1234_5678);
    let raw_png = encode_png_rgb(&img)?;
    assert!(
        raw_png.len() > 5 * 1024 * 1024,
        "expected test PNG > 5 MiB, got {} bytes",
        raw_png.len()
    );

    let processed = process_avatar_bytes(&raw_png)?;
    assert_eq!((processed.source_width, processed.source_height), (1400, 1400));
    assert!(processed.game_jpeg.starts_with(&JPEG_MAGIC));
    assert!(
        processed.game_jpeg.len() <= MAX_GAME_AVATAR_JPEG_BYTES,
        "compressed JPEG exceeded 16 KiB: {} bytes",
        processed.game_jpeg.len()
    );
    assert_decoded_dims(&processed.ui_png, ImageFormat::Png, (UI_AVATAR_DIM, UI_AVATAR_DIM))?;
    assert_decoded_dims(
        &processed.game_jpeg,
        ImageFormat::Jpeg,
        (GAME_AVATAR_DIM, GAME_AVATAR_DIM),
    )?;
    Ok(())
}

#[test]
fn high_entropy_noise_fallback_stays_within_16kb() -> TestResult {
    let img = noisy_rgb(256, 256, 0xDEAD_BEEF_9988_7766);
    let raw_png = encode_png_rgb(&img)?;
    let processed = process_avatar_bytes(&raw_png)?;
    assert!(processed.game_jpeg.starts_with(&JPEG_MAGIC));
    assert!(
        processed.game_jpeg.len() <= MAX_GAME_AVATAR_JPEG_BYTES,
        "noise JPEG exceeded 16 KiB: {} bytes",
        processed.game_jpeg.len()
    );
    assert_decoded_dims(
        &processed.game_jpeg,
        ImageFormat::Jpeg,
        (GAME_AVATAR_DIM, GAME_AVATAR_DIM),
    )?;
    Ok(())
}

#[test]
fn rejects_empty_corrupt_unsupported_and_decompression_bombs() -> TestResult {
    assert!(matches!(process_avatar_bytes(&[]), Err(CoreError::Avatar(_))));
    assert!(matches!(
        process_avatar_bytes(b"not an image at all"),
        Err(CoreError::Avatar(_))
    ));
    assert!(matches!(
        process_avatar_bytes(&PNG_MAGIC),
        Err(CoreError::Avatar(_))
    ));
    assert!(matches!(
        process_avatar_bytes(&JPEG_MAGIC),
        Err(CoreError::Avatar(_))
    ));
    // Valid GIF magic header must be rejected as unsupported format.
    assert!(matches!(
        process_avatar_bytes(b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"),
        Err(CoreError::Avatar(_))
    ));
    // Decompression bomb claiming 10_000 x 10_000 pixels in < 100 bytes.
    let bomb = synthetic_png_bomb(10_000, 10_000);
    assert!(matches!(
        process_avatar_bytes(&bomb),
        Err(CoreError::Avatar(_))
    ));

    // Oversized file must be rejected via metadata before reading into RAM.
    let tmp = TempDir::new("oversized")?;
    let big_path = tmp.0.join("too_big.png");
    let file = File::create(&big_path)?;
    file.set_len(u64::try_from(MAX_AVATAR_RAW_BYTES + 1).unwrap_or(u64::MAX))?;
    drop(file);
    assert!(matches!(
        process_avatar_file(&big_path),
        Err(CoreError::Avatar(_))
    ));
    Ok(())
}

#[test]
fn strips_jpeg_comment_metadata() -> TestResult {
    let img = RgbImage::from_pixel(64, 64, Rgb([40, 120, 220]));
    let clean_jpeg = encode_jpeg_rgb(&img, 90)?;
    let secret = b"SECRET_EXIF_GPS_MARKER_12345";

    let mut tagged = Vec::with_capacity(clean_jpeg.len() + secret.len() + 4);
    tagged.extend_from_slice(&clean_jpeg[..2]); // SOI
    tagged.extend_from_slice(&[0xFF, 0xFE]); // COM segment
    let seg_len = u16::try_from(secret.len() + 2).unwrap_or(2);
    tagged.extend_from_slice(&seg_len.to_be_bytes());
    tagged.extend_from_slice(secret);
    tagged.extend_from_slice(&clean_jpeg[2..]);
    assert!(contains_subsequence(&tagged, secret));

    let processed = process_avatar_bytes(&tagged)?;
    assert!(!contains_subsequence(&processed.ui_png, secret));
    assert!(!contains_subsequence(&processed.game_jpeg, secret));
    Ok(())
}

#[test]
fn local_avatar_manager_add_replace_reload_and_remove() -> TestResult {
    let tmp = TempDir::new("manager")?;
    let paths = AppPaths::from_root(&tmp.0);
    let manager = LocalAvatarManager::new(paths.clone());
    let mut config = AppConfig::default();

    let first_raw = encode_png_rgba(&gradient_rgba(64, 64, false))?;
    let second_raw = encode_jpeg_rgb(&RgbImage::from_pixel(96, 96, Rgb([220, 40, 40])), 90)?;

    let first = manager.set_from_bytes(&first_raw, &mut config)?;
    assert!(first.ui_png_path.exists());
    assert!(first.game_jpeg_path.exists());
    assert!(first.game_jpeg_bytes <= MAX_GAME_AVATAR_JPEG_BYTES);
    assert_eq!(config.profile.avatar_file.as_deref(), Some(PROFILE_AVATAR_UI_FILE));
    let loaded_cfg = AppConfig::load(&paths)?.config;
    assert_eq!(loaded_cfg.profile.avatar_file.as_deref(), Some(PROFILE_AVATAR_UI_FILE));
    let first_png = manager.load_ui_png()?.ok_or("missing stored UI PNG")?;
    let first_jpg = manager.load_game_jpeg()?.ok_or("missing stored game JPEG")?;

    let second = manager.set_from_bytes(&second_raw, &mut config)?;
    assert!(second.game_jpeg_bytes <= MAX_GAME_AVATAR_JPEG_BYTES);
    let second_png = manager.load_ui_png()?.ok_or("missing replaced UI PNG")?;
    let second_jpg = manager.load_game_jpeg()?.ok_or("missing replaced game JPEG")?;
    assert_ne!(first_png, second_png);
    assert_ne!(first_jpg, second_jpg);

    // Also ensure a legacy single-segment avatar file is cleaned up on removal.
    let legacy_path = paths.avatars_dir().join("legacy_logo.png");
    fs::write(&legacy_path, b"legacy")?;
    config.profile.avatar_file = Some("legacy_logo.png".to_owned());

    assert!(manager.remove(&mut config)?);
    assert!(!first.ui_png_path.exists());
    assert!(!first.game_jpeg_path.exists());
    assert!(!legacy_path.exists());
    assert_eq!(config.profile.avatar_file, None);
    assert_eq!(AppConfig::load(&paths)?.config.profile.avatar_file, None);
    assert_eq!(manager.load_ui_png()?, None);
    assert_eq!(manager.load_game_jpeg()?, None);

    // Idempotent second removal.
    assert!(!manager.remove(&mut config)?);
    Ok(())
}
