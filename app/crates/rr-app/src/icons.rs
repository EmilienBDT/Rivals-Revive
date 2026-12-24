//! Compile-time embedded Concept A ("Split Monogram RR") icons for window and system tray.

use image::ImageFormat;

/// Multi-resolution PNG asset embedded for the native window icon.
pub const WINDOW_ICON_PNG: &[u8] = include_bytes!("../../../assets/icons/rivals-revive.png");
/// Compact PNG asset embedded for the Windows system tray icon.
pub const TRAY_ICON_PNG: &[u8] = include_bytes!("../../../assets/icons/tray.png");

/// Decodes a PNG byte slice into tightly packed RGBA pixels plus `(width, height)`.
#[must_use]
pub fn decode_png_rgba(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory_with_format(bytes, ImageFormat::Png).ok()?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    Some((rgba.into_raw(), width, height))
}

/// Builds the native `iced` window icon from the embedded Concept A PNG.
#[must_use]
pub fn load_window_icon() -> Option<iced::window::Icon> {
    let (rgba, width, height) = decode_png_rgba(WINDOW_ICON_PNG)?;
    iced::window::icon::from_rgba(rgba, width, height).ok()
}

/// Decodes the embedded Concept A system tray icon into RGBA pixels.
#[must_use]
pub fn decode_tray_icon_rgba() -> Option<(Vec<u8>, u32, u32)> {
    decode_png_rgba(TRAY_ICON_PNG)
}
