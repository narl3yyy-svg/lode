//! The Lode logo, pre-rendered from `assets/lode.svg` at 256×256 and stored
//! as zstd-compressed RGBA, so the app needs no SVG renderer.

use std::sync::{Arc, OnceLock};

use eframe::egui;

pub const SIZE: u32 = 256;
const RGBA_ZST: &[u8] = include_bytes!("../../../assets/lode-256.rgba.zst");

/// The logo as straight-alpha RGBA bytes.
pub fn rgba() -> &'static [u8] {
    static PIXELS: OnceLock<Vec<u8>> = OnceLock::new();
    PIXELS.get_or_init(|| lode::zstd::decompress(RGBA_ZST, (SIZE * SIZE * 4) as usize).unwrap_or_default())
}

pub fn window_icon() -> Option<Arc<egui::IconData>> {
    let px = rgba();
    (px.len() == (SIZE * SIZE * 4) as usize)
        .then(|| Arc::new(egui::IconData { rgba: px.to_vec(), width: SIZE, height: SIZE }))
}

/// The logo as an image of `size` points.
pub fn image(ctx: &egui::Context, size: f32) -> egui::Image<'static> {
    static TEX: OnceLock<egui::TextureHandle> = OnceLock::new();
    let tex = TEX.get_or_init(|| {
        let img = egui::ColorImage::from_rgba_unmultiplied([SIZE as usize, SIZE as usize], rgba());
        let opts = egui::TextureOptions {
            magnification: egui::TextureFilter::Linear,
            minification: egui::TextureFilter::Linear,
            wrap_mode: egui::TextureWrapMode::ClampToEdge,
            mipmap_mode: Some(egui::TextureFilter::Linear),
        };
        ctx.load_texture("lode-logo", img, opts)
    });
    egui::Image::new((tex.id(), egui::Vec2::splat(size)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn logo_decodes() {
        let px = super::rgba();
        assert_eq!(px.len(), 256 * 256 * 4);
        assert!(px.chunks(4).any(|p| p[3] == 255), "opaque pixels");
        assert!(px.chunks(4).any(|p| p[3] == 0), "transparent corners");
    }
}
