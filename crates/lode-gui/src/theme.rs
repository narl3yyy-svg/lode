//! Visual style and small custom widgets.
//!
//! The palette follows the Lode icon: deep navy, teal layers and a gold vein.

use eframe::egui::{
    self, Color32, CornerRadius, FontId, Margin, Rect, Response, RichText, Sense, Stroke, TextStyle, Theme, Ui, Vec2,
};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub card_hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_text: Color32,
    pub gold: Color32,
    pub danger: Color32,
    pub success: Color32,
    pub input: Color32,
}

pub const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x10, 0x15, 0x22),
    sidebar: Color32::from_rgb(0x0b, 0x10, 0x1c),
    card: Color32::from_rgb(0x18, 0x1f, 0x2e),
    card_hover: Color32::from_rgb(0x1e, 0x27, 0x3a),
    border: Color32::from_rgb(0x26, 0x30, 0x45),
    text: Color32::from_rgb(0xe8, 0xec, 0xf4),
    muted: Color32::from_rgb(0x8f, 0x9b, 0xb3),
    accent: Color32::from_rgb(0x2f, 0xc4, 0xb2),
    accent_text: Color32::from_rgb(0x06, 0x22, 0x22),
    gold: Color32::from_rgb(0xf6, 0xb9, 0x3b),
    danger: Color32::from_rgb(0xef, 0x5b, 0x5b),
    success: Color32::from_rgb(0x3d, 0xd6, 0x8c),
    input: Color32::from_rgb(0x0d, 0x12, 0x1d),
};

pub const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xf4, 0xf6, 0xfb),
    sidebar: Color32::from_rgb(0xea, 0xee, 0xf6),
    card: Color32::from_rgb(0xff, 0xff, 0xff),
    card_hover: Color32::from_rgb(0xf6, 0xf8, 0xfc),
    border: Color32::from_rgb(0xdd, 0xe3, 0xee),
    text: Color32::from_rgb(0x17, 0x20, 0x33),
    muted: Color32::from_rgb(0x5b, 0x67, 0x80),
    accent: Color32::from_rgb(0x12, 0x99, 0x8b),
    accent_text: Color32::WHITE,
    gold: Color32::from_rgb(0xc9, 0x7f, 0x0c),
    danger: Color32::from_rgb(0xd4, 0x3c, 0x3c),
    success: Color32::from_rgb(0x1f, 0xa8, 0x63),
    input: Color32::from_rgb(0xf7, 0xf9, 0xfc),
};

pub fn palette(ctx: &egui::Context) -> Palette {
    match ctx.theme() {
        Theme::Dark => DARK,
        Theme::Light => LIGHT,
    }
}

fn style_for(style: &mut egui::Style, p: &Palette, dark: bool) {
    let v = &mut style.visuals;
    v.dark_mode = dark;
    v.panel_fill = p.bg;
    v.window_fill = p.card;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(10);
    v.extreme_bg_color = p.input;
    v.text_edit_bg_color = Some(p.input);
    v.faint_bg_color = p.card_hover;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = p.accent;
    v.selection.bg_fill = p.accent.linear_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.error_fg_color = p.danger;
    v.warn_fg_color = p.gold;
    let r = CornerRadius::same(8);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = r;
        w.expansion = 0.0;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.weak_bg_fill = p.card_hover;
    v.widgets.inactive.bg_fill = p.card_hover;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.weak_bg_fill = p.border;
    v.widgets.hovered.bg_fill = p.border;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent.linear_multiply(0.6));
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.weak_bg_fill = p.accent.linear_multiply(0.5);
    v.widgets.active.bg_fill = p.accent;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.5, p.text);

    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.interact_size.y = 32.0;
    style.spacing.slider_width = 260.0;
    style.spacing.window_margin = Margin::same(20);
    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(24.0)),
        (TextStyle::Body, FontId::proportional(14.5)),
        (TextStyle::Button, FontId::proportional(14.5)),
        (TextStyle::Small, FontId::proportional(12.0)),
        (TextStyle::Monospace, FontId::monospace(13.5)),
    ]
    .into();
}

pub fn install(ctx: &egui::Context) {
    ctx.style_mut_of(Theme::Dark, |s| style_for(s, &DARK, true));
    ctx.style_mut_of(Theme::Light, |s| style_for(s, &LIGHT, false));
    add_script_fallbacks(ctx);
}

/// The bundled fonts cover Latin text and Lode's monochrome icons. File names
/// can be in any script, so the system's fonts for the major other scripts
/// are added as lowest-priority fallbacks (found with fontconfig).
/// eframe's automatic system-font fallback stays off because it can replace
/// the monochrome icons with color emoji.
fn add_script_fallbacks(ctx: &egui::Context) {
    use egui::epaint::text::{FontData, FontInsert, FontPriority, InsertFontFamily};
    let mut seen = std::collections::HashSet::new();
    for pattern in [
        "sans-serif",
        "sans-serif:lang=ja",
        "sans-serif:lang=ar",
        "sans-serif:lang=he",
        "sans-serif:lang=hi",
        "sans-serif:lang=th",
    ] {
        let Ok(out) = std::process::Command::new("fc-match").args(["-f", "%{file}\n%{index}", pattern]).output() else {
            return; // no fontconfig
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        let (Some(file), Some(index)) = (lines.next(), lines.next()) else { continue };
        let index: u32 = index.trim().parse().unwrap_or(0);
        if !seen.insert((file.to_string(), index)) {
            continue;
        }
        let Ok(bytes) = std::fs::read(file) else { continue };
        let mut data = FontData::from_owned(bytes);
        data.index = index;
        let families = [egui::FontFamily::Proportional, egui::FontFamily::Monospace]
            .into_iter()
            .map(|family| InsertFontFamily { family, priority: FontPriority::Lowest })
            .collect();
        ctx.add_font(FontInsert::new(&format!("system:{file}:{index}"), data, families));
    }
}

/// Frame of Lode's dialogs (modals): roomy padding and rounded corners.
pub fn modal_frame(ctx: &egui::Context) -> egui::Frame {
    egui::Frame::popup(&ctx.global_style()).inner_margin(Margin::same(20)).corner_radius(CornerRadius::same(14))
}

/// A rounded card.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let p = palette(ui.ctx());
    egui::Frame::NONE
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn h1(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(26.0).strong());
}

pub fn h2(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(17.0).strong());
}

pub fn muted(ui: &mut Ui, text: impl Into<String>) -> Response {
    let p = palette(ui.ctx());
    ui.label(RichText::new(text.into()).color(p.muted))
}

/// Mix two colours (`t` = 0 gives `a`, 1 gives `b`).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t.clamp(0.0, 1.0))
}

/// Smooth 0..1 hover amount for a widget (fades in and out).
fn hover_amount(ui: &Ui, resp: &Response) -> f32 {
    ui.ctx().animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.12)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Primary,
    Secondary,
    Danger,
}

/// Lode's buttons, drawn by hand so that every one of them reacts to the
/// mouse: secondary buttons light up with an accent outline (like the drop
/// zone), the accent button brightens and gets a soft ring.
fn button(ui: &mut Ui, text: &str, tone: Tone, enabled: bool, min_width: f32) -> Response {
    button_sized(ui, text, tone, enabled, Vec2::new(min_width, 36.0))
}

fn button_sized(ui: &mut Ui, text: &str, tone: Tone, enabled: bool, min_size: Vec2) -> Response {
    let p = palette(ui.ctx());
    let font = FontId::proportional(14.5);
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER);
    let size = Vec2::new((galley.size().x + 32.0).max(min_size.x), min_size.y);
    let (rect, resp) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, text));
    if !ui.is_rect_visible(rect) {
        return resp;
    }
    let h = if enabled { hover_amount(ui, &resp) } else { 0.0 };
    let down = enabled && resp.is_pointer_button_down_on();
    let radius = CornerRadius::same(10);
    let painter = ui.painter();
    let (fill, stroke, color) = match tone {
        Tone::Primary if !enabled => (p.border, Stroke::NONE, p.muted),
        Tone::Primary => {
            let lit = mix(p.accent, Color32::WHITE, 0.16 * h);
            let fill = if down { mix(p.accent, Color32::BLACK, 0.12) } else { lit };
            if h > 0.0 {
                painter.rect_stroke(
                    rect.expand(1.5),
                    CornerRadius::same(12),
                    Stroke::new(3.0, p.accent.gamma_multiply(0.35 * h)),
                    egui::StrokeKind::Outside,
                );
            }
            (fill, Stroke::NONE, p.accent_text)
        }
        Tone::Secondary if !enabled => (p.card, Stroke::new(1.0, p.border), p.muted),
        Tone::Secondary => (
            mix(p.card, p.accent, if down { 0.22 } else { 0.12 * h }),
            Stroke::new(1.0, mix(p.border, p.accent, h)),
            p.text,
        ),
        Tone::Danger => (
            mix(p.card, p.danger, if down { 0.22 } else { 0.12 * h }),
            Stroke::new(1.0, mix(p.danger.gamma_multiply(0.6), p.danger, h)),
            p.danger,
        ),
    };
    painter.rect(rect, radius, fill, stroke, egui::StrokeKind::Inside);
    let pos = rect.center() - galley.size() / 2.0;
    painter.galley(pos, galley, color);
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Filled accent button (the main action of a page or dialog).
pub fn primary(ui: &mut Ui, text: &str, enabled: bool) -> Response {
    button(ui, text, Tone::Primary, enabled, 140.0)
}

/// Outlined secondary button.
pub fn secondary(ui: &mut Ui, text: &str) -> Response {
    button(ui, text, Tone::Secondary, true, 0.0)
}

/// Compact outlined button for toolbars (same height as the other toolbar
/// controls).
pub fn toolbar_button(ui: &mut Ui, text: &str) -> Response {
    button_sized(ui, text, Tone::Secondary, true, Vec2::new(0.0, ui.spacing().interact_size.y))
}

/// Red-tinted button for destructive or stopping actions.
pub fn danger(ui: &mut Ui, text: &str) -> Response {
    button(ui, text, Tone::Danger, true, 0.0)
}

/// Round "×" button for closing or removing something. Turns red under the
/// mouse.
pub fn close_button(ui: &mut Ui, size: f32, tooltip: &str) -> Response {
    let p = palette(ui.ctx());
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tooltip));
    let h = hover_amount(ui, &resp);
    let painter = ui.painter();
    let c = rect.center();
    if h > 0.0 {
        painter.circle(
            c,
            size / 2.0,
            p.danger.gamma_multiply(0.16 * h),
            Stroke::new(1.0, p.danger.gamma_multiply(0.55 * h)),
        );
    }
    let color = mix(p.muted, p.danger, h);
    let a = size * 0.17;
    let stroke = Stroke::new(1.7, color);
    painter.line_segment([c + Vec2::new(-a, -a), c + Vec2::new(a, a)], stroke);
    painter.line_segment([c + Vec2::new(a, -a), c + Vec2::new(-a, a)], stroke);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tooltip)
}

/// Frameless text button (links, breadcrumbs, "Clear") that gets a soft
/// accent background under the mouse.
pub fn ghost(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let p = palette(ui.ctx());
    let galley = ui.painter().layout_no_wrap(text.to_owned(), FontId::proportional(14.5), Color32::PLACEHOLDER);
    let size = Vec2::new(galley.size().x + 14.0, 26.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
    let h = hover_amount(ui, &resp);
    let painter = ui.painter();
    if h > 0.0 {
        painter.rect(
            rect,
            CornerRadius::same(7),
            p.accent.gamma_multiply(0.12 * h),
            Stroke::new(1.0, p.accent.gamma_multiply(0.45 * h)),
            egui::StrokeKind::Inside,
        );
    }
    painter.galley(rect.center() - galley.size() / 2.0, galley, mix(color, p.accent, 0.6 * h));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Check box with its label inside one pill that highlights under the mouse.
pub fn checkbox(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    let p = palette(ui.ctx());
    let galley = ui.painter().layout_no_wrap(label.to_owned(), FontId::proportional(14.0), Color32::PLACEHOLDER);
    let box_size = 16.0;
    let size = Vec2::new(10.0 + box_size + 8.0 + galley.size().x + 12.0, 30.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, *on, label));
    let h = hover_amount(ui, &resp);
    let t = ui.ctx().animate_bool_with_time(resp.id.with("on"), *on, 0.1);
    let painter = ui.painter();
    if h > 0.0 {
        painter.rect(
            rect,
            CornerRadius::same(8),
            p.accent.gamma_multiply(0.10 * h),
            Stroke::new(1.0, p.accent.gamma_multiply(0.5 * h)),
            egui::StrokeKind::Inside,
        );
    }
    let b =
        Rect::from_center_size(egui::pos2(rect.left() + 10.0 + box_size / 2.0, rect.center().y), Vec2::splat(box_size));
    painter.rect(
        b,
        CornerRadius::same(4),
        mix(p.input, p.accent, t),
        Stroke::new(1.3, mix(mix(p.muted, p.accent, h), p.accent, t)),
        egui::StrokeKind::Inside,
    );
    if t > 0.0 {
        let c = b.center();
        let pts = vec![c + Vec2::new(-4.0, 0.2), c + Vec2::new(-1.2, 3.0), c + Vec2::new(4.2, -2.8)];
        painter.add(egui::Shape::line(pts, Stroke::new(1.8, p.accent_text.gamma_multiply(t))));
    }
    painter.galley(egui::pos2(b.right() + 8.0, rect.center().y - galley.size().y / 2.0), galley, p.text);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Full-width list row with an icon (e.g. recent archives).
pub fn row_button(ui: &mut Ui, icon: &str, text: &str) -> Response {
    let p = palette(ui.ctx());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
    let h = hover_amount(ui, &resp);
    let painter = ui.painter();
    if h > 0.0 {
        painter.rect(
            rect,
            CornerRadius::same(8),
            p.accent.gamma_multiply(0.10 * h),
            Stroke::new(1.0, p.accent.gamma_multiply(0.45 * h)),
            egui::StrokeKind::Inside,
        );
    }
    let color = mix(p.text, p.accent, h);
    painter.text(
        rect.left_center() + Vec2::new(12.0, 0.0),
        egui::Align2::LEFT_CENTER,
        icon,
        FontId::proportional(14.5),
        color,
    );
    let galley = single_line(ui, text, FontId::proportional(14.0), color, rect.width() - 50.0);
    let elided = galley.elided;
    painter.galley(egui::pos2(rect.left() + 38.0, rect.center().y - galley.size().y / 2.0), galley, color);
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if elided {
        resp.on_hover_text(text)
    } else {
        resp
    }
}

/// Lay out one line of text, cut with "…" if it is wider than `max_width`.
pub fn single_line(ui: &Ui, text: &str, font: FontId, color: Color32, max_width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(max_width.max(10.0));
    ui.painter().layout_job(job)
}

/// Round success / failure mark: a green check or a red cross.
pub fn status_mark(ui: &mut Ui, ok: bool, size: f32) -> Response {
    let p = palette(ui.ctx());
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let color = if ok { p.success } else { p.danger };
    let painter = ui.painter();
    let c = rect.center();
    let r = size / 2.0;
    painter.circle(c, r - 1.0, color.gamma_multiply(0.16), Stroke::new(1.5, color));
    let stroke = Stroke::new((size * 0.075).max(2.0), color);
    if ok {
        let pts = vec![
            c + Vec2::new(-0.30 * r, 0.02 * r),
            c + Vec2::new(-0.08 * r, 0.25 * r),
            c + Vec2::new(0.32 * r, -0.22 * r),
        ];
        painter.add(egui::Shape::line(pts, stroke));
    } else {
        let a = 0.26 * r;
        painter.line_segment([c + Vec2::new(-a, -a), c + Vec2::new(a, a)], stroke);
        painter.line_segment([c + Vec2::new(a, -a), c + Vec2::new(-a, a)], stroke);
    }
    resp
}

/// "Before → after" size card: both sizes side by side, a change badge and
/// two bars drawn to scale.
pub fn size_compare(ui: &mut Ui, before: u64, after: u64) -> Response {
    let p = palette(ui.ctx());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 108.0), Sense::hover());
    let painter = ui.painter();
    painter.rect(rect, CornerRadius::same(12), p.input, Stroke::new(1.0, p.border), egui::StrokeKind::Inside);
    let inner = rect.shrink2(Vec2::new(18.0, 16.0));
    let col_w = (inner.width() - 56.0) / 2.0;
    let right_x = inner.right() - col_w;
    let original_color = mix(p.muted, p.border, 0.35);

    let label = |x: f32, dot: Color32, text: &str| {
        painter.circle_filled(egui::pos2(x + 4.0, inner.top() + 7.5), 3.5, dot);
        painter.text(
            egui::pos2(x + 14.0, inner.top()),
            egui::Align2::LEFT_TOP,
            text,
            FontId::proportional(12.5),
            p.muted,
        );
    };
    label(inner.left(), original_color, "Original");
    label(right_x, p.accent, "Archive");
    let value_y = inner.top() + 22.0;
    for (x, n) in [(inner.left(), before), (right_x, after)] {
        painter.text(egui::pos2(x, value_y), egui::Align2::LEFT_TOP, human(n), FontId::proportional(22.0), p.text);
    }

    // Change badge, top right.
    if before > 0 {
        let ratio = after as f64 / before as f64;
        let change = (ratio - 1.0) * 100.0;
        let (text, color) = if ratio >= 2.0 {
            (format!("{ratio:.1}× larger"), p.gold) // tiny inputs: recovery data dominates
        } else if change <= -0.05 {
            (format!("−{:.1} %", -change), p.success)
        } else if change >= 0.05 {
            (format!("+{change:.1} %"), p.gold)
        } else {
            ("same size".to_string(), p.muted)
        };
        let g = painter.layout_no_wrap(text, FontId::proportional(12.0), color);
        let pill = Rect::from_min_size(
            egui::pos2(inner.right() - g.size().x - 16.0, inner.top() - 3.0),
            g.size() + Vec2::new(16.0, 6.0),
        );
        painter.rect(
            pill,
            CornerRadius::same(255),
            color.gamma_multiply(0.14),
            Stroke::new(1.0, color.gamma_multiply(0.5)),
            egui::StrokeKind::Inside,
        );
        painter.galley(pill.center() - g.size() / 2.0, g, color);
    }

    // Chevron between the two columns.
    let mid = egui::pos2(inner.left() + col_w + 28.0, value_y + 13.0);
    painter.circle(mid, 14.0, p.card, Stroke::new(1.0, p.border));
    painter.add(egui::Shape::line(
        vec![mid + Vec2::new(-2.5, -5.0), mid + Vec2::new(2.5, 0.0), mid + Vec2::new(-2.5, 5.0)],
        Stroke::new(1.8, p.accent),
    ));

    // Bars to scale.
    let max = before.max(after).max(1) as f32;
    let bar = |y: f32, n: u64, color: Color32| {
        let track = Rect::from_min_size(egui::pos2(inner.left(), y), Vec2::new(inner.width(), 5.0));
        painter.rect_filled(track, CornerRadius::same(3), p.border.gamma_multiply(0.6));
        let w = (inner.width() * n as f32 / max).max(5.0);
        painter.rect_filled(Rect::from_min_size(track.min, Vec2::new(w, 5.0)), CornerRadius::same(3), color);
    };
    bar(inner.bottom() - 14.0, before, original_color);
    bar(inner.bottom() - 5.0, after, p.accent);
    resp
}

/// Vector folder / document icon centred on `c` (crisp at any scale,
/// unlike emoji glyphs).
pub fn paint_file_icon(painter: &egui::Painter, c: egui::Pos2, is_dir: bool, color: Color32) {
    if is_dir {
        let body = Rect::from_center_size(c + Vec2::new(0.0, 1.5), Vec2::new(16.0, 11.0));
        let tab = Rect::from_min_size(body.left_top() - Vec2::new(0.0, 2.5), Vec2::new(7.0, 4.0));
        painter.rect_filled(tab, CornerRadius::same(1), color.linear_multiply(0.8));
        painter.rect_filled(body, CornerRadius::same(2), color);
    } else {
        let r = Rect::from_center_size(c, Vec2::new(12.0, 15.0));
        let fold = 4.0;
        let pts = vec![
            r.left_top(),
            r.right_top() - Vec2::new(fold, 0.0),
            r.right_top() + Vec2::new(0.0, fold),
            r.right_bottom(),
            r.left_bottom(),
        ];
        painter.add(egui::Shape::convex_polygon(pts, Color32::TRANSPARENT, Stroke::new(1.4, color)));
        for i in 0..3 {
            let y = r.top() + 7.0 + i as f32 * 2.8;
            painter
                .line_segment([egui::pos2(r.left() + 3.0, y), egui::pos2(r.right() - 3.0, y)], Stroke::new(1.0, color));
        }
    }
}

/// Vector drive icon (disk with a status light).
pub fn paint_drive_icon(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let r = Rect::from_center_size(c, Vec2::new(16.0, 11.0));
    painter.rect_stroke(r, CornerRadius::same(3), Stroke::new(1.4, color), egui::StrokeKind::Inside);
    painter.line_segment(
        [egui::pos2(r.left() + 3.0, r.center().y + 1.5), egui::pos2(r.right() - 6.0, r.center().y + 1.5)],
        Stroke::new(1.2, color),
    );
    painter.circle_filled(egui::pos2(r.right() - 3.5, r.center().y + 1.5), 1.3, color);
}

/// iOS/Plasma style switch.
pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let p = palette(ui.ctx());
    let size = Vec2::new(44.0, 24.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let bg = if *on { p.accent } else { p.border };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(12), bg);
    let x = egui::lerp(rect.left() + 12.0..=rect.right() - 12.0, t);
    painter.circle_filled(egui::pos2(x, rect.center().y), 9.0, Color32::WHITE);
    resp
}

/// A labelled switch row with an explanation underneath.
pub fn switch_row(ui: &mut Ui, on: &mut bool, title: &str, detail: &str) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        changed = toggle(ui, on).changed();
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).strong());
            muted(ui, detail);
        });
    });
    changed
}

/// Segmented control. Returns true if the selection changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let p = palette(ui.ctx());
    let mut changed = false;
    egui::Frame::NONE
        .fill(p.input)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                for (v, label) in options {
                    let sel = *value == *v;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(96.0, 30.0), Sense::click());
                    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, sel, *label));
                    let h = if sel { 0.0 } else { hover_amount(ui, &resp) };
                    let painter = ui.painter();
                    if sel {
                        painter.rect_filled(rect, CornerRadius::same(8), p.accent);
                    } else if h > 0.0 {
                        painter.rect(
                            rect,
                            CornerRadius::same(8),
                            p.accent.gamma_multiply(0.12 * h),
                            Stroke::new(1.0, p.accent.gamma_multiply(0.55 * h)),
                            egui::StrokeKind::Inside,
                        );
                    }
                    let color = if sel { p.accent_text } else { mix(p.text, p.accent, 0.5 * h) };
                    painter.text(rect.center(), egui::Align2::CENTER_CENTER, *label, FontId::proportional(14.5), color);
                    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !sel {
                        *value = *v;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Small pill badge.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> Response {
    egui::Frame::NONE
        .fill(color.linear_multiply(0.15))
        .stroke(Stroke::new(1.0, color.linear_multiply(0.5)))
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(12.5).color(color));
        })
        .response
}

/// Plain-language explanation of a recovery percentage.
pub fn recovery_hint(percent: f32) -> String {
    if percent <= 0.0 {
        return "Off. Damage to the archive is still detected, but cannot be repaired.".into();
    }
    let level = match percent {
        p if p < 2.0 => "Light protection",
        p if p < 5.0 => "Recommended for everyday use",
        p if p < 10.0 => "Strong, good for long-term storage",
        _ => "Maximum, for unreliable disks, USB sticks or SD cards",
    };
    format!(
        "{level}. If part of the archive gets damaged (bad sectors, a failing drive), Lode can rebuild \
         up to about {percent:.1} % of it. Uses about {percent:.1} % more space."
    )
}

/// Sidebar navigation item.
pub fn nav_item(ui: &mut Ui, icon: &str, text: &str, selected: bool) -> Response {
    let p = palette(ui.ctx());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 38.0), Sense::click());
    let fill =
        if selected { p.accent.linear_multiply(0.18) } else { p.accent.gamma_multiply(0.10 * hover_amount(ui, &resp)) };
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(10), fill);
    if selected {
        let bar = Rect::from_min_size(rect.left_top() + Vec2::new(0.0, 9.0), Vec2::new(3.0, 20.0));
        painter.rect_filled(bar, CornerRadius::same(2), p.accent);
    }
    let color = if selected { p.accent } else { p.text };
    painter.text(
        rect.left_center() + Vec2::new(16.0, 0.0),
        egui::Align2::LEFT_CENTER,
        icon,
        FontId::proportional(16.0),
        color,
    );
    // Long names (archives) are cut with "…" so they stay inside the pill.
    let galley = single_line(ui, text, FontId::proportional(14.5), color, rect.width() - 44.0 - 12.0);
    let elided = galley.elided;
    painter.galley(egui::pos2(rect.left() + 44.0, rect.center().y - galley.size().y / 2.0), galley, color);
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if elided {
        resp.on_hover_text(text)
    } else {
        resp
    }
}

/// Dashed drop zone, drawn with exact centering. Large (icon + two lines)
/// while nothing is added yet, a slim one-line bar afterwards. Highlights
/// while files are dragged over the window.
pub fn drop_zone(ui: &mut Ui, compact: bool, hovering: bool) -> Response {
    let p = palette(ui.ctx());
    let height = if compact { 56.0 } else { 150.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
    let active = hovering || resp.hovered();
    let painter = ui.painter();
    let fill = if hovering { p.accent.linear_multiply(0.14) } else { p.input };
    painter.rect_filled(rect, CornerRadius::same(12), fill);
    let color = if active { p.accent } else { p.border };
    let r = rect.shrink(0.75);
    let pts = [r.left_top(), r.right_top(), r.right_bottom(), r.left_bottom(), r.left_top()];
    for w in pts.windows(2) {
        painter.extend(egui::Shape::dashed_line(&[w[0], w[1]], Stroke::new(1.5, color), 7.0, 5.0));
    }
    let title = if hovering { "Release to add" } else { "Drop files and folders here" };
    let c = rect.center();
    if compact {
        // One line: arrow, title and hint, centred as a group.
        let f_title = FontId::proportional(14.5);
        let f_hint = FontId::proportional(12.5);
        let hint = "or click to choose";
        let g_title = painter.layout_no_wrap(title.to_string(), f_title, p.text);
        let g_hint = painter.layout_no_wrap(hint.to_string(), f_hint, p.muted);
        let arrow_w = 16.0;
        let gap = 8.0;
        let total = arrow_w + gap + g_title.size().x + gap + g_hint.size().x;
        let mut x = c.x - total / 2.0;
        paint_arrow(painter, egui::pos2(x + arrow_w / 2.0, c.y), 7.0, p.accent);
        x += arrow_w + gap;
        let ty = c.y - g_title.size().y / 2.0;
        let title_w = g_title.size().x;
        painter.galley(egui::pos2(x, ty), g_title, p.text);
        x += title_w + gap;
        let hy = c.y - g_hint.size().y / 2.0;
        painter.galley(egui::pos2(x, hy), g_hint, p.muted);
    } else {
        paint_arrow(painter, egui::pos2(c.x, c.y - 30.0), 11.0, p.accent);
        painter.text(
            egui::pos2(c.x, c.y + 4.0),
            egui::Align2::CENTER_CENTER,
            title,
            FontId::proportional(15.5),
            p.text,
        );
        painter.text(
            egui::pos2(c.x, c.y + 28.0),
            egui::Align2::CENTER_CENTER,
            "or click to choose files",
            FontId::proportional(12.5),
            p.muted,
        );
    }
    resp
}

/// A downward arrow into a tray, drawn as vector shapes.
fn paint_arrow(painter: &egui::Painter, c: egui::Pos2, s: f32, color: Color32) {
    let stroke = Stroke::new(s * 0.24, color);
    painter.line_segment([c - Vec2::new(0.0, s), c + Vec2::new(0.0, s * 0.45)], stroke);
    painter.line_segment([c + Vec2::new(-s * 0.55, -s * 0.05), c + Vec2::new(0.0, s * 0.5)], stroke);
    painter.line_segment([c + Vec2::new(s * 0.55, -s * 0.05), c + Vec2::new(0.0, s * 0.5)], stroke);
    let y = c.y + s * 0.95;
    painter.line_segment([egui::pos2(c.x - s * 0.8, y), egui::pos2(c.x + s * 0.8, y)], stroke);
}

/// Password strength 0..=4 with a label.
pub fn password_strength(pw: &str) -> (u8, &'static str) {
    if pw.is_empty() {
        return (0, "");
    }
    let mut classes = 0;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        classes += 1;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        classes += 1;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        classes += 1;
    }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        classes += 1;
    }
    let pool: f64 = [26.0, 26.0, 10.0, 33.0][..classes.max(1)].iter().sum();
    let bits = pw.chars().count() as f64 * pool.log2();
    match bits as u32 {
        0..=35 => (1, "Weak"),
        36..=59 => (2, "Fair"),
        60..=79 => (3, "Good"),
        _ => (4, "Strong"),
    }
}

pub fn strength_bar(ui: &mut Ui, pw: &str) {
    let p = palette(ui.ctx());
    let (score, label) = password_strength(pw);
    if score == 0 {
        return;
    }
    let color = match score {
        1 => p.danger,
        2 => p.gold,
        _ => p.success,
    };
    ui.horizontal(|ui| {
        for i in 0..4 {
            let (r, _) = ui.allocate_exact_size(Vec2::new(46.0, 5.0), Sense::hover());
            ui.painter().rect_filled(r, CornerRadius::same(3), if i < score { color } else { p.border });
        }
        ui.label(RichText::new(label).size(12.5).color(color));
    });
}

pub fn human(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength() {
        assert_eq!(password_strength("").0, 0);
        assert_eq!(password_strength("abc").0, 1);
        assert_eq!(password_strength("correct horse battery staple").0, 4);
        assert!(password_strength("Tr0ub4dor&3").0 >= 3);
        assert_eq!(human(1536), "1.5 KiB");
    }
}
