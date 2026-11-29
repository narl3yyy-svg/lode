//! Open new windows on the screen where Lode was last used.
//!
//! Every Lode window records where it is while it has the focus (its centre,
//! and for the main window also its size) in `$XDG_STATE_HOME/lode/window.toml`.
//! A new window, including the small ones started from the right-click menu,
//! is then centred on that spot, kept inside that monitor, instead of opening
//! on the first monitor.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::kv::{self, Value};
use eframe::egui::{self, Pos2, Rect, Vec2};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct WindowState {
    /// Centre of the last used Lode window, in logical points.
    pub center: Option<[f32; 2]>,
    /// Physical pixels per logical point when `center` was saved.
    pub scale: f32,
    /// Inner size of the main window.
    pub size: Option<[f32; 2]>,
}

fn path() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::home().join(".local/state"));
    base.join("lode/window.toml")
}

fn pair(v: Option<&Value>) -> Option<[f32; 2]> {
    let l = v?.list()?;
    Some([l.first()?.num()? as f32, l.get(1)?.num()? as f32])
}

impl WindowState {
    fn parse(text: &str) -> Option<Self> {
        let m = kv::parse(text)?;
        Some(Self {
            center: pair(m.get("center")),
            scale: m.get("scale").and_then(Value::num).unwrap_or(0.0) as f32,
            size: pair(m.get("size")),
        })
    }

    fn to_text(self) -> String {
        let p = |n: &str, v: Option<[f32; 2]>| match v {
            Some([a, b]) => format!("{n} = [{}, {}]\n", kv::number(a as f64), kv::number(b as f64)),
            None => String::new(),
        };
        format!("{}scale = {}\n{}", p("center", self.center), kv::number(self.scale as f64), p("size", self.size))
    }
}

pub fn load() -> WindowState {
    std::fs::read_to_string(path()).ok().and_then(|s| WindowState::parse(&s)).unwrap_or_default()
}

fn save(state: &WindowState) {
    let p = path();
    let Some(dir) = p.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    // Several Lode windows may save at once: unique temp name, atomic rename.
    let tmp = dir.join(format!(".window.toml.{}", std::process::id()));
    if std::fs::write(&tmp, state.to_text()).is_ok() && std::fs::rename(&tmp, &p).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Monitor rectangles in physical pixels, from `xrandr --listmonitors`.
fn monitors() -> Vec<Rect> {
    let Ok(out) = std::process::Command::new("xrandr").arg("--listmonitors").output() else { return Vec::new() };
    parse_monitors(&String::from_utf8_lossy(&out.stdout))
}

/// Parse lines like ` 0: +*DP-2 1920/598x1080/336+1920+1080  DP-2`.
fn parse_monitors(text: &str) -> Vec<Rect> {
    let mut v = Vec::new();
    for line in text.lines().skip(1) {
        let Some(geo) = line.split_whitespace().nth(2) else { continue };
        let num = |s: &str| s.split('/').next().and_then(|n| n.parse::<f32>().ok());
        let Some((w, rest)) = geo.split_once('x') else { continue };
        let mut parts = rest.split('+');
        let (Some(w), Some(h), Some(x), Some(y)) = (
            num(w),
            parts.next().and_then(num),
            parts.next().and_then(|s| s.parse::<f32>().ok()),
            parts.next().and_then(|s| s.parse::<f32>().ok()),
        ) else {
            continue;
        };
        if w > 0.0 && h > 0.0 {
            v.push(Rect::from_min_size(egui::pos2(x, y), Vec2::new(w, h)));
        }
    }
    v
}

/// Where to put a new window of `size` (inner, in points). `main` windows
/// get their remembered size back. Returns the outer position and the inner
/// size, or `None` to let the desktop place the window.
pub fn place(state: &WindowState, size: Vec2, min: Vec2, main: bool) -> Option<(Pos2, Vec2)> {
    place_on(state, &monitors(), size, min, main)
}

fn place_on(state: &WindowState, monitors: &[Rect], size: Vec2, min: Vec2, main: bool) -> Option<(Pos2, Vec2)> {
    let [cx, cy] = state.center?;
    let scale = if state.scale > 0.0 { state.scale } else { 1.0 };
    let physical = egui::pos2(cx * scale, cy * scale);
    // Only trust the saved spot while that monitor is still connected.
    let screen = monitors.iter().find(|m| m.contains(physical))?;
    let screen = Rect::from_min_max((screen.min.to_vec2() / scale).to_pos2(), (screen.max.to_vec2() / scale).to_pos2());
    const TITLE: f32 = 32.0; // window decorations, roughly
    let mut size = match (main, state.size) {
        (true, Some([w, h])) => Vec2::new(w, h),
        _ => size,
    };
    size = size.min(screen.size() - Vec2::new(24.0, 24.0 + TITLE)).max(min);
    let mut pos = egui::pos2(cx - size.x / 2.0, cy - (size.y + TITLE) / 2.0);
    pos.x = pos.x.min(screen.right() - size.x).max(screen.left());
    pos.y = pos.y.min(screen.bottom() - size.y - TITLE).max(screen.top());
    Some((pos, size))
}

/// Records the position of one window while it has the focus.
pub struct Tracker {
    main: bool,
    last: Option<(Rect, Vec2)>,
    dirty_since: Option<Instant>,
}

impl Tracker {
    /// `main` is false for the small right-click windows: they move the
    /// remembered spot but not the main window's size.
    pub fn new(main: bool) -> Self {
        Self { main, last: None, dirty_since: None }
    }

    /// Call once per frame.
    pub fn update(&mut self, ctx: &egui::Context) {
        let (outer, inner, focused, scale) = ctx.input(|i| {
            let v = i.viewport();
            (v.outer_rect, v.inner_rect, v.focused, v.native_pixels_per_point)
        });
        let (Some(outer), Some(inner), Some(true)) = (outer, inner, focused) else {
            self.last = None; // save again when the focus comes back
            return;
        };
        let now = (outer, inner.size());
        if self.last != Some(now) {
            self.last = Some(now);
            self.dirty_since = Some(Instant::now());
        }
        // Save once the window has stopped moving for a moment.
        if let Some(t) = self.dirty_since {
            let wait = Duration::from_millis(400);
            if t.elapsed() >= wait {
                self.dirty_since = None;
                let mut s = load();
                s.center = Some([outer.center().x, outer.center().y]);
                s.scale = scale.unwrap_or(1.0);
                if self.main {
                    s.size = Some([inner.width(), inner.height()]);
                }
                save(&s);
            } else {
                ctx.request_repaint_after(wait - t.elapsed());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "Monitors: 3\n 0: +*DP-2 1920/598x1080/336+1920+1080  DP-2\n \
                        1: +HDMI-A-2 1600/443x900/249+320+180  HDMI-A-2\n 2: +DP-3 1920/476x1080/268+3840+0  DP-3\n";

    #[test]
    fn state_file_roundtrip() {
        let s = WindowState { center: Some([3034.0, 1623.5]), scale: 1.25, size: Some([1080.0, 720.0]) };
        assert_eq!(WindowState::parse(&s.to_text()), Some(s));
        let old = WindowState::parse("center = [3034.0, 1623.0]\nscale = 1.0\nsize = [1080.0, 720.0]\n").unwrap();
        assert_eq!(old.size, Some([1080.0, 720.0]));
    }

    #[test]
    fn parses_xrandr() {
        let m = parse_monitors(LIST);
        assert_eq!(m.len(), 3);
        assert_eq!(m[0], Rect::from_min_size(egui::pos2(1920.0, 1080.0), Vec2::new(1920.0, 1080.0)));
        assert_eq!(m[1], Rect::from_min_size(egui::pos2(320.0, 180.0), Vec2::new(1600.0, 900.0)));
        assert!(parse_monitors("").is_empty());
    }

    #[test]
    fn places_on_the_remembered_monitor() {
        let m = parse_monitors(LIST);
        let min = Vec2::new(400.0, 300.0);
        // Nothing remembered: the desktop decides.
        assert!(place_on(&WindowState::default(), &m, Vec2::new(500.0, 300.0), min, false).is_none());
        // Remembered on the third monitor: centred there.
        let s = WindowState { center: Some([4800.0, 540.0]), scale: 1.0, size: Some([1000.0, 700.0]) };
        let (pos, size) = place_on(&s, &m, Vec2::new(520.0, 330.0), min, false).unwrap();
        assert_eq!(size, Vec2::new(520.0, 330.0));
        assert!(pos.x >= 3840.0 && pos.x + size.x <= 5760.0 && pos.y >= 0.0);
        // The main window gets its size back.
        let (_, size) = place_on(&s, &m, Vec2::new(1080.0, 720.0), min, true).unwrap();
        assert_eq!(size, Vec2::new(1000.0, 700.0));
        // Near an edge: kept inside the monitor.
        let s = WindowState { center: Some([5750.0, 10.0]), scale: 1.0, size: None };
        let (pos, size) = place_on(&s, &m, Vec2::new(1080.0, 720.0), min, true).unwrap();
        assert!(pos.x + size.x <= 5760.0 && pos.y >= 0.0);
        // Monitor gone: the desktop decides.
        let s = WindowState { center: Some([9000.0, 500.0]), scale: 1.0, size: None };
        assert!(place_on(&s, &m, Vec2::new(500.0, 300.0), min, false).is_none());
        // Scaled desktop: points times scale are pixels.
        let s = WindowState { center: Some([2400.0, 270.0]), scale: 2.0, size: None };
        let (pos, _) = place_on(&s, &m, Vec2::new(500.0, 300.0), min, false).unwrap();
        assert!(pos.x >= 1920.0 && pos.x <= 2880.0);
    }
}
