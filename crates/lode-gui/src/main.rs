//! Lode desktop application.
//!
//! ```text
//! lode-gui                         open the main window (wizard on first run)
//! lode-gui FILE.lode | open FILE   browse an archive
//! lode-gui compress [--quick|--encrypt] PATHS...
//! lode-gui extract-here ARCHIVES...
//! lode-gui extract-to ARCHIVES...
//! lode-gui verify ARCHIVE
//! lode-gui integrate desktop|refresh|remove|status|context-menu on|off
//! ```

// The desktop app needs no unsafe code of its own.
#![forbid(unsafe_code)]

mod app;
mod config;
mod filedialog;
mod integrate;
mod jobs;
mod kv;
mod logo;
mod placement;
#[cfg(feature = "screenshot")]
mod png;
mod portal;
mod theme;
mod wizard;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use eframe::egui;

use app::{Launch, LodeApp};

const HELP: &str = "Lode — archive manager

Usage:
  lode-gui                              Open Lode
  lode-gui ARCHIVE.lode                 Open an archive
  lode-gui compress [--quick|--encrypt] PATHS...
  lode-gui extract-here ARCHIVES...
  lode-gui extract-to ARCHIVES...
  lode-gui verify ARCHIVE
  lode-gui convert ARCHIVES...          (zip, 7z, rar, tar.* ... to .lode)
  lode-gui integrate <desktop|refresh|remove|status>
  lode-gui integrate context-menu <on|off>
  lode-gui --version";

/// Format a Unix time as local `YYYY-MM-DD HH:MM`.
pub fn local_time(sec: i64) -> String {
    match lode::sys::local_time(sec) {
        Some(t) => format!("{:04}-{:02}-{:02} {:02}:{:02}", t.year, t.month, t.day, t.hour, t.minute),
        None => String::new(),
    }
}

fn integrate_cmd(args: &[String]) -> ExitCode {
    let exe = integrate::current_exe();
    let r: Result<(), String> = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["desktop"] => integrate::enable_desktop(&exe).map_err(|e| e.to_string()),
        ["refresh"] => integrate::refresh_paths(&exe).map_err(|e| e.to_string()),
        ["context-menu", "on"] => integrate::set_context_menu(true, &exe).map_err(|e| e.to_string()),
        ["context-menu", "off"] => integrate::set_context_menu(false, &exe).map_err(|e| e.to_string()),
        ["remove"] => integrate::remove_all().map_err(|e| e.to_string()).map(|files| {
            for f in files {
                println!("removed {}", f.display());
            }
        }),
        ["status"] => {
            println!("application menu: {}", if integrate::desktop_enabled() { "on" } else { "off" });
            println!("right-click menu: {}", if integrate::context_menu_enabled() { "on" } else { "off" });
            println!("wizard completed: {}", if config::Config::load().wizard_done { "yes" } else { "no" });
            Ok(())
        }
        _ => Err("usage: lode-gui integrate <desktop|refresh|remove|status|context-menu on|off>".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lode-gui: {e}");
            ExitCode::FAILURE
        }
    }
}

fn paths(args: &[String]) -> Vec<PathBuf> {
    args.iter().filter(|a| !a.starts_with("--")).map(PathBuf::from).collect()
}

fn parse(args: &[String]) -> Result<Launch, String> {
    let Some(first) = args.first() else { return Ok(Launch::Normal) };
    let need = |v: Vec<PathBuf>| if v.is_empty() { Err(format!("{first}: no files given")) } else { Ok(v) };
    Ok(match first.as_str() {
        "open" => Launch::Open(need(paths(&args[1..]))?.remove(0)),
        "compress" => Launch::Compress {
            files: need(paths(&args[1..]))?,
            quick: args.iter().any(|a| a == "--quick"),
            encrypt: args.iter().any(|a| a == "--encrypt"),
        },
        "extract-here" => Launch::ExtractHere(need(paths(&args[1..]))?),
        "extract-to" => Launch::ExtractTo(need(paths(&args[1..]))?),
        "verify" => Launch::Verify(need(paths(&args[1..]))?.remove(0)),
        "convert" => Launch::Convert(need(paths(&args[1..]))?),
        a if !a.starts_with('-') => Launch::Open(PathBuf::from(a)),
        a => return Err(format!("unknown option {a}\n\n{HELP}")),
    })
}

fn window_icon() -> Option<Arc<egui::IconData>> {
    logo::window_icon()
}

fn main() -> ExitCode {
    lode::sys::tune_allocator();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h" | "help") => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Some("--version" | "-V") => {
            println!("lode-gui {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("integrate") => return integrate_cmd(&args[1..]),
        _ => {}
    }
    let launch = match parse(&args) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("lode-gui: {e}");
            return ExitCode::FAILURE;
        }
    };
    // OpenGL (through EGL or GLX) works on every Linux desktop and in VMs;
    // without a GPU driver, Mesa's software renderer takes over below.
    let result = run(launch, eframe::Renderer::Glow);
    if std::env::var("LODE_RENDERER").is_ok_and(|v| v == "software") {
        return finish(result);
    }
    match result {
        Err(e) => {
            // Last resort: Mesa's software OpenGL needs no GPU at all. The
            // EGL vendor is chosen when the library loads, so restart.
            eprintln!("lode-gui: OpenGL unavailable ({e}); restarting with software rendering");
            software_restart().unwrap_or_else(|| finish(Err(e)))
        }
        ok => finish(ok),
    }
}

/// winit 0.30 (what eframe 0.37 and 0.38 use) supports dropping files onto a
/// window, and setting its icon, only on X11: its Wayland backend never sends
/// file-drop events and its `set_window_icon` does nothing. On a Wayland
/// session Lode therefore runs through XWayland (always present on KDE Plasma
/// and GNOME). winit 0.31 (in beta) adds both on Wayland, so native Wayland
/// can become the default once eframe moves to it. `LODE_WAYLAND=1` forces
/// native Wayland now.
fn use_x11() -> bool {
    let wayland_forced = std::env::var("LODE_WAYLAND").is_ok_and(|v| v == "1");
    let has_x = std::env::var_os("DISPLAY").is_some_and(|d| !d.is_empty());
    has_x && !wayland_forced
}

fn finish(r: eframe::Result) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lode-gui: could not start the window: {e}");
            ExitCode::FAILURE
        }
    }
}

fn software_restart() -> Option<ExitCode> {
    const MESA_EGL: &str = "/usr/share/glvnd/egl_vendor.d/50_mesa.json";
    let mut cmd = std::process::Command::new(std::env::current_exe().ok()?);
    cmd.args(std::env::args_os().skip(1)).env("LODE_RENDERER", "software").env("LIBGL_ALWAYS_SOFTWARE", "1");
    if std::path::Path::new(MESA_EGL).exists() {
        cmd.env("__EGL_VENDOR_LIBRARY_FILENAMES", MESA_EGL);
    }
    let status = cmd.status().ok()?;
    Some(if status.success() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn run(launch: Launch, renderer: eframe::Renderer) -> eframe::Result {
    let compact = launch.compact();
    let (size, min) = if matches!(launch, Launch::ExtractTo(_)) {
        // Starts with the folder chooser, then shrinks to the progress window.
        ([900.0, 600.0], [460.0, 300.0])
    } else if compact {
        ([520.0, 330.0], [460.0, 300.0])
    } else {
        ([1080.0, 720.0], [780.0, 540.0])
    };
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Lode")
        // The desktop file's name, so the desktop shows the right icon.
        .with_app_id(std::env::var("FLATPAK_ID").unwrap_or_else(|_| "lode".into()))
        .with_inner_size(size)
        .with_min_inner_size(min);
    if let Some(icon) = window_icon() {
        viewport = viewport.with_icon(icon);
    }
    // Open on the monitor where Lode was last used (X11 lets apps place
    // their windows; on native Wayland the compositor decides).
    let mut centered = true;
    if use_x11() {
        let main = !compact && !matches!(launch, Launch::ExtractTo(_));
        if let Some((pos, inner)) = placement::place(&placement::load(), size.into(), min.into(), main) {
            viewport = viewport.with_position(pos).with_inner_size(inner);
            centered = false;
        }
    }
    let mut options = eframe::NativeOptions {
        viewport,
        renderer,
        centered,
        // See theme::add_script_fallbacks.
        system_font_fallback: false,
        ..Default::default()
    };
    if use_x11() {
        options.event_loop_builder = Some(Box::new(|builder| {
            use winit::platform::x11::EventLoopBuilderExtX11;
            builder.with_x11();
        }));
    }
    eframe::run_native("lode", options, Box::new(move |cc| Ok(Box::new(LodeApp::new(cc, launch)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_launch_modes() {
        assert!(matches!(parse(&[]).unwrap(), Launch::Normal));
        assert!(matches!(parse(&s(&["a.lode"])).unwrap(), Launch::Open(_)));
        match parse(&s(&["compress", "--quick", "a", "b"])).unwrap() {
            Launch::Compress { files, quick, encrypt } => {
                assert_eq!(files.len(), 2);
                assert!(quick && !encrypt);
            }
            _ => panic!(),
        }
        assert!(parse(&s(&["compress"])).is_err());
        assert!(parse(&s(&["--bogus"])).is_err());
        assert!(matches!(parse(&s(&["extract-here", "x.lode"])).unwrap(), Launch::ExtractHere(_)));
        assert!(window_icon().is_some());
    }
}
