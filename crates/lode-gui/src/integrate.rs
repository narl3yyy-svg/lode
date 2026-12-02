//! Desktop integration for KDE Plasma (and other freedesktop desktops):
//! app launcher, icon, the `.lode` MIME type, and Dolphin's right-click menu.
//!
//! Everything is installed per user under `$XDG_DATA_HOME` (default
//! `~/.local/share`), so no root access is needed and removal is exact.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::home;

pub const ICON_SVG: &[u8] = include_bytes!("../../../assets/lode.svg");
const MARKER: &str = "X-Lode-Generated=true";

pub fn data_dir() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".local/share"))
}

pub struct Paths {
    pub desktop: PathBuf,
    pub icon_app: PathBuf,
    pub icon_mime: PathBuf,
    pub mime_xml: PathBuf,
    pub menu_compress: PathBuf,
    pub menu_archive: PathBuf,
    pub menu_other: PathBuf,
}

pub fn paths() -> Paths {
    let d = data_dir();
    Paths {
        desktop: d.join("applications/lode.desktop"),
        icon_app: d.join("icons/hicolor/scalable/apps/lode.svg"),
        icon_mime: d.join("icons/hicolor/scalable/mimetypes/application-x-lode.svg"),
        mime_xml: d.join("mime/packages/lode.xml"),
        menu_compress: d.join("kio/servicemenus/lode-compress.desktop"),
        menu_archive: d.join("kio/servicemenus/lode-archive.desktop"),
        menu_other: d.join("kio/servicemenus/lode-other-archives.desktop"),
    }
}

/// Quote a program path for a desktop file `Exec=` key (freedesktop spec:
/// reserved characters inside double quotes are backslash-escaped, and the
/// backslash itself is escaped again by the key-file string rules).
pub fn exec_quote(path: &Path) -> String {
    let s = path.to_string_lossy();
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '`' | '$' => {
                out.push_str("\\\\");
                out.push(c);
            }
            '\\' => out.push_str("\\\\\\\\"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_file(path: &Path, contents: &[u8], executable: bool) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("lode-tmp");
    std::fs::write(&tmp, contents)?;
    let mode = if executable { 0o755 } else { 0o644 };
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)
}

fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn run_quiet(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// Ask the desktop to pick up changed files.
fn refresh() {
    let d = data_dir();
    run_quiet("update-mime-database", &[&d.join("mime").to_string_lossy()]);
    run_quiet("update-desktop-database", &[&d.join("applications").to_string_lossy()]);
    run_quiet("kbuildsycoca6", &[]);
}

/// Archive formats Lode opens and extracts through libarchive.
pub const OTHER_ARCHIVE_TYPES: &str = "application/zip;application/x-zip-compressed;application/x-7z-compressed;\
application/vnd.rar;application/x-rar;application/x-rar-compressed;application/x-tar;application/x-compressed-tar;\
application/x-bzip-compressed-tar;application/x-bzip2-compressed-tar;application/x-xz-compressed-tar;\
application/x-zstd-compressed-tar;application/x-lzma-compressed-tar;application/x-lz4-compressed-tar;\
application/x-lzip-compressed-tar;application/x-tarz;application/gzip;application/x-gzip;application/x-bzip;\
application/x-bzip2;application/x-xz;application/zstd;application/x-lzma;application/x-lz4;application/x-cpio;\
application/x-iso9660-image;application/x-cd-image;application/x-archive;application/vnd.debian.binary-package;\
application/x-rpm;application/x-lha;application/vnd.ms-cab-compressed;application/x-xar;application/java-archive;";

fn mime_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-lode">
    <comment>Lode archive</comment>
    <generic-icon name="package-x-generic"/>
    <glob pattern="*.lode"/>
    <magic priority="60">
      <match type="string" offset="0" value="\x89LODE\r\n\x1a"/>
    </magic>
  </mime-type>
</mime-info>
"#
    .to_string()
}

fn desktop_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]
Type=Application
Name=Lode
GenericName=Archive Manager
Comment=Create, open and repair compressed, encrypted, self-healing archives
Exec={exe} %F
Icon=lode
Terminal=false
Categories=Utility;Archiving;Compression;
MimeType=application/x-lode;{OTHER_ARCHIVE_TYPES}
Keywords=archive;compress;zip;rar;7z;backup;encrypt;extract;
StartupNotify=true
StartupWMClass=lode
{MARKER}
",
        exe = exec_quote(exe)
    )
}

fn compress_menu(exe: &Path) -> String {
    let e = exec_quote(exe);
    format!(
        "[Desktop Entry]
Type=Service
X-KDE-ServiceTypes=KonqPopupMenu/Plugin
MimeType=all/all;
X-KDE-Protocols=file,desktop
Actions=lodeQuick;lodePassword;lodeOptions;
X-KDE-Submenu=Lode
X-KDE-Priority=TopLevel
Icon=lode
{MARKER}

[Desktop Action lodeQuick]
Name=Compress here (.lode)
Icon=lode
Exec={e} compress --quick %F

[Desktop Action lodePassword]
Name=Compress with password…
Icon=object-locked
Exec={e} compress --encrypt %F

[Desktop Action lodeOptions]
Name=Compress to…
Icon=configure
Exec={e} compress %F
"
    )
}

fn archive_menu(exe: &Path) -> String {
    let e = exec_quote(exe);
    format!(
        "[Desktop Entry]
Type=Service
X-KDE-ServiceTypes=KonqPopupMenu/Plugin
MimeType=application/x-lode;
X-KDE-Protocols=file,desktop
Actions=lodeExtractHere;lodeExtractTo;lodeOpen;lodeVerify;
X-KDE-Submenu=Lode
X-KDE-Priority=TopLevel
Icon=lode
{MARKER}

[Desktop Action lodeExtractHere]
Name=Extract here
Icon=archive-extract
Exec={e} extract-here %F

[Desktop Action lodeExtractTo]
Name=Extract to…
Icon=archive-extract
Exec={e} extract-to %F

[Desktop Action lodeOpen]
Name=Open with Lode
Icon=lode
Exec={e} open %f

[Desktop Action lodeVerify]
Name=Verify archive
Icon=security-high
Exec={e} verify %f
"
    )
}

fn other_menu(exe: &Path) -> String {
    let e = exec_quote(exe);
    format!(
        "[Desktop Entry]
Type=Service
X-KDE-ServiceTypes=KonqPopupMenu/Plugin
MimeType={OTHER_ARCHIVE_TYPES}
X-KDE-Protocols=file,desktop
Actions=lodeExtractHere;lodeExtractTo;lodeOpen;lodeConvert;
X-KDE-Submenu=Lode
X-KDE-Priority=TopLevel
Icon=lode
{MARKER}

[Desktop Action lodeExtractHere]
Name=Extract here
Icon=archive-extract
Exec={e} extract-here %F

[Desktop Action lodeExtractTo]
Name=Extract to…
Icon=archive-extract
Exec={e} extract-to %F

[Desktop Action lodeOpen]
Name=Open with Lode
Icon=lode
Exec={e} open %f

[Desktop Action lodeConvert]
Name=Convert to .lode
Icon=lode
Exec={e} convert %F
"
    )
}

/// The program path desktop files should launch.
/// Whether Lode runs inside a Flatpak sandbox. The Flatpak itself provides
/// the menu entry and the `.lode` file type; files written to the host's
/// `~/.local/share` from inside would point at paths the host cannot run, so
/// the desktop integration is left alone there.
pub fn sandboxed() -> bool {
    std::env::var_os("FLATPAK_ID").is_some() || Path::new("/.flatpak-info").exists()
}

/// The note shown instead of the integration switches inside a Flatpak.
pub const SANDBOX_NOTE: &str = "Installed as a Flatpak: the application menu entry and the .lode file \
    type come with it. The Dolphin right-click menu is not available from inside the sandbox.";

pub fn current_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("lode-gui"))
}

/// Install the app launcher, icons and MIME type for `exe`.
pub fn enable_desktop(exe: &Path) -> io::Result<()> {
    let p = paths();
    write_file(&p.icon_app, ICON_SVG, false)?;
    write_file(&p.icon_mime, ICON_SVG, false)?;
    write_file(&p.mime_xml, mime_xml().as_bytes(), false)?;
    write_file(&p.desktop, desktop_entry(exe).as_bytes(), false)?;
    refresh();
    run_quiet("xdg-mime", &["default", "lode.desktop", "application/x-lode"]);
    Ok(())
}

/// Remove the app launcher and the `.lode` default-app association (icons
/// and the MIME type stay while the right-click menu uses them).
pub fn disable_desktop() -> io::Result<()> {
    remove(&paths().desktop)?;
    clean_mimeapps()?;
    if !context_menu_enabled() {
        let p = paths();
        for f in [&p.icon_app, &p.icon_mime, &p.mime_xml] {
            remove(f)?;
        }
    }
    refresh();
    Ok(())
}

fn clean_mimeapps() -> io::Result<()> {
    let mimeapps = crate::config::config_home().join("mimeapps.list");
    if let Ok(text) = std::fs::read_to_string(&mimeapps) {
        let cleaned = strip_mimeapps(&text);
        if cleaned != text {
            write_file(&mimeapps, cleaned.as_bytes(), false)?;
        }
    }
    Ok(())
}

pub fn desktop_enabled() -> bool {
    paths().desktop.exists()
}

/// Add or remove the "Lode" submenu in Dolphin's right-click menu.
/// Plasma only runs service menus from the user directory if they are
/// executable, hence mode 0755.
pub fn set_context_menu(on: bool, exe: &Path) -> io::Result<()> {
    let p = paths();
    if on {
        // The menu shows the Lode icon and opens .lode files, so make sure
        // the icon and MIME type exist too.
        write_file(&p.icon_app, ICON_SVG, false)?;
        write_file(&p.icon_mime, ICON_SVG, false)?;
        write_file(&p.mime_xml, mime_xml().as_bytes(), false)?;
        write_file(&p.menu_compress, compress_menu(exe).as_bytes(), true)?;
        write_file(&p.menu_archive, archive_menu(exe).as_bytes(), true)?;
        write_file(&p.menu_other, other_menu(exe).as_bytes(), true)?;
    } else {
        remove(&p.menu_compress)?;
        remove(&p.menu_archive)?;
        remove(&p.menu_other)?;
    }
    refresh();
    Ok(())
}

pub fn context_menu_enabled() -> bool {
    let p = paths();
    p.menu_compress.exists() || p.menu_archive.exists() || p.menu_other.exists()
}

/// Re-point existing integration files at `exe` (after installing or moving).
pub fn refresh_paths(exe: &Path) -> io::Result<()> {
    if desktop_enabled() {
        enable_desktop(exe)?;
    }
    if context_menu_enabled() {
        set_context_menu(true, exe)?;
    }
    Ok(())
}

/// Remove every integration file Lode created and the `.lode` default-app
/// association. Returns the files that were removed.
pub fn remove_all() -> io::Result<Vec<PathBuf>> {
    let p = paths();
    let mut removed = Vec::new();
    for f in [&p.desktop, &p.icon_app, &p.icon_mime, &p.mime_xml, &p.menu_compress, &p.menu_archive, &p.menu_other] {
        if f.exists() {
            remove(f)?;
            removed.push(f.clone());
        }
    }
    clean_mimeapps()?;
    refresh();
    removed.extend(remove_orphan_caches());
    Ok(removed)
}

/// `update-mime-database` and `update-desktop-database` leave cache files in
/// the user's data directory. When no other package or launcher is left there
/// they only exist because of Lode, so delete them (known names only).
fn remove_orphan_caches() -> Vec<PathBuf> {
    let d = data_dir();
    let mut removed = Vec::new();
    let mime = d.join("mime");
    let packages = mime.join("packages");
    let no_packages = std::fs::read_dir(&packages).map(|mut r| r.next().is_none()).unwrap_or(true);
    if mime.is_dir() && no_packages {
        for name in [
            "XMLnamespaces",
            "aliases",
            "generic-icons",
            "globs",
            "globs2",
            "icons",
            "magic",
            "mime.cache",
            "subclasses",
            "treemagic",
            "types",
            "version",
        ] {
            let f = mime.join(name);
            if f.is_file() && std::fs::remove_file(&f).is_ok() {
                removed.push(f);
            }
        }
        let _ = std::fs::remove_file(mime.join("application/x-lode.xml"));
        for dir in [mime.join("application"), packages, mime.clone()] {
            let _ = std::fs::remove_dir(dir); // only succeeds when empty
        }
    }
    let apps = d.join("applications");
    let has_launchers = std::fs::read_dir(&apps)
        .map(|r| r.flatten().any(|e| e.path().extension().is_some_and(|x| x == "desktop")))
        .unwrap_or(true);
    let cache = apps.join("mimeinfo.cache");
    if !has_launchers && cache.is_file() && std::fs::remove_file(&cache).is_ok() {
        removed.push(cache);
    }
    for dir in
        [d.join("icons/hicolor/scalable/apps"), d.join("icons/hicolor/scalable/mimetypes"), d.join("kio/servicemenus")]
    {
        let _ = std::fs::remove_dir(dir);
    }
    removed
}

/// Remove `lode.desktop` from mimeapps.list association lines, dropping lines
/// that become empty.
pub fn strip_mimeapps(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if let Some((key, val)) = line.split_once('=') {
            if !line.trim_start().starts_with('[') && val.split(';').any(|v| v == "lode.desktop") {
                let rest: Vec<&str> = val.split(';').filter(|v| !v.is_empty() && *v != "lode.desktop").collect();
                if !rest.is_empty() {
                    out.push_str(key);
                    out.push('=');
                    out.push_str(&rest.join(";"));
                    out.push_str(";\n");
                }
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(exec_quote(Path::new("/usr/bin/lode-gui")), "\"/usr/bin/lode-gui\"");
        assert_eq!(exec_quote(Path::new("/a b/$x")), "\"/a b/\\\\$x\"");
    }

    #[test]
    fn mimeapps_cleanup() {
        let t = "[Default Applications]\napplication/x-lode=lode.desktop;\ntext/plain=kate.desktop;\n\
                 [Added Associations]\napplication/x-lode=lode.desktop;org.kde.ark.desktop;\n";
        let c = strip_mimeapps(t);
        assert_eq!(
            c,
            "[Default Applications]\ntext/plain=kate.desktop;\n[Added Associations]\napplication/x-lode=org.kde.ark.desktop;\n"
        );
    }

    #[test]
    fn files_are_well_formed() {
        let exe = Path::new("/home/u/.local/bin/lode-gui");
        for f in [desktop_entry(exe), compress_menu(exe), archive_menu(exe), other_menu(exe)] {
            assert!(f.starts_with("[Desktop Entry]\n"));
            assert!(f.contains(MARKER));
            for line in f.lines().filter(|l| l.starts_with("Exec=")) {
                assert!(line.starts_with("Exec=\"/home/u/.local/bin/lode-gui\""), "{line}");
            }
        }
    }
}
