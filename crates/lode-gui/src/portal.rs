//! The desktop's own file chooser, through the XDG desktop portal
//! (`org.freedesktop.portal.FileChooser` over D-Bus): KDE's dialog on Plasma,
//! GNOME's on GNOME, with the user's bookmarks and network places, and file
//! access for sandboxed builds (Flatpak).
//!
//! Lode's own dialog ([`crate::filedialog`]) remains the fallback when no
//! portal answers, or when `LODE_FILE_DIALOG=own` is set. The D-Bus client is
//! `zbus`, already used by the app's accessibility support, so this adds no
//! dependency.

use std::collections::HashMap;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::OnceLock;

use zbus::blocking::{fdo::DBusProxy, Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::filedialog::Kind;

const DEST: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";

/// What the portal answered.
pub enum Answer {
    Picked(Vec<PathBuf>),
    Cancelled,
    /// The portal is missing or failed; use Lode's own dialog.
    Unavailable(String),
}

/// Whether a desktop portal is running (checked once).
pub fn available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        if std::env::var("LODE_FILE_DIALOG").is_ok_and(|v| v == "own") {
            return false;
        }
        let Ok(conn) = Connection::session() else { return false };
        let Ok(dbus) = DBusProxy::new(&conn) else { return false };
        let Ok(name) = DEST.try_into() else { return false };
        dbus.name_has_owner(name).unwrap_or(false)
    })
}

/// Ask the portal in a background thread; the answer arrives on the channel.
pub fn choose(kind: Kind, title: &str, start: Option<&Path>) -> Receiver<Answer> {
    let (tx, rx) = channel();
    let title = title.to_string();
    let start = start.map(Path::to_path_buf);
    std::thread::spawn(move || {
        let answer = match request(&kind, &title, start.as_deref()) {
            Ok(Some(paths)) if !paths.is_empty() => Answer::Picked(paths),
            Ok(_) => Answer::Cancelled,
            Err(e) => Answer::Unavailable(e.to_string()),
        };
        let _ = tx.send(answer);
    });
    rx
}

fn request(kind: &Kind, title: &str, start: Option<&Path>) -> zbus::Result<Option<Vec<PathBuf>>> {
    let conn = Connection::session()?;
    let (mut responses, _handle) = send(&conn, kind, title, start)?;
    let Some(msg) = responses.next() else { return Ok(None) };
    let (code, results): (u32, HashMap<String, OwnedValue>) = msg.body().deserialize()?;
    if code != 0 {
        return Ok(None); // 1 = cancelled, 2 = ended otherwise
    }
    let uris: Vec<String> = match results.get("uris") {
        Some(v) => v.try_clone()?.try_into()?,
        None => Vec::new(),
    };
    Ok(Some(uris.iter().filter_map(|u| file_uri_to_path(u)).collect()))
}

/// Open the dialog: returns the stream its answer will arrive on, and the
/// request object (which `Close` would cancel).
fn send<'a>(
    conn: &'a Connection,
    kind: &Kind,
    title: &str,
    start: Option<&Path>,
) -> zbus::Result<(zbus::blocking::proxy::SignalIterator<'a>, OwnedObjectPath)> {
    let unique = conn.unique_name().map(|n| n.as_str().to_string()).unwrap_or_default();
    let sender = unique.trim_start_matches(':').replace('.', "_");
    let mut nonce = [0u8; 8];
    let _ = lode::crypto::random_bytes(&mut nonce);
    let token = format!("lode{}", u64::from_le_bytes(nonce));
    // Listen on the request object before asking, so the answer cannot be missed.
    let request_path = format!("{PATH}/request/{sender}/{token}");
    let req = Proxy::new(conn, DEST, request_path, "org.freedesktop.portal.Request")?;
    let responses = req.receive_signal("Response")?;

    let mut opts: HashMap<&str, Value> = HashMap::new();
    opts.insert("handle_token", Value::from(token.as_str()));
    opts.insert("modal", Value::from(true));
    let lode_filter = vec![("Lode archives".to_string(), vec![(0u32, "*.lode".to_string())])];
    let any_filter = vec![("All files".to_string(), vec![(0u32, "*".to_string())])];
    let method = match kind {
        Kind::Add { folders } => {
            opts.insert("multiple", Value::from(true));
            opts.insert("directory", Value::from(*folders));
            opts.insert("accept_label", Value::from("Add"));
            "OpenFile"
        }
        Kind::Folder { action } => {
            opts.insert("directory", Value::from(true));
            opts.insert("accept_label", Value::from(*action));
            "OpenFile"
        }
        Kind::OpenArchive => {
            let mut filters = lode_filter.clone();
            filters.extend(any_filter.clone());
            opts.insert("filters", Value::from(filters));
            "OpenFile"
        }
        Kind::OpenFile => "OpenFile",
        Kind::SaveArchive => {
            opts.insert("filters", Value::from(lode_filter.clone()));
            if let Some(name) = start.and_then(Path::file_name) {
                opts.insert("current_name", Value::from(name.to_string_lossy().into_owned()));
            }
            "SaveFile"
        }
    };
    // A starting folder: the start path itself if it is a folder, else its parent.
    let folder = start.and_then(|p| if p.is_dir() { Some(p) } else { p.parent() });
    if let Some(dir) = folder.filter(|d| d.is_dir()) {
        let mut bytes = std::os::unix::ffi::OsStrExt::as_bytes(dir.as_os_str()).to_vec();
        bytes.push(0); // the portal wants a NUL-terminated byte string
        opts.insert("current_folder", Value::from(bytes));
    }
    let chooser = Proxy::new(conn, DEST, PATH, "org.freedesktop.portal.FileChooser")?;
    // No parent window handle: the portal shows the dialog on top anyway.
    let handle: OwnedObjectPath = chooser.call(method, &("", title, opts))?;
    Ok((responses, handle))
}

/// `file:///a%20b` -> `/a b` (raw bytes; Linux paths need not be UTF-8).
fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    // An authority other than empty or localhost is not a local file.
    let path = if let Some(p) = rest.strip_prefix("localhost") { p } else { rest };
    if !path.starts_with('/') {
        return None;
    }
    let b = path.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            // Exactly two hex digits must follow.
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris() {
        assert_eq!(file_uri_to_path("file:///home/me/a%20b.lode"), Some(PathBuf::from("/home/me/a b.lode")));
        assert_eq!(file_uri_to_path("file://localhost/x"), Some(PathBuf::from("/x")));
        assert_eq!(file_uri_to_path("file:///tmp/%C3%A9t%C3%A9"), Some(PathBuf::from("/tmp/été")));
        let raw = file_uri_to_path("file:///bad%FFname").unwrap();
        assert_eq!(std::os::unix::ffi::OsStrExt::as_bytes(raw.as_os_str()), b"/bad\xFFname");
        assert_eq!(file_uri_to_path("https://example.com/x"), None);
        assert_eq!(file_uri_to_path("file://server/share"), None);
        assert_eq!(file_uri_to_path("file:///x%2"), None);
    }

    /// Every kind of request is accepted by the running portal (option names
    /// and types); each dialog is closed right away. Opens dialogs on the
    /// desktop, so it runs only on demand:
    /// `cargo test -p lode-gui portal -- --ignored`.
    #[test]
    #[ignore]
    fn the_portal_accepts_every_request() {
        assert!(available(), "no desktop portal is running");
        let conn = Connection::session().unwrap();
        let home = crate::config::home();
        for kind in [
            Kind::Add { folders: false },
            Kind::Add { folders: true },
            Kind::Folder { action: "Extract here" },
            Kind::OpenArchive,
            Kind::OpenFile,
            Kind::SaveArchive,
        ] {
            let start = home.join("Backup.lode");
            let (_responses, handle) = send(&conn, &kind, "Lode portal test", Some(&start))
                .unwrap_or_else(|e| panic!("{kind:?} refused: {e}"));
            std::thread::sleep(std::time::Duration::from_millis(400));
            let req = Proxy::new(&conn, DEST, handle.as_str(), "org.freedesktop.portal.Request").unwrap();
            let _: () = req.call("Close", &()).unwrap();
        }
    }
}
