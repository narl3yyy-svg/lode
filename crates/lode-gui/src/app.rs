//! The Lode desktop application.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Align, CornerRadius, FontId, Layout, Margin, RichText, Sense, Vec2};
use lode::zeroize::{Zeroize, Zeroizing};

use lode::catalog::{Entry, Kind};
use lode::crypto::{Credential, SecretKey};
use lode::extract::Overwrite;
use lode::writer::Stage;

use crate::config::{Config, Lock, ThemeChoice};
use crate::filedialog::{FileDialog, Kind as DialogKind, Outcome as DialogOutcome};
use crate::integrate;
use crate::jobs::{self, Job, Opened, Outcome};
use crate::theme::{self, human, palette};
use crate::wizard::Wizard;

/// How the program was started.
#[derive(Debug, Clone)]
pub enum Launch {
    Normal,
    Open(PathBuf),
    Compress {
        files: Vec<PathBuf>,
        quick: bool,
        encrypt: bool,
    },
    ExtractHere(Vec<PathBuf>),
    ExtractTo(Vec<PathBuf>),
    Verify(PathBuf),
    /// Convert archives in other formats to `.lode`.
    Convert(Vec<PathBuf>),
}

impl Launch {
    /// Quick actions run in a small window without navigation.
    pub fn compact(&self) -> bool {
        matches!(
            self,
            Launch::Compress { quick: true, .. }
                | Launch::ExtractHere(_)
                | Launch::ExtractTo(_)
                | Launch::Verify(_)
                | Launch::Convert(_)
        )
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Page {
    Create,
    Archive,
    Settings,
}

/// A unit of work, possibly queued (several archives from the right-click menu).
#[derive(Clone)]
enum Task {
    Compress { inputs: Vec<PathBuf>, output: PathBuf },
    Open(PathBuf, Purpose),
}

/// What to do once an archive is open.
#[derive(Clone, PartialEq)]
enum Purpose {
    Browse,
    ExtractHere,
    ExtractTo(PathBuf),
    Verify,
    /// Convert an archive in another format to `.lode`.
    Convert,
}

/// Re-run an extraction with a chosen overwrite policy.
type RetryFn = Box<dyn Fn(&mut LodeApp, &egui::Context, Overwrite)>;
/// A deferred state change produced while drawing a modal.
type Action = Box<dyn FnOnce(&mut LodeApp, &egui::Context)>;

enum Prompt {
    Password {
        path: PathBuf,
        purpose: Purpose,
        input: Zeroizing<String>,
        error: Option<String>,
        pubkey_only: bool,
        /// The archive has public-key slots (SSH or Lode keys).
        has_keys: bool,
        /// An archive in another format (zip, 7z, ...): password only.
        foreign: bool,
        /// Put the cursor in the password field on the next frame. Asked for
        /// once, not every frame: requesting focus continuously starves the
        /// window of events on X11, which froze the dialog.
        focus: bool,
    },
    Exists {
        message: String,
        retry: RetryFn,
    },
    /// Passwords and public keys of an encrypted archive.
    Keys {
        slots: Vec<lode::keyslots::SlotKind>,
        pw1: Zeroizing<String>,
        pw2: Zeroizing<String>,
        pubkey: String,
        /// Some(i): the password form replaces slot i instead of adding one.
        change: Option<usize>,
        /// A slot waiting for its removal to be confirmed.
        confirm_remove: Option<usize>,
        error: Option<String>,
    },
    /// Remove versions and compact (next to the version switcher).
    Versions {
        /// (number, created, label, snapshot), oldest first.
        versions: Vec<(u64, i64, String, bool)>,
        remove: BTreeSet<u64>,
        /// Free the space right away (compact after removing).
        free_space: bool,
        /// The remove button was pressed once; the next press confirms.
        confirm: bool,
    },
}

enum Picked {
    Add(Vec<PathBuf>),
    SaveAs(PathBuf),
    OpenArchive(PathBuf),
    ExtractInto(PathBuf, Vec<Entry>),
    ExtractToFor(PathBuf),
    KeyFile(PathBuf),
    PublicKeyFile(PathBuf),
}

struct ResultView {
    ok: bool,
    title: String,
    lines: Vec<String>,
    /// Original and archive size, shown as a comparison card.
    sizes: Option<(u64, u64)>,
    /// Tooltip of the check mark.
    mark_hint: Option<String>,
    show: Option<PathBuf>,
    open: Option<PathBuf>,
}

impl ResultView {
    fn new(ok: bool, title: impl Into<String>, lines: Vec<String>) -> Self {
        Self { ok, title: title.into(), lines, sizes: None, mark_hint: None, show: None, open: None }
    }
}

#[derive(Clone)]
struct Row {
    name: String,
    path: Vec<u8>,
    is_dir: bool,
    size: u64,
    mtime: i64,
}

pub struct LodeApp {
    cfg: Config,
    compact: bool,
    page: Page,
    wizard: Option<Wizard>,

    inputs: Vec<PathBuf>,
    output: String,
    output_auto: bool,
    recovery: f32,
    encrypt: bool,
    /// What opens an encrypted archive: a password, SSH keys, or either.
    lock: Lock,
    pw1: Zeroizing<String>,
    pw2: Zeroizing<String>,
    show_pw: bool,
    /// Pasted SSH (or Lode) public keys, one per line.
    ssh_keys: String,

    opened: Option<Opened>,
    dir: Vec<u8>,
    selected: BTreeSet<Vec<u8>>,
    search: String,
    rows: Option<Vec<Row>>,
    last_click: Option<(Vec<u8>, f64)>,

    job: Option<Job>,
    pending: Option<Purpose>,
    pending_extract: Option<(PathBuf, Vec<Entry>)>,
    open_after_extract: Option<PathBuf>,
    result: Option<ResultView>,
    prompt: Option<Prompt>,
    dialog: Option<Dialog>,
    queue: VecDeque<Task>,
    /// Private key chosen in the unlock dialog (remembered in the settings).
    key_file: Option<PathBuf>,
    /// `key_file` is an SSH key protected with a passphrase.
    key_locked: bool,
    error: Option<String>,
    integration_error: Option<String>,
    placement: crate::placement::Tracker,
}

/// One line of the pasted public keys.
struct KeyLine {
    line: usize,
    /// `ed25519 · comment · SHA256:…` or `Lode key`.
    label: String,
    key: Result<lode::crypto::PublicKey, String>,
}

/// Parse pasted public keys, one per line; blank and `#` lines are skipped.
fn parse_key_lines(text: &str) -> Vec<KeyLine> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(line, l)| {
            if lode::ssh::looks_like_public(l) {
                match lode::ssh::parse_public(l) {
                    Ok(k) => {
                        let mut label = String::from("ed25519");
                        if !k.comment.is_empty() {
                            label += &format!(" · {}", k.comment);
                        }
                        label += &format!(" · {}", k.fingerprint);
                        KeyLine { line, label, key: Ok(k.key) }
                    }
                    Err(e) => KeyLine { line, label: String::new(), key: Err(short_err(e)) },
                }
            } else {
                match lode::crypto::PublicKey::parse(l) {
                    Ok(k) => KeyLine { line, label: "Lode public key".into(), key: Ok(k) },
                    Err(_) => KeyLine {
                        line,
                        label: String::new(),
                        key: Err(if l.contains("PRIVATE KEY") {
                            "this is a private key: paste the public key (.pub) instead".into()
                        } else {
                            "not a public key (it should start with ssh-ed25519)".into()
                        }),
                    },
                }
            }
        })
        .collect()
}

fn short_err(e: lode::Error) -> String {
    match e {
        lode::Error::InvalidArgument(m) => m,
        e => e.to_string(),
    }
}

/// Whether a private key file is an SSH key with a passphrase.
fn key_needs_passphrase(p: &Path) -> bool {
    std::fs::read_to_string(p)
        .ok()
        .and_then(|t| lode::ssh::private_needs_passphrase(&Zeroizing::new(t)))
        .unwrap_or(false)
}

fn ts_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn apply_theme(ctx: &egui::Context, t: ThemeChoice) {
    ctx.set_theme(match t {
        ThemeChoice::System => egui::ThemePreference::System,
        ThemeChoice::Light => egui::ThemePreference::Light,
        ThemeChoice::Dark => egui::ThemePreference::Dark,
    });
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// Left-column label of the options grid, aligned with the top of its row.
fn grid_label(ui: &mut egui::Ui, text: &str) {
    ui.vertical(|ui| {
        ui.set_min_width(96.0);
        ui.add_space(7.0);
        ui.add(egui::Label::new(text).extend());
    });
}

/// Display a path with the home directory shortened to `~`.
fn tilde(p: &Path) -> String {
    let home = crate::config::home();
    match p.strip_prefix(&home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => p.display().to_string(),
    }
}

/// Inverse of [`tilde`] for paths the user typed.
fn expand_tilde(s: &str) -> PathBuf {
    if s == "~" {
        crate::config::home()
    } else if let Some(rest) = s.strip_prefix("~/") {
        crate::config::home().join(rest)
    } else {
        PathBuf::from(s)
    }
}

/// Percent-encode a path into a `file://` URI.
fn file_uri(p: &Path) -> String {
    let mut s = String::from("file://");
    for &b in p.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// Reveal a file in the file manager (selecting it), falling back to opening
/// its folder.
pub fn show_in_folder(p: &Path) {
    let ok = std::process::Command::new("dbus-send")
        .args([
            "--session",
            "--dest=org.freedesktop.FileManager1",
            "--type=method_call",
            "/org/freedesktop/FileManager1",
            "org.freedesktop.FileManager1.ShowItems",
            &format!("array:string:{}", file_uri(p)),
            "string:",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let dir = if p.is_dir() { p } else { p.parent().unwrap_or(p) };
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

fn preview_root() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::home().join(".cache"))
        .join("lode/preview")
}

/// Delete preview copies older than a day (in the background).
fn prune_previews() {
    std::thread::spawn(|| {
        let Ok(rd) = std::fs::read_dir(preview_root()) else { return };
        for e in rd.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(24 * 3600));
            if old && e.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    });
}

fn open_with_default_app(p: &Path) {
    let _ = std::process::Command::new("xdg-open").arg(p).spawn();
}

/// An open file dialog and what to do with its result.
struct Dialog {
    /// The desktop's dialog (XDG portal), while it is open.
    portal: Option<std::sync::mpsc::Receiver<crate::portal::Answer>>,
    /// Lode's own dialog: when no portal answers.
    fd: Option<FileDialog>,
    /// To open Lode's own dialog if the portal fails.
    spec: (DialogKind, String, Option<PathBuf>),
    on_pick: Box<dyn FnOnce(Vec<PathBuf>) -> Option<Picked>>,
}

impl LodeApp {
    pub fn new(cc: &eframe::CreationContext<'_>, launch: Launch) -> Self {
        theme::install(&cc.egui_ctx);
        let cfg = Config::load();
        apply_theme(&cc.egui_ctx, cfg.theme);
        let compact = launch.compact();
        let wizard = (!cfg.wizard_done && matches!(launch, Launch::Normal)).then(|| Wizard::new(&cfg));
        let mut app = Self {
            recovery: cfg.recovery_percent,
            cfg,
            compact,
            page: Page::Create,
            wizard,
            inputs: Vec::new(),
            output: String::new(),
            output_auto: true,
            encrypt: false, // set from the settings below
            pw1: Zeroizing::new(String::new()),
            pw2: Zeroizing::new(String::new()),
            show_pw: false,
            ssh_keys: String::new(),
            lock: Lock::Password,
            opened: None,
            dir: Vec::new(),
            selected: BTreeSet::new(),
            search: String::new(),
            rows: None,
            last_click: None,
            job: None,
            pending: None,
            pending_extract: None,
            open_after_extract: None,
            result: None,
            prompt: None,
            dialog: None,
            queue: VecDeque::new(),
            key_file: None,
            key_locked: false,
            error: None,
            integration_error: None,
            placement: crate::placement::Tracker::new(!compact),
        };
        app.lock = app.cfg.lock;
        if app.cfg.stale_ssh_keys {
            // Forget the keys older versions remembered.
            app.cfg.stale_ssh_keys = false;
            app.cfg.save();
        }
        if let Some(k) = app.cfg.key_file.clone().filter(|k| k.is_file()) {
            app.key_locked = key_needs_passphrase(&k);
            app.key_file = Some(k);
        }
        prune_previews();
        let ctx = &cc.egui_ctx;
        match launch {
            Launch::Normal => {}
            Launch::Open(p) => {
                app.page = Page::Archive;
                app.begin_open(ctx, p, Purpose::Browse);
            }
            Launch::Compress { files, quick, encrypt } => {
                if quick {
                    let output = jobs::suggest_output(&files);
                    app.queue.push_back(Task::Compress { inputs: files, output });
                } else {
                    app.add_inputs(files);
                    app.encrypt = encrypt;
                }
            }
            Launch::ExtractHere(files) => {
                for f in files {
                    app.queue.push_back(Task::Open(f, Purpose::ExtractHere));
                }
            }
            Launch::ExtractTo(files) => {
                let start = files.first().and_then(|f| f.parent()).map(Path::to_path_buf);
                app.open_dialog(DialogKind::Folder { action: "Extract here" }, "Extract to", start, |v| {
                    v.into_iter().next().map(Picked::ExtractToFor)
                });
                app.queue = files.into_iter().map(|f| Task::Open(f, Purpose::Browse)).collect();
            }
            Launch::Verify(p) => app.queue.push_back(Task::Open(p, Purpose::Verify)),
            Launch::Convert(files) => {
                for f in files {
                    app.queue.push_back(Task::Open(f, Purpose::Convert));
                }
            }
        }
        app
    }

    fn add_inputs(&mut self, files: Vec<PathBuf>) {
        for f in files {
            let f = std::fs::canonicalize(&f).unwrap_or(f);
            if !self.inputs.contains(&f) {
                self.inputs.push(f);
            }
        }
        if self.output_auto && !self.inputs.is_empty() {
            self.output = tilde(&jobs::suggest_output(&self.inputs));
        }
    }

    // -----------------------------------------------------------------------
    // Actions

    fn start_task(&mut self, ctx: &egui::Context, t: Task) {
        match t {
            Task::Compress { inputs, output } => {
                self.compress_with(ctx, inputs, output, None);
            }
            Task::Open(p, purpose) => self.begin_open(ctx, p, purpose),
        }
    }

    /// Quick compression with the saved defaults.
    fn compress_with(
        &mut self,
        ctx: &egui::Context,
        inputs: Vec<PathBuf>,
        output: PathBuf,
        pw: Option<Zeroizing<Vec<u8>>>,
    ) {
        let mut opts = lode::writer::WriteOptions { recovery_ppm: self.cfg.recovery_ppm(), ..Default::default() };
        if let Some(pw) = pw {
            opts.passwords.push(pw);
        }
        self.job = Some(jobs::create(ctx, inputs, output, opts));
    }

    fn begin_open(&mut self, ctx: &egui::Context, path: PathBuf, purpose: Purpose) {
        match lode::reader::probe(&path) {
            Ok(h) if h.encrypted() => {
                let pubkey_only = !h.slots.iter().any(|s| s.kind_name() == "password");
                let has_keys = h.slots.iter().any(|s| s.kind_name() != "password");
                self.prompt = Some(Prompt::Password {
                    path,
                    purpose,
                    input: Zeroizing::new(String::new()),
                    error: None,
                    pubkey_only,
                    has_keys,
                    foreign: false,
                    focus: true,
                });
            }
            Ok(_) => {
                self.pending = Some(purpose);
                self.job = Some(jobs::open(ctx, path, Vec::new()));
            }
            Err(lode::Error::NotAnArchive) if lode::foreign::available() && !lode::foreign::named_lode(&path) => {
                // zip, 7z, rar, tar.*, iso, ...: read with libarchive.
                self.pending = Some(purpose);
                self.job = Some(jobs::open_foreign(ctx, path, None));
            }
            Err(e) => self.fail(format!("Cannot open {}: {e}", path.display())),
        }
    }

    fn fail(&mut self, msg: String) {
        self.result = Some(ResultView::new(false, "Something went wrong", vec![msg]));
    }

    fn create_clicked(&mut self, ctx: &egui::Context) {
        let mut out = expand_tilde(self.output.trim());
        if out.as_os_str().is_empty() {
            self.error = Some("Choose where to save the archive.".into());
            return;
        }
        if out.extension().is_none_or(|e| e != "lode") {
            out.set_extension("lode");
        }
        if out.symlink_metadata().is_ok() {
            self.error = Some(format!("{} already exists. Choose another name.", out.display()));
            return;
        }
        let mut opts = lode::writer::WriteOptions {
            recovery_ppm: (self.recovery.clamp(0.0, 50.0) * 10_000.0).round() as u32,
            ..Default::default()
        };
        if self.encrypt {
            if self.lock.password() {
                if self.pw1.is_empty() {
                    self.error = Some("Enter a password, or turn encryption off.".into());
                    return;
                }
                if *self.pw1 != *self.pw2 {
                    self.error = Some("The passwords do not match.".into());
                    return;
                }
                opts.passwords.push(Zeroizing::new(self.pw1.as_bytes().to_vec()));
            }
            if self.lock.ssh() {
                let keys = parse_key_lines(&self.ssh_keys);
                if keys.is_empty() {
                    self.error = Some("Paste an SSH public key (ssh-ed25519 …), or choose Password.".into());
                    return;
                }
                for k in keys {
                    match k.key {
                        Ok(pk) => opts.recipients.push(pk),
                        Err(e) => {
                            self.error = Some(format!("SSH key on line {}: {e}", k.line));
                            return;
                        }
                    }
                }
            }
            if self.cfg.lock != self.lock {
                self.cfg.lock = self.lock;
                self.cfg.save();
            }
        }
        self.error = None;
        self.job = Some(jobs::create(ctx, self.inputs.clone(), out, opts));
    }

    fn extract_entries(&mut self, ctx: &egui::Context, dest: PathBuf, entries: Vec<Entry>, overwrite: Overwrite) {
        let Some(o) = &self.opened else { return };
        self.pending_extract = Some((dest.clone(), entries.clone()));
        if let Some(f) = &o.foreign {
            let total = entries.iter().map(|e| e.size).sum();
            let select = (entries.len() != o.view.len())
                .then(|| entries.iter().map(|e| e.path.clone()).collect::<std::collections::HashSet<_>>());
            self.job =
                Some(jobs::extract_foreign(ctx, o.path.clone(), f.passphrase.clone(), select, total, dest, overwrite));
        } else if let Some(a) = &o.archive {
            self.job = Some(jobs::extract(ctx, Arc::clone(a), entries, o.view.clone(), dest, overwrite));
        }
    }

    /// Verify a `.lode` archive, or test the checksums of another format.
    fn check_opened(&mut self, ctx: &egui::Context) {
        let Some(o) = &self.opened else { return };
        if let Some(f) = &o.foreign {
            let total = o.view.iter().map(|e| e.size).sum();
            self.job = Some(jobs::test_foreign(ctx, o.path.clone(), f.passphrase.clone(), total));
        } else if let Some(a) = &o.archive {
            self.job = Some(jobs::verify(ctx, Arc::clone(a)));
        }
    }

    fn convert_opened(&mut self, ctx: &egui::Context) {
        let Some(o) = &self.opened else { return };
        if let Some(f) = &o.foreign {
            self.job = Some(jobs::convert(ctx, o.path.clone(), f.passphrase.clone(), self.cfg.recovery_ppm()));
        }
    }

    fn selected_entries(&self) -> Vec<Entry> {
        let Some(o) = &self.opened else { return Vec::new() };
        o.view
            .iter()
            .filter(|e| {
                self.selected
                    .iter()
                    .any(|s| e.path == *s || (e.path.starts_with(s) && e.path.get(s.len()) == Some(&b'/')))
            })
            .cloned()
            .collect()
    }

    fn handle_outcome(&mut self, ctx: &egui::Context, out: Outcome) {
        let compact = self.compact;
        match out {
            Outcome::Created { path, summary } => {
                self.cfg.add_recent(path.clone());
                self.pw1.zeroize();
                self.pw2.zeroize();
                // The next archive starts with an empty key box too.
                self.ssh_keys.clear();
                // Kept short: a check mark (the archive was read back and
                // every file verified), the size before and after, and only
                // warnings worth reading.
                let lines = summary.warnings.iter().take(5).map(|w| format!("⚠ {w}")).collect();
                let mut hint = String::from("Verified: read back from disk and every file checked.");
                if summary.recovery_bytes > 0 {
                    hint.push_str(&format!(
                        "\nIncludes {} of recovery data that can repair the archive if it is ever damaged.",
                        human(summary.recovery_bytes)
                    ));
                }
                if summary.dedup_bytes > 0 {
                    hint.push_str(&format!("\n{} of duplicate data stored only once.", human(summary.dedup_bytes)));
                }
                self.result = Some(ResultView {
                    sizes: Some((summary.input_bytes, summary.archive_bytes)),
                    mark_hint: Some(hint),
                    show: Some(path.clone()),
                    open: Some(path.clone()),
                    ..ResultView::new(true, format!("Created {}", jobs::file_name(&path)), lines)
                });
                if !compact {
                    self.inputs.clear();
                    self.output.clear();
                    self.output_auto = true;
                }
            }
            Outcome::Opened(o) => {
                let purpose = self.pending.take().unwrap_or(Purpose::Browse);
                self.cfg.add_recent(o.path.clone());
                match purpose {
                    Purpose::Browse if !compact => {
                        self.opened = Some(*o);
                        self.dir.clear();
                        self.selected.clear();
                        self.search.clear();
                        self.rows = None;
                        self.page = Page::Archive;
                    }
                    Purpose::Browse => {
                        // Compact windows have no browser; open the full app.
                        let _ = std::process::Command::new(integrate::current_exe()).arg("open").arg(&o.path).spawn();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Purpose::ExtractHere => {
                        let dest = jobs::extract_here_dest(&o.path, &o.view);
                        let all = o.view.clone();
                        self.opened = Some(*o);
                        self.extract_entries(ctx, dest, all, Overwrite::Never);
                    }
                    Purpose::ExtractTo(dest) => {
                        let all = o.view.clone();
                        self.opened = Some(*o);
                        self.extract_entries(ctx, dest, all, Overwrite::Never);
                    }
                    Purpose::Verify => {
                        self.opened = Some(*o);
                        self.check_opened(ctx);
                    }
                    Purpose::Convert if o.foreign.is_some() => {
                        self.opened = Some(*o);
                        self.convert_opened(ctx);
                    }
                    Purpose::Convert => {
                        self.fail(format!("{} is already a Lode archive.", o.path.display()));
                        return;
                    }
                }
            }
            Outcome::Extracted { dest, report } => {
                self.pending_extract = None;
                self.ssh_keys.clear();
                if let Some(file) = self.open_after_extract.take() {
                    open_with_default_app(&file);
                    return;
                }
                let mut parts = vec![plural(report.files, "file")];
                if report.dirs > 0 {
                    parts.push(plural(report.dirs, "folder"));
                }
                if report.links > 0 {
                    parts.push(plural(report.links, "link"));
                }
                let mut lines = vec![format!("{} ({})", parts.join(", "), human(report.bytes))];
                lines.push("Every file was checked against its checksum while extracting".into());
                if report.skipped > 0 {
                    lines.push(format!("Skipped {} existing file(s)", report.skipped));
                }
                for w in report.warnings.iter().take(5) {
                    lines.push(format!("⚠ {w}"));
                }
                self.result =
                    Some(ResultView { show: Some(dest), ..ResultView::new(true, "Extraction complete", lines) });
            }
            Outcome::Verified { problems, physical_note, bytes } => {
                let ok = problems.is_empty() && physical_note.is_none();
                let mut lines = Vec::new();
                if ok {
                    lines.push(format!(
                        "Every file was read, decompressed and checked against its checksum: {} verified.",
                        human(bytes)
                    ));
                } else {
                    if let Some(n) = physical_note {
                        lines.push(n);
                    }
                    lines.extend(problems.into_iter().take(8));
                    lines.push("Use Repair to fix damage with the recovery data.".into());
                }
                let title = if ok { "The archive is healthy" } else { "Damage found" };
                self.result = Some(ResultView::new(ok, title, lines));
            }
            Outcome::Rewritten { opened, message } => {
                self.opened = Some(*opened);
                self.dir.clear();
                self.selected.clear();
                self.rows = None;
                self.result = Some(ResultView::new(true, "Done", vec![message]));
            }
            Outcome::Repaired { message, ok } => {
                let title = if ok { "Repair finished" } else { "Repair incomplete" };
                self.result = Some(ResultView::new(ok, title, vec![message]));
            }
            Outcome::Exists { message } => {
                let (dest, entries) = self.pending_extract.take().unwrap_or_default();
                self.prompt = Some(Prompt::Exists {
                    message,
                    retry: Box::new(move |app, ctx, ow| app.extract_entries(ctx, dest.clone(), entries.clone(), ow)),
                });
                return; // keep the prompt open
            }
            Outcome::NeedPassword(path) => {
                let purpose = self.pending.take().unwrap_or(Purpose::Browse);
                self.prompt = Some(Prompt::Password {
                    path,
                    purpose,
                    input: Zeroizing::new(String::new()),
                    error: None,
                    pubkey_only: false,
                    has_keys: false,
                    foreign: true,
                    focus: true,
                });
                return;
            }
            Outcome::WrongPassword => {
                if let Some(Prompt::Password { error, input, focus, pubkey_only, has_keys, .. }) = &mut self.prompt {
                    *error = Some(
                        match (*pubkey_only, *has_keys) {
                            (true, _) => "Wrong passphrase, or this key does not open the archive.",
                            (false, true) => "Wrong password or passphrase. Try again.",
                            _ => "Wrong password. Try again.",
                        }
                        .into(),
                    );
                    input.zeroize();
                    input.clear();
                    *focus = true;
                } else {
                    // No prompt to show it in (should not happen): never fail silently.
                    self.fail("The password or key does not open this archive.".into());
                }
                return;
            }
            Outcome::Cancelled => {
                self.result = Some(ResultView::new(false, "Cancelled", vec![]));
            }
            Outcome::Failed(msg) => self.fail(msg),
        }
        self.prompt = None;
    }

    // -----------------------------------------------------------------------
    // Frame

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(job) = &self.job {
            if let Some(out) = job.poll() {
                self.job = None;
                // The job's buffers are free; give them back to the system
                // rather than keeping them while the app stays open.
                lode::sys::release_free_memory();
                let is_wrong_pw = matches!(out, Outcome::WrongPassword);
                self.handle_outcome(ctx, out);
                if is_wrong_pw {
                    return;
                }
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        // Run queued quick tasks one at a time.
        let busy = self.job.is_some() || self.prompt.is_some() || self.dialog.is_some();
        let failed = self.result.as_ref().is_some_and(|r| !r.ok);
        if !busy && !failed && (self.result.is_none() || self.compact) {
            if let Some(t) = self.queue.pop_front() {
                if self.compact {
                    self.result = None;
                }
                self.start_task(ctx, t);
            }
        }
    }

    fn open_dialog(
        &mut self,
        kind: DialogKind,
        title: &str,
        start: Option<PathBuf>,
        on_pick: impl FnOnce(Vec<PathBuf>) -> Option<Picked> + 'static,
    ) {
        if self.dialog.is_some() {
            return;
        }
        // The desktop's own dialog when a portal runs; the screenshot tests
        // draw Lode's own.
        let use_portal = !cfg!(feature = "screenshot") && crate::portal::available();
        let (portal, fd) = if use_portal {
            (Some(crate::portal::choose(kind.clone(), title, start.as_deref())), None)
        } else {
            (None, Some(FileDialog::new(kind.clone(), title, start.as_deref())))
        };
        self.dialog = Some(Dialog { portal, fd, spec: (kind, title.to_string(), start), on_pick: Box::new(on_pick) });
    }

    fn dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.dialog else { return };
        if let Some(rx) = &d.portal {
            use crate::portal::Answer;
            let outcome = match rx.try_recv() {
                Ok(Answer::Picked(paths)) => DialogOutcome::Picked(paths),
                Ok(Answer::Cancelled) => DialogOutcome::Cancel,
                Ok(Answer::Unavailable(why)) => {
                    eprintln!("lode-gui: the desktop's file dialog failed ({why}); using Lode's own");
                    let (kind, title, start) = d.spec.clone();
                    d.portal = None;
                    d.fd = Some(FileDialog::new(kind, &title, start.as_deref()));
                    DialogOutcome::Open
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    // No usable portal: Lode's own dialog instead.
                    let (kind, title, start) = d.spec.clone();
                    d.portal = None;
                    d.fd = Some(FileDialog::new(kind, &title, start.as_deref()));
                    DialogOutcome::Open
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Keep the app quiet behind the desktop's dialog.
                    egui::Modal::new(egui::Id::unique("portal-wait")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(format!("{} — choose in the window that opened.", d.spec.1));
                        });
                    });
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                    DialogOutcome::Open
                }
            };
            if !matches!(outcome, DialogOutcome::Open) {
                self.finish_dialog(ctx, outcome);
            }
            return;
        }
        let Some(fd) = &mut d.fd else { return };
        let outcome = fd.show(ctx);
        self.finish_dialog(ctx, outcome);
    }

    fn finish_dialog(&mut self, ctx: &egui::Context, outcome: DialogOutcome) {
        match outcome {
            DialogOutcome::Open => {}
            DialogOutcome::Cancel => {
                self.dialog = None;
                if self.compact {
                    // Right-click "Extract to…" cancelled: nothing left to do.
                    self.queue.retain(|t| !matches!(t, Task::Open(_, Purpose::Browse)));
                }
            }
            DialogOutcome::Picked(paths) => {
                let d = self.dialog.take().expect("dialog open");
                if let Some(p) = (d.on_pick)(paths) {
                    self.apply_picked(ctx, p);
                }
            }
        }
    }

    fn apply_picked(&mut self, ctx: &egui::Context, p: Picked) {
        match p {
            Picked::Add(files) => {
                self.page = Page::Create;
                self.add_inputs(files);
            }
            Picked::SaveAs(mut p) => {
                if p.extension().is_none_or(|e| e != "lode") {
                    p.set_extension("lode");
                }
                self.output = tilde(&p);
                self.output_auto = false;
            }
            Picked::OpenArchive(p) => self.begin_open(ctx, p, Purpose::Browse),
            Picked::ExtractInto(dest, entries) => self.extract_entries(ctx, dest, entries, Overwrite::Never),
            Picked::ExtractToFor(dest) => {
                // Right-click "Extract to…": the destination for every queued archive.
                self.queue = self
                    .queue
                    .drain(..)
                    .map(|t| match t {
                        Task::Open(p, _) => Task::Open(p, Purpose::ExtractTo(dest.clone())),
                        t => t,
                    })
                    .collect();
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(520.0, 330.0)));
            }
            Picked::KeyFile(p) => {
                self.key_locked = key_needs_passphrase(&p);
                if let Some(Prompt::Password { error, focus, .. }) = &mut self.prompt {
                    *error = None;
                    *focus = true;
                }
                if self.cfg.key_file.as_ref() != Some(&p) {
                    self.cfg.key_file = Some(p.clone());
                    self.cfg.save();
                }
                self.key_file = Some(p);
            }
            Picked::PublicKeyFile(p) => match std::fs::read_to_string(&p).map(Zeroizing::new) {
                Ok(text) if lode::ssh::looks_like_private(&text) => {
                    self.error = Some(format!(
                        "{} is a private key. Choose the public key, usually the same name ending in .pub.",
                        jobs::file_name(&p)
                    ));
                }
                Ok(text) if text.len() < 64 * 1024 => {
                    let lines: Vec<&str> =
                        text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
                    if lines.is_empty() {
                        self.error = Some(format!("{} is empty.", jobs::file_name(&p)));
                    }
                    for l in lines {
                        if self.ssh_keys.lines().any(|k| k.trim() == l) {
                            continue;
                        }
                        if !self.ssh_keys.trim().is_empty() && !self.ssh_keys.ends_with('\n') {
                            self.ssh_keys.push('\n');
                        }
                        self.ssh_keys.push_str(l);
                        self.ssh_keys.push('\n');
                    }
                }
                Ok(_) => self.error = Some(format!("{} is not a public key file.", jobs::file_name(&p))),
                Err(e) => self.error = Some(format!("Cannot read {}: {e}", p.display())),
            },
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if dropped.is_empty() || self.compact || self.wizard.is_some() || self.job.is_some() {
            return;
        }
        if dropped.len() == 1 && dropped[0].extension().is_some_and(|e| e == "lode") && self.inputs.is_empty() {
            self.begin_open(ctx, dropped[0].clone(), Purpose::Browse);
        } else {
            self.page = Page::Create;
            self.add_inputs(dropped);
        }
    }
}

impl eframe::App for LodeApp {
    /// Developer aid (screenshot builds): `LODE_HOVER=x,y` puts the mouse
    /// there, to check hover effects in screenshots.
    #[cfg(feature = "screenshot")]
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if let Some((x, y)) = std::env::var("LODE_HOVER").ok().and_then(|v| {
            let (x, y) = v.split_once(',')?;
            Some((x.trim().parse().ok()?, y.trim().parse().ok()?))
        }) {
            raw_input.events.push(egui::Event::PointerMoved(egui::pos2(x, y)));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        #[cfg(feature = "screenshot")]
        self.screenshot_hook(&ctx);
        self.poll(&ctx);
        self.handle_drops(&ctx);
        self.placement.update(&ctx);
        let p = palette(&ctx);

        if let Some(w) = &mut self.wizard {
            if let Some(done) = w.show(ui, &mut self.cfg) {
                self.integration_error = done.err();
                self.recovery = self.cfg.recovery_percent;
                self.wizard = None;
            }
            return;
        }

        if self.compact {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(p.bg).inner_margin(Margin::same(18)))
                .show(ui, |ui| self.compact_ui(ui));
            self.prompt_modal(&ctx);
            self.dialog_ui(&ctx);
            return;
        }

        egui::Panel::left("nav")
            .exact_size(212.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::NONE.fill(p.sidebar).inner_margin(Margin::symmetric(12, 16)))
            .show(ui, |ui| self.sidebar(ui));

        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(p.bg).inner_margin(Margin::symmetric(28, 22))).show(
            ui,
            |ui| match self.page {
                Page::Create => self.create_page(ui),
                Page::Archive => self.archive_page(ui),
                Page::Settings => self.settings_page(ui),
            },
        );

        self.job_modal(&ctx);
        self.prompt_modal(&ctx);
        self.result_modal(&ctx);
        self.dialog_ui(&ctx);
    }
}

#[cfg(feature = "screenshot")]
impl LodeApp {
    fn screenshot_hook(&mut self, ctx: &egui::Context) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static FRAME: AtomicU32 = AtomicU32::new(0);
        let Ok(out) = std::env::var("LODE_SHOT") else { return };
        let n = FRAME.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            match std::env::var("LODE_SCENE").unwrap_or_default().as_str() {
                "settings" => self.page = Page::Settings,
                "dialog:add" => {
                    self.open_dialog(DialogKind::Add { folders: false }, "Add files and folders", None, |v| {
                        Some(Picked::Add(v))
                    })
                }
                "dialog:save" => {
                    let start = Some(crate::config::home().join("Documents/Projects.lode"));
                    self.open_dialog(DialogKind::SaveArchive, "Save archive as", start, |v| {
                        v.into_iter().next().map(Picked::SaveAs)
                    })
                }
                "dialog:folder" => {
                    self.open_dialog(DialogKind::Folder { action: "Extract here" }, "Extract to", None, |v| {
                        v.into_iter().next().map(Picked::ExtractToFor)
                    })
                }
                "archive-empty" => self.page = Page::Archive,
                "create:ssh" => {
                    let home = crate::config::home();
                    self.add_inputs(vec![home.join("Documents"), home.join("Pictures")]);
                    self.encrypt = true;
                    self.lock = Lock::Both;
                    self.ssh_keys = std::fs::read_to_string(home.join("Keys/laptop_ed25519.pub")).unwrap_or_default();
                    *self.pw1 = "correct horse battery".into();
                    *self.pw2 = "correct horse battery".into();
                }
                "unlock:ssh" => {
                    let home = crate::config::home();
                    self.key_file = Some(home.join("Keys/laptop_ed25519"));
                    self.key_locked = true;
                    self.prompt = Some(Prompt::Password {
                        path: home.join("Documents/Taxes 2026.lode"),
                        purpose: Purpose::Browse,
                        input: Zeroizing::new(String::new()),
                        error: None,
                        pubkey_only: false,
                        has_keys: true,
                        foreign: false,
                        focus: true,
                    });
                }
                "dialog:newfolder" => {
                    self.open_dialog(DialogKind::Folder { action: "Extract here" }, "Extract to", None, |v| {
                        v.into_iter().next().map(Picked::ExtractToFor)
                    });
                    if let Some(fd) = self.dialog.as_mut().and_then(|d| d.fd.as_mut()) {
                        fd.start_new_folder("Game backups".into());
                    }
                }
                s @ ("result" | "result:compact" | "result:fail") => {
                    self.compact = s == "result:compact";
                    self.result = Some(if s == "result:fail" {
                        ResultView::new(false, "Something went wrong", vec!["Cannot read /nowhere: not found".into()])
                    } else {
                        let p = crate::config::home().join("Desktop/Desktop.lode");
                        ResultView {
                            sizes: Some((883_534_643, 907_478_220)),
                            mark_hint: Some("Verified".into()),
                            show: Some(p.clone()),
                            open: Some(p),
                            ..ResultView::new(true, "Created Desktop.lode", vec![])
                        }
                    });
                }
                s if s.starts_with("wizard:") => {
                    let mut w = Wizard::new(&self.cfg);
                    w.set_step(s[7..].parse().unwrap_or(0));
                    self.wizard = Some(w);
                }
                _ => {}
            }
        }
        // LODE_SCENE=versions: the Manage versions window, version 1 picked and
        // waiting for confirmation. LODE_TEST_PRUNE=N: remove version N and
        // compact, for real.
        {
            static VERSIONS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            let ready = self.job.is_none() && self.opened.as_ref().is_some_and(|o| o.archive.is_some());
            if ready && !VERSIONS.load(Ordering::SeqCst) {
                if std::env::var("LODE_SCENE").is_ok_and(|s| s == "versions") {
                    VERSIONS.store(true, Ordering::SeqCst);
                    let a = self.opened.as_ref().and_then(|o| o.archive.as_ref()).expect("ready");
                    let versions = a
                        .index()
                        .generations
                        .iter()
                        .map(|g| (g.number, g.created, g.label.clone(), g.replace))
                        .collect();
                    self.prompt = Some(Prompt::Versions {
                        versions,
                        remove: BTreeSet::from([1]),
                        free_space: true,
                        confirm: true,
                    });
                } else if std::env::var("LODE_SCENE").is_ok_and(|s| s == "keys") {
                    VERSIONS.store(true, Ordering::SeqCst);
                    let path = self.opened.as_ref().map(|o| o.path.clone()).expect("ready");
                    let slots = lode::keyslots::list(&path, &[]).unwrap_or_default();
                    self.prompt = Some(Prompt::Keys {
                        slots: slots.into_iter().map(|s| s.kind).collect(),
                        pw1: Zeroizing::new(String::new()),
                        pw2: Zeroizing::new(String::new()),
                        pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIdnnSPJqdZ01tKWI4SQUC5/kfpCNhVJvZGKXoI++/uv"
                            .into(),
                        change: None,
                        confirm_remove: Some(0),
                        error: None,
                    });
                } else if let Ok(pw) = std::env::var("LODE_TEST_KEY_ADD") {
                    VERSIONS.store(true, Ordering::SeqCst);
                    let a = self.opened.as_ref().and_then(|o| o.archive.as_ref()).expect("ready");
                    let slot = lode::keyslots::NewSlot::Password(
                        Zeroizing::new(pw.into_bytes()),
                        lode::crypto::KdfParams { m_kib: 8 * 1024, t: 1, p: 1 },
                    );
                    self.job = Some(jobs::keys(ctx, a, jobs::KeyOp::Add(slot)));
                } else if let Some(n) = std::env::var("LODE_TEST_PRUNE").ok().and_then(|v| v.parse().ok()) {
                    VERSIONS.store(true, Ordering::SeqCst);
                    let a = self.opened.as_ref().and_then(|o| o.archive.as_ref()).expect("ready");
                    self.job = Some(jobs::maintain(ctx, a, vec![n], true));
                }
            }
        }
        // LODE_TEST_CREATE=1: press Create archive once the scene filled the
        // page in, then close the result, to show the page as it is after.
        if std::env::var_os("LODE_TEST_CREATE").is_some() {
            static STEP: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
            match STEP.load(Ordering::SeqCst) {
                0 if n > 5 && self.job.is_none() => {
                    STEP.store(1, Ordering::SeqCst);
                    self.create_clicked(ctx);
                }
                1 if self.job.is_none() && self.result.is_some() => {
                    STEP.store(2, Ordering::SeqCst);
                    self.result = None;
                    self.page = Page::Create;
                }
                _ => {}
            }
        }
        if let Ok(dest) = std::env::var("LODE_TEST_EXTRACT_TO") {
            static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if self.job.is_none() && !DONE.load(Ordering::SeqCst) {
                if let Some(all) = self.opened.as_ref().map(|o| o.view.clone()) {
                    DONE.store(true, Ordering::SeqCst);
                    self.extract_entries(ctx, PathBuf::from(dest), all, Overwrite::Never);
                }
            }
        }
        let shot_frame: u32 = std::env::var("LODE_SHOT_FRAME").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
        // LODE_SHOT_JOB_MS=N: take the shot while a job runs, N ms after it started.
        let mid_job = std::env::var("LODE_SHOT_JOB_MS")
            .ok()
            .and_then(|v| v.parse::<u128>().ok())
            .is_some_and(|ms| self.job.as_ref().is_some_and(|j| j.started.elapsed().as_millis() >= ms));
        if n == shot_frame && self.job.is_none() && std::env::var_os("LODE_SHOT_JOB_MS").is_none()
            || mid_job
            || n == shot_frame + 3000
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                let (w, h) = (img.size[0] as u32, img.size[1] as u32);
                let rgba: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_srgba_unmultiplied()).collect();
                let _ = std::fs::write(&out, crate::png::encode(w, h, &rgba));
                std::process::exit(0);
            })));
        }
        ctx.request_repaint();
    }
}

// ---------------------------------------------------------------------------
// Views

impl LodeApp {
    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui.ctx());
        ui.horizontal(|ui| {
            ui.add(crate::logo::image(ui.ctx(), 34.0));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("Lode").size(19.0).strong());
                ui.label(RichText::new("Archive manager").size(11.5).color(p.muted));
            });
        });
        ui.add_space(22.0);
        if theme::nav_item(ui, "➕", "Create archive", self.page == Page::Create).clicked() {
            self.page = Page::Create;
        }
        let label = match &self.opened {
            Some(o) => jobs::file_name(&o.path),
            None => "Open archive".into(),
        };
        if theme::nav_item(ui, "📦", &label, self.page == Page::Archive).clicked() {
            self.page = Page::Archive;
        }
        if theme::nav_item(ui, "⚙", "Settings", self.page == Page::Settings).clicked() {
            self.page = Page::Settings;
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.label(RichText::new(format!("Lode {}", env!("CARGO_PKG_VERSION"))).size(11.5).color(p.muted));
        });
    }

    fn create_page(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(&ctx);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    theme::h1(ui, "Create archive");
                    theme::muted(ui, "Pack files and folders into a compressed, verifiable .lode archive.");
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let ready = !self.inputs.is_empty() && self.job.is_none();
                    if theme::primary(ui, "Create archive", ready).clicked() {
                        self.create_clicked(&ctx);
                    }
                });
            });
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).color(p.danger));
            }
            ui.add_space(8.0);

            theme::card(ui, |ui| {
                let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
                let resp = theme::drop_zone(ui, !self.inputs.is_empty(), hovering);
                let start = self.inputs.last().and_then(|f| f.parent()).map(Path::to_path_buf);
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    self.open_dialog(DialogKind::Add { folders: false }, "Add files and folders", start.clone(), |v| {
                        Some(Picked::Add(v))
                    });
                }
                ui.horizontal(|ui| {
                    if theme::secondary(ui, "+  Add files").clicked() {
                        self.open_dialog(
                            DialogKind::Add { folders: false },
                            "Add files and folders",
                            start.clone(),
                            |v| Some(Picked::Add(v)),
                        );
                    }
                    if theme::secondary(ui, "+  Add folder").clicked() {
                        self.open_dialog(DialogKind::Add { folders: true }, "Add a folder", start.clone(), |v| {
                            Some(Picked::Add(v))
                        });
                    }
                    if !self.inputs.is_empty() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::ghost(ui, "Clear", p.muted).clicked() {
                                self.inputs.clear();
                                if self.output_auto {
                                    self.output.clear();
                                }
                            }
                            theme::muted(ui, format!("{} item(s)", self.inputs.len()));
                        });
                    }
                });
                let mut remove = None;
                for (i, f) in self.inputs.iter().enumerate() {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(20.0, 20.0), Sense::hover());
                        theme::paint_file_icon(ui.painter(), r.center(), f.is_dir(), p.gold);
                        ui.label(RichText::new(jobs::file_name(f)).strong());
                        let parent = f.parent().map(tilde).unwrap_or_default();
                        let room = (ui.available_width() - 36.0).max(20.0);
                        ui.allocate_ui_with_layout(Vec2::new(room, 20.0), Layout::left_to_right(Align::Center), |ui| {
                            ui.add(egui::Label::new(RichText::new(parent).color(p.muted).size(12.5)).truncate());
                        });
                        if theme::close_button(ui, 24.0, "Remove").clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    self.inputs.remove(i);
                    if self.output_auto && !self.inputs.is_empty() {
                        self.output = tilde(&jobs::suggest_output(&self.inputs));
                    }
                }
            });
            ui.add_space(4.0);

            theme::card(ui, |ui| {
                theme::h2(ui, "Options");
                ui.add_space(4.0);
                egui::Grid::new("opts").num_columns(2).spacing([18.0, 14.0]).show(ui, |ui| {
                    grid_label(ui, "Save as");
                    ui.horizontal(|ui| {
                        let w = (ui.available_width() - 110.0).max(200.0);
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut self.output).desired_width(w).hint_text("archive.lode"),
                            )
                            .changed()
                        {
                            self.output_auto = false;
                        }
                        if theme::secondary(ui, "Browse…").clicked() {
                            let start = if self.output.trim().is_empty() {
                                None
                            } else {
                                Some(expand_tilde(self.output.trim()))
                            };
                            self.open_dialog(DialogKind::SaveArchive, "Save archive as", start, |v| {
                                v.into_iter().next().map(Picked::SaveAs)
                            });
                        }
                    });
                    ui.end_row();

                    grid_label(ui, "Recovery data");
                    ui.vertical(|ui| {
                        ui.add(egui::Slider::new(&mut self.recovery, 0.0..=20.0).step_by(0.5).suffix(" %"));
                        theme::muted(ui, theme::recovery_hint(self.recovery));
                    });
                    ui.end_row();

                    grid_label(ui, "Encryption");
                    ui.vertical(|ui| {
                        theme::switch_row(
                            ui,
                            &mut self.encrypt,
                            "Protect with password or SSH key",
                            "Encrypts the contents and hides the file names.",
                        );
                        if self.encrypt {
                            self.encryption_ui(ui);
                        }
                    });
                    ui.end_row();
                });
            });
        });
    }

    /// Password and SSH key fields of the create page.
    fn encryption_ui(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui.ctx());
        ui.horizontal(|ui| {
            ui.label(RichText::new("✔").color(p.success));
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "File names, folders, sizes and dates are hidden too: without the password or key \
                         nobody can see what is inside, not even the list of files.",
                    )
                    .color(p.success)
                    .size(12.5),
                )
                .wrap(),
            );
        });
        ui.add_space(6.0);
        theme::segmented(
            ui,
            &mut self.lock,
            &[(Lock::Password, "Password"), (Lock::Ssh, "SSH key"), (Lock::Both, "Both")],
        );
        ui.add_space(6.0);
        let w = 300.0;
        if self.lock.password() {
            ui.add(
                egui::TextEdit::singleline(&mut *self.pw1)
                    .password(!self.show_pw)
                    .hint_text("Password")
                    .desired_width(w),
            );
            ui.add(
                egui::TextEdit::singleline(&mut *self.pw2)
                    .password(!self.show_pw)
                    .hint_text("Repeat password")
                    .desired_width(w),
            );
            theme::strength_bar(ui, &self.pw1);
            theme::checkbox(ui, &mut self.show_pw, "Show password");
            if !self.pw2.is_empty() && *self.pw1 != *self.pw2 {
                ui.label(RichText::new("Passwords do not match").color(p.danger).size(12.5));
            }
        }
        if self.lock.ssh() {
            if self.lock.password() {
                ui.add_space(8.0);
            }
            ui.label(RichText::new("SSH public key").strong());
            ui.add(
                egui::TextEdit::multiline(&mut self.ssh_keys)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Paste a public key: ssh-ed25519 AAAA… (one per line)")
                    .desired_rows(2)
                    .desired_width(ui.available_width().min(520.0)),
            );
            ui.horizontal(|ui| {
                if theme::secondary(ui, "Load from file…").on_hover_text("Choose a public key file (.pub)").clicked()
                {
                    self.open_dialog(DialogKind::OpenFile, "Public key file", None, |v| {
                        v.into_iter().next().map(Picked::PublicKeyFile)
                    });
                }
                theme::muted(ui, "or paste it above. Only the public key goes here, never the private key.");
            });
            for k in parse_key_lines(&self.ssh_keys) {
                ui.horizontal(|ui| match &k.key {
                    Ok(_) => {
                        ui.label(RichText::new("✔").color(p.success));
                        let g =
                            theme::single_line(ui, &k.label, FontId::proportional(12.5), p.muted, ui.available_width());
                        ui.label(g).on_hover_text(k.label.as_str());
                    }
                    Err(e) => {
                        ui.label(RichText::new("✖").color(p.danger));
                        ui.label(RichText::new(format!("Line {}: {e}", k.line)).color(p.danger).size(12.5));
                    }
                });
            }
        }
        ui.add_space(2.0);
        theme::muted(
            ui,
            match self.lock {
                Lock::Password => "There is no way to recover a forgotten password.",
                Lock::Ssh => {
                    "Only the matching private key opens it: you choose that file when opening the archive. \
                     Keep it safe with a backup; without it nobody can open the archive."
                }
                Lock::Both => "Either the password or the SSH key opens it. Lose both and nobody can open it.",
            },
        );
        #[cfg(feature = "screenshot")]
        if std::env::var("LODE_SCENE").is_ok_and(|s| s == "create:ssh") {
            ui.scroll_to_cursor(Some(Align::Max));
        }
    }

    fn rows(&mut self) -> Vec<Row> {
        if let Some(r) = &self.rows {
            return r.clone();
        }
        let Some(o) = &self.opened else { return Vec::new() };
        let q = self.search.trim().to_lowercase();
        let mut map: BTreeMap<(bool, String), Row> = BTreeMap::new();
        for e in &o.view {
            if !q.is_empty() {
                let s = e.path_lossy();
                if s.to_lowercase().contains(&q) {
                    map.insert(
                        (e.kind() != Kind::Dir, s.clone()),
                        Row {
                            name: s,
                            path: e.path.clone(),
                            is_dir: e.kind() == Kind::Dir,
                            size: e.size,
                            mtime: e.mtime.sec,
                        },
                    );
                }
                continue;
            }
            let rest: &[u8] = if self.dir.is_empty() {
                &e.path
            } else if e.path.starts_with(&self.dir) && e.path.get(self.dir.len()) == Some(&b'/') {
                &e.path[self.dir.len() + 1..]
            } else {
                continue;
            };
            let (first, deeper) = match rest.iter().position(|&b| b == b'/') {
                Some(i) => (&rest[..i], true),
                None => (rest, false),
            };
            let name = String::from_utf8_lossy(first).into_owned();
            let mut path = self.dir.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(first);
            let is_dir = deeper || e.kind() == Kind::Dir;
            let row = map.entry((!is_dir, name.clone())).or_insert(Row { name, path, is_dir, size: 0, mtime: 0 });
            if e.kind() == Kind::File {
                row.size += e.size;
            }
            if !deeper {
                row.mtime = e.mtime.sec;
            }
        }
        let v: Vec<Row> = map.into_values().collect();
        self.rows = Some(v.clone());
        v
    }

    fn archive_page(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(&ctx);
        if self.opened.is_none() {
            theme::h1(ui, "Open archive");
            theme::muted(ui, "Browse, extract, verify and repair .lode archives.");
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(10.0);
                    ui.add(crate::logo::image(ui.ctx(), 72.0));
                    ui.add_space(6.0);
                    if theme::primary(ui, "Open an archive…", self.dialog.is_none()).clicked() {
                        let start = self.cfg.recent.first().and_then(|r| r.parent()).map(Path::to_path_buf);
                        self.open_dialog(DialogKind::OpenArchive, "Open archive", start, |v| {
                            v.into_iter().next().map(Picked::OpenArchive)
                        });
                    }
                    theme::muted(ui, "or drop a .lode file on this window");
                    ui.add_space(6.0);
                });
            });
            let recent: Vec<PathBuf> = self.cfg.recent.iter().filter(|r| r.exists()).cloned().collect();
            if !recent.is_empty() {
                ui.add_space(6.0);
                theme::card(ui, |ui| {
                    theme::h2(ui, "Recent");
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for r in recent {
                        if theme::row_button(ui, "📦", &tilde(&r)).clicked() {
                            self.begin_open(&ctx, r, Purpose::Browse);
                        }
                    }
                });
            }
            return;
        }

        // Header
        let (name, path, encrypted, recovery, protected, unique, gens, gen_sel, total, count, foreign) = {
            let o = self.opened.as_ref().unwrap();
            let total = o.view.iter().filter(|e| e.kind() == Kind::File).map(|e| e.size).sum::<u64>();
            let foreign = o.foreign.as_ref().map(|f| (f.format.clone(), f.encrypted));
            let (encrypted, recovery, protected, unique, gens) = match &o.archive {
                Some(a) => {
                    let t = a.trailer();
                    (
                        a.header().encrypted(),
                        t.recovery_len,
                        t.protected_len,
                        a.stats().unique_bytes,
                        a.index()
                            .generations
                            .iter()
                            .map(|g| (g.number, g.label.clone(), g.replace))
                            .collect::<Vec<_>>(),
                    )
                }
                None => (false, 0, 0, total, Vec::new()),
            };
            (
                jobs::file_name(&o.path),
                o.path.clone(),
                encrypted,
                recovery,
                protected,
                unique,
                gens,
                o.generation,
                total,
                o.view.len(),
                foreign,
            )
        };
        let file_len = self.opened.as_ref().map(|o| o.file_len).unwrap_or(0);
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(crate::logo::image(ui.ctx(), 46.0));
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.set_max_width((ui.available_width() - 40.0).max(120.0));
                    ui.add(egui::Label::new(RichText::new(&name).size(19.0).strong()).truncate());
                    theme::muted(
                        ui,
                        format!(
                            "{count} items · {} of data · {} on disk{}",
                            human(total),
                            human(file_len),
                            if file_len > 0 && total > 0 {
                                format!(" · {:.2}:1", total as f64 / file_len as f64)
                            } else {
                                String::new()
                            }
                        ),
                    );
                    ui.horizontal(|ui| {
                        if let Some((format, enc)) = &foreign {
                            theme::badge(ui, &format!("{format} archive"), p.muted).on_hover_text(
                                "An archive in another format, read with libarchive. Convert it to .lode to get \
                                 recovery data, deduplication and Lode's verification.",
                            );
                            if *enc {
                                theme::badge(ui, "🔑 Password protected", p.gold);
                            }
                            return;
                        }
                        if encrypted {
                            theme::badge(ui, "🔑 Encrypted", p.gold).on_hover_text(
                                "Contents and file names are encrypted. Without the password or key nobody can see \
                                 what is inside, not even the file list. You see the names because you unlocked it.",
                            );
                        }
                        if recovery > 0 {
                            let pct = recovery as f64 * 100.0 / protected.max(1) as f64;
                            theme::badge(ui, &format!("🛡 Recovery {pct:.1} %"), p.accent).on_hover_text(format!(
                                "Repair data: if part of this archive gets damaged (bad disk sectors, a failing drive, \
                                 an interrupted copy), Lode can rebuild up to about {pct:.1} % of it with Repair. \
                                 Higher is safer but makes the archive bigger; around 3 % is recommended. Small \
                                 archives show a slightly higher value because there is always some minimum."
                            ));
                        } else {
                            theme::badge(ui, "No recovery data", p.muted).on_hover_text(
                                "Damage is still detected by Verify, but cannot be repaired. Add recovery data with \
                                 `lode protect`.",
                            );
                        }
                        if total > unique {
                            theme::badge(ui, &format!("♻ Deduplication saved {}", human(total - unique)), p.muted);
                        }
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    if theme::close_button(ui, 30.0, "Close archive").clicked() {
                        self.opened = None;
                        self.rows = None;
                    }
                });
            });
        });
        if self.opened.is_none() {
            return;
        }

        // Toolbar
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            let sel = self.selected.len();
            if theme::primary(ui, "Extract all…", self.job.is_none()).clicked() {
                let entries = self.opened.as_ref().unwrap().view.clone();
                let start = path.parent().map(Path::to_path_buf);
                self.open_dialog(DialogKind::Folder { action: "Extract here" }, "Extract to", start, move |v| {
                    v.into_iter().next().map(|dest| Picked::ExtractInto(dest, entries))
                });
            }
            if sel > 0 && theme::secondary(ui, &format!("Extract selected ({sel})…")).clicked() {
                let entries = self.selected_entries();
                let start = path.parent().map(Path::to_path_buf);
                self.open_dialog(
                    DialogKind::Folder { action: "Extract here" },
                    "Extract selected to",
                    start,
                    move |v| v.into_iter().next().map(|dest| Picked::ExtractInto(dest, entries)),
                );
            }
            let check = if foreign.is_some() { "✔ Test" } else { "✔ Verify" };
            if theme::secondary(ui, check).on_hover_text("Read every file and check it against its checksum.").clicked()
            {
                self.check_opened(&ctx);
            }
            if foreign.is_some()
                && theme::secondary(ui, "Convert to .lode")
                    .on_hover_text(
                        "Create a .lode archive next to this one with the same files, plus recovery data, \
                         deduplication and verification. The original is kept.",
                    )
                    .clicked()
            {
                self.convert_opened(&ctx);
            }
            if recovery > 0 && theme::secondary(ui, "🛠 Repair").clicked() {
                self.job = Some(jobs::repair(&ctx, path.clone()));
            }
            if gens.len() > 1 {
                let current = gen_sel.unwrap_or_else(|| gens.last().map(|g| g.0).unwrap_or(1));
                let mut chosen = current;
                egui::ComboBox::from_id_salt("gen").selected_text(format!("Version {current}")).show_ui(ui, |ui| {
                    for (n, label, snap) in gens.iter().rev() {
                        let text = format!(
                            "Version {n}{}{}",
                            if *snap { " · snapshot" } else { "" },
                            if label.is_empty() { String::new() } else { format!(" · {label}") }
                        );
                        ui.selectable_value(&mut chosen, *n, text);
                    }
                });
                if chosen != current {
                    let o = self.opened.as_mut().unwrap();
                    match o.archive.as_ref().map(|a| a.view(Some(chosen))).unwrap_or_else(|| Ok(o.view.clone())) {
                        Ok(v) => {
                            o.view = v;
                            o.generation = Some(chosen);
                            self.rows = None;
                            self.selected.clear();
                            self.dir.clear();
                        }
                        Err(e) => self.fail(e.to_string()),
                    }
                }
            }
            if encrypted
                && foreign.is_none()
                && theme::secondary(ui, "🔑 Keys…")
                    .on_hover_text("Add, change or remove the passwords and keys that open this archive.")
                    .clicked()
            {
                if let Ok(slots) = lode::keyslots::list(&path, &[]) {
                    self.prompt = Some(Prompt::Keys {
                        slots: slots.into_iter().map(|s| s.kind).collect(),
                        pw1: Zeroizing::new(String::new()),
                        pw2: Zeroizing::new(String::new()),
                        pubkey: String::new(),
                        change: None,
                        confirm_remove: None,
                        error: None,
                    });
                }
            }
            if foreign.is_none()
                && self.opened.as_ref().is_some_and(|o| o.archive.is_some())
                && theme::secondary(ui, "Manage versions…")
                    .on_hover_text("Remove old versions and free the space they use.")
                    .clicked()
            {
                if let Some(a) = self.opened.as_ref().and_then(|o| o.archive.as_ref()) {
                    let mut versions: Vec<_> = a
                        .index()
                        .generations
                        .iter()
                        .map(|g| (g.number, g.created, g.label.clone(), g.replace))
                        .collect();
                    versions.sort_by_key(|v| v.0);
                    self.prompt =
                        Some(Prompt::Versions { versions, remove: BTreeSet::new(), free_space: true, confirm: false });
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(egui::TextEdit::singleline(&mut self.search).hint_text("🔍 Search").desired_width(220.0))
                    .changed()
                {
                    self.rows = None;
                }
            });
        });

        // Breadcrumb
        if self.search.trim().is_empty() {
            ui.horizontal(|ui| {
                if theme::ghost(ui, "🏠", p.accent).on_hover_text("Top of the archive").clicked() {
                    self.dir.clear();
                    self.rows = None;
                }
                let dir = self.dir.clone();
                let comps: Vec<&[u8]> = if dir.is_empty() { vec![] } else { dir.split(|&b| b == b'/').collect() };
                for (i, c) in comps.iter().enumerate() {
                    ui.label(RichText::new("›").color(p.muted));
                    let last = i + 1 == comps.len();
                    let label = String::from_utf8_lossy(c);
                    if theme::ghost(ui, &label, if last { p.text } else { p.accent }).clicked() && !last {
                        self.dir = comps[..=i].join(&b'/');
                        self.rows = None;
                    }
                }
            });
        }

        // Listing
        let rows = self.rows();
        theme::card(ui, |ui| {
            let row_h = 30.0;
            {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), Sense::hover());
                let f = egui::FontId::proportional(12.5);
                let painter = ui.painter();
                painter.text(
                    rect.left_center() + Vec2::new(32.0, 0.0),
                    egui::Align2::LEFT_CENTER,
                    "Name",
                    f.clone(),
                    p.muted,
                );
                painter.text(
                    egui::pos2(rect.right() - 160.0, rect.center().y),
                    egui::Align2::RIGHT_CENTER,
                    "Size",
                    f.clone(),
                    p.muted,
                );
                painter.text(
                    egui::pos2(rect.right() - 8.0, rect.center().y),
                    egui::Align2::RIGHT_CENTER,
                    "Modified",
                    f,
                    p.muted,
                );
            }
            ui.separator();
            if rows.is_empty() {
                ui.add_space(10.0);
                theme::muted(
                    ui,
                    if self.search.is_empty() { "This folder is empty." } else { "Nothing matches your search." },
                );
                return;
            }
            let mut enter: Option<Vec<u8>> = None;
            let mut open_file: Option<Vec<u8>> = None;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, rows.len(), |ui, range| {
                for r in &rows[range] {
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h), Sense::click());
                    let selected = self.selected.contains(&r.path);
                    let painter = ui.painter();
                    if selected {
                        painter.rect_filled(rect, CornerRadius::same(6), p.accent.linear_multiply(0.22));
                    } else if resp.hovered() {
                        painter.rect_filled(rect, CornerRadius::same(6), p.card_hover);
                    }
                    theme::paint_file_icon(
                        painter,
                        rect.left_center() + Vec2::new(16.0, 0.0),
                        r.is_dir,
                        if r.is_dir { p.gold } else { p.muted },
                    );
                    let name_w = rect.width() - 290.0;
                    let galley =
                        painter.layout(r.name.clone(), egui::FontId::proportional(14.0), p.text, name_w.max(60.0));
                    let pos = rect.left_center() + Vec2::new(32.0, -galley.size().y / 2.0);
                    painter
                        .with_clip_rect(egui::Rect::from_min_size(rect.min, Vec2::new(name_w + 30.0, rect.height())))
                        .galley(pos, galley, p.text);
                    if !r.is_dir || r.size > 0 {
                        painter.text(
                            egui::pos2(rect.right() - 160.0, rect.center().y),
                            egui::Align2::RIGHT_CENTER,
                            human(r.size),
                            egui::FontId::proportional(13.0),
                            p.muted,
                        );
                    }
                    if r.mtime != 0 {
                        painter.text(
                            egui::pos2(rect.right() - 8.0, rect.center().y),
                            egui::Align2::RIGHT_CENTER,
                            crate::local_time(r.mtime),
                            egui::FontId::proportional(13.0),
                            p.muted,
                        );
                    }
                    if resp.clicked() {
                        let now = ts_now();
                        let double = self.last_click.as_ref().is_some_and(|(pth, t)| *pth == r.path && now - t < 0.4);
                        self.last_click = Some((r.path.clone(), now));
                        let ctrl = ui.input(|i| i.modifiers.command);
                        if double {
                            if r.is_dir {
                                enter = Some(r.path.clone());
                            } else {
                                open_file = Some(r.path.clone());
                            }
                        } else if ctrl {
                            if !self.selected.remove(&r.path) {
                                self.selected.insert(r.path.clone());
                            }
                        } else {
                            self.selected.clear();
                            self.selected.insert(r.path.clone());
                        }
                    }
                }
            });
            if let Some(d) = enter {
                self.dir = d;
                self.search.clear();
                self.rows = None;
                self.selected.clear();
            }
            if let Some(f) = open_file {
                self.preview(&ctx, f);
            }
        });
    }

    /// Double-click on a file: extract it to a private cache folder and open
    /// it with the default application.
    fn preview(&mut self, ctx: &egui::Context, path: Vec<u8>) {
        let Some(o) = &self.opened else { return };
        let Some(e) = o.view.iter().find(|e| e.path == path).cloned() else { return };
        // Only regular files: opening a symlink could reach outside the archive.
        if !matches!(e.kind(), Kind::File | Kind::Hardlink) {
            return;
        }
        let cache = preview_root().join(format!("{}-{}", std::process::id(), ts_now() as u64));
        if o.foreign.is_some() {
            // Other formats are extracted with their full path.
            let target = cache.join(std::ffi::OsStr::from_bytes(&e.path));
            self.open_after_extract = Some(target);
            self.extract_entries(ctx, cache, vec![e], Overwrite::Never);
            return;
        }
        let mut single = e.clone();
        let name = e.path.rsplit(|&b| b == b'/').next().unwrap_or(&e.path).to_vec();
        single.path = name.clone();
        let target = cache.join(String::from_utf8_lossy(&name).into_owned());
        self.open_after_extract = Some(target);
        self.extract_entries(ctx, cache, vec![single], Overwrite::Never);
    }

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(&ctx);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            theme::h1(ui, "Settings");
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                theme::h2(ui, "Appearance");
                if theme::segmented(
                    ui,
                    &mut self.cfg.theme,
                    &[(ThemeChoice::System, "System"), (ThemeChoice::Light, "Light"), (ThemeChoice::Dark, "Dark")],
                ) {
                    apply_theme(&ctx, self.cfg.theme);
                    self.cfg.save();
                }
            });
            theme::card(ui, |ui| {
                theme::h2(ui, "Recovery data");
                theme::muted(ui, "Added to every new archive, including ones made from the right-click menu.");
                ui.add_space(4.0);
                if ui
                    .add(egui::Slider::new(&mut self.cfg.recovery_percent, 0.0..=20.0).step_by(0.5).suffix(" %"))
                    .changed()
                {
                    self.recovery = self.cfg.recovery_percent;
                    self.cfg.save();
                }
                ui.add(
                    egui::Label::new(RichText::new(theme::recovery_hint(self.cfg.recovery_percent)).color(p.muted))
                        .wrap(),
                );
            });
            theme::card(ui, |ui| {
                theme::h2(ui, "Desktop integration");
                if integrate::sandboxed() {
                    theme::muted(ui, integrate::SANDBOX_NOTE);
                    return;
                }
                let exe = integrate::current_exe();
                let mut desktop = integrate::desktop_enabled();
                if theme::switch_row(
                    ui,
                    &mut desktop,
                    "Show Lode in the application menu",
                    "Adds the Lode launcher and icon, and opens .lode files with Lode.",
                ) {
                    let r = if desktop { integrate::enable_desktop(&exe) } else { integrate::disable_desktop() };
                    self.integration_error = r.err().map(|e| e.to_string());
                }
                ui.add_space(6.0);
                let mut menu = integrate::context_menu_enabled();
                if theme::switch_row(
                    ui,
                    &mut menu,
                    "Add Lode to the right-click menu",
                    "Dolphin gets a “Lode” submenu: compress here, compress with password, extract here, verify.",
                ) {
                    self.integration_error = integrate::set_context_menu(menu, &exe).err().map(|e| e.to_string());
                }
                if let Some(e) = &self.integration_error {
                    ui.label(RichText::new(format!("Could not update integration: {e}")).color(p.danger));
                }
            });
            theme::card(ui, |ui| {
                theme::h2(ui, "Help");
                ui.horizontal(|ui| {
                    if theme::secondary(ui, "Run the setup wizard again").clicked() {
                        self.wizard = Some(Wizard::new(&self.cfg));
                    }
                    let p = theme::palette(ui.ctx());
                    if theme::ghost(ui, "Documentation and source code", p.accent)
                        .on_hover_text("https://github.com/narl3yyy-svg/lode")
                        .clicked()
                    {
                        let _ =
                            std::process::Command::new("xdg-open").arg("https://github.com/narl3yyy-svg/lode").spawn();
                    }
                });
                theme::muted(ui, format!("Lode {} · Archive format v1 · GPL-3.0-or-later", env!("CARGO_PKG_VERSION")));
            });
        });
    }

    fn compact_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let p = palette(&ctx);
        if let Some(r) = self.result.as_ref().filter(|_| self.job.is_none()) {
            Self::result_body(ui, r, &p);
            if !self.queue.is_empty() {
                theme::muted(ui, format!("{} more waiting", self.queue.len()));
            }
            ui.add_space(8.0);
            let (show, open) = (r.show.clone(), r.open.clone());
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if theme::primary(ui, "Done", true).clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if let Some(s) = show {
                    if theme::secondary(ui, "Show in folder").clicked() {
                        show_in_folder(&s);
                    }
                }
                if let Some(o) = open {
                    if theme::secondary(ui, "Open archive").clicked() {
                        let _ = std::process::Command::new(integrate::current_exe()).arg("open").arg(o).spawn();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            ui.add(crate::logo::image(ui.ctx(), 40.0));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                let title = self.job.as_ref().map(|j| j.title.clone()).unwrap_or_else(|| "Lode".into());
                ui.add(egui::Label::new(RichText::new(title).size(17.0).strong()).truncate());
                if !self.queue.is_empty() {
                    theme::muted(ui, format!("{} more waiting", self.queue.len()));
                }
            });
        });
        ui.add_space(10.0);
        if let Some(job) = &self.job {
            Self::progress_body(ui, job, &p);
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if theme::danger(ui, "Cancel").clicked() {
                    job.cancel();
                    self.queue.clear();
                }
            });
            return;
        }
        if self.prompt.is_none() && self.dialog.is_none() && self.queue.is_empty() {
            // Nothing left to do (e.g. the folder picker was cancelled).
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                theme::muted(ui, "Waiting…");
            });
        }
    }

    fn progress_body(ui: &mut egui::Ui, job: &Job, p: &theme::Palette) {
        let (stage, since) = job.stage();
        let (done, total) = job.counts();
        let elapsed = since.elapsed().as_secs_f64().max(0.001);
        // After the main work, say what is still going on rather than
        // sitting at 100 %.
        let step = match stage {
            Stage::Files => String::new(),
            Stage::Unpacking => "Reading the archive · ".into(),
            s => format!("{} · ", s.label()),
        };
        match job.fraction() {
            Some(f) => {
                ui.add(
                    egui::ProgressBar::new(f).fill(p.accent).desired_height(10.0).corner_radius(CornerRadius::same(5)),
                );
                let rate = done as f64 / elapsed;
                let eta = match ((total - done.min(total)) as f64 / rate).ceil() {
                    s if rate > 0.0 && total > done && elapsed > 0.5 => format!(" · {}", time_left(s)),
                    _ => String::new(),
                };
                theme::muted(ui, format!("{step}{} of {} · {}/s{eta}", human(done), human(total), human(rate as u64)));
            }
            None => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    let text =
                        if stage == Stage::Files { job.waiting.to_string() } else { format!("{}…", stage.label()) };
                    theme::muted(ui, text);
                });
            }
        }
    }

    /// A finished task: a green check (or red cross) with the title, then the
    /// size comparison or the message lines.
    fn result_body(ui: &mut egui::Ui, r: &ResultView, p: &theme::Palette) {
        ui.horizontal(|ui| {
            let mark = theme::status_mark(ui, r.ok, 40.0);
            if let Some(h) = &r.mark_hint {
                mark.on_hover_text(h.as_str());
            }
            ui.add_space(2.0);
            ui.add(egui::Label::new(RichText::new(&r.title).size(17.0).strong()).truncate());
        });
        ui.add_space(4.0);
        if let Some((before, after)) = r.sizes {
            theme::size_compare(ui, before, after);
        }
        for l in &r.lines {
            let color = if l.starts_with('⚠') { p.gold } else { p.text };
            ui.add(egui::Label::new(RichText::new(l.as_str()).color(color)).wrap());
        }
    }

    fn job_modal(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.job else { return };
        if self.prompt.is_some() {
            return; // the password dialog shows its own progress
        }
        let p = palette(ctx);
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("job")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
            ui.set_width(460.0);
            theme::h2(ui, &job.title);
            ui.add_space(6.0);
            Self::progress_body(ui, job, &p);
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if theme::danger(ui, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            job.cancel();
        }
    }

    fn result_modal(&mut self, ctx: &egui::Context) {
        let Some(r) = &self.result else { return };
        if self.job.is_some() {
            return;
        }
        let p = palette(ctx);
        let mut close = false;
        let mut open: Option<PathBuf> = None;
        egui::Modal::new(egui::Id::unique("result")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
            ui.set_width(460.0);
            Self::result_body(ui, r, &p);
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if theme::primary(ui, "Done", true).clicked() {
                    close = true;
                }
                if let Some(s) = &r.show {
                    if theme::secondary(ui, "Show in folder").clicked() {
                        show_in_folder(s);
                    }
                }
                if let Some(o) = &r.open {
                    if theme::secondary(ui, "Open archive").clicked() {
                        open = Some(o.clone());
                        close = true;
                    }
                }
            });
        });
        if close {
            self.result = None;
        }
        if let Some(o) = open {
            self.begin_open(ctx, o, Purpose::Browse);
        }
    }

    fn prompt_modal(&mut self, ctx: &egui::Context) {
        let p = palette(ctx);
        let mut action: Option<Action> = None;
        let busy = self.job.is_some();
        match &mut self.prompt {
            None => {}
            Some(Prompt::Password { path, purpose, input, error, pubkey_only, has_keys, foreign, focus }) => {
                let foreign = *foreign;
                let pubkey_only = *pubkey_only;
                let has_keys = *has_keys;
                let key_file = self.key_file.clone();
                let key_locked = self.key_locked && key_file.is_some();
                egui::Modal::new(egui::Id::unique("pw")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
                    ui.set_width(440.0);
                    theme::h2(ui, "🔑 Encrypted archive");
                    theme::muted(ui, jobs::file_name(path));
                    if has_keys {
                        theme::muted(
                            ui,
                            if pubkey_only {
                                "Opens with the private key that belongs to the public key it was locked with."
                            } else {
                                "Opens with its password, or with the private key that belongs to its public key."
                            },
                        );
                    }
                    ui.add_space(6.0);
                    let mut submit = false;
                    #[cfg(feature = "screenshot")]
                    if let Ok(pw) = std::env::var("LODE_TEST_PASSWORD") {
                        if input.is_empty() && error.is_none() && !busy {
                            input.push_str(&pw);
                            submit = true;
                        }
                    }
                    if has_keys && !foreign {
                        ui.horizontal(|ui| {
                            ui.label("Private key");
                            match &key_file {
                                Some(k) => {
                                    let name = jobs::file_name(k);
                                    let r = theme::badge(ui, &format!("🔑 {name}"), p.accent);
                                    r.on_hover_text(k.display().to_string());
                                }
                                None => {
                                    theme::muted(ui, "none chosen");
                                }
                            }
                            let label = if key_file.is_some() { "Change…" } else { "Choose…" };
                            if theme::secondary(ui, label).clicked() {
                                let start = key_file.as_ref().and_then(|k| k.parent()).map(Path::to_path_buf);
                                action = Some(Box::new(move |app, _ctx| {
                                    app.open_dialog(DialogKind::OpenFile, "Private key file", start, |v| {
                                        v.into_iter().next().map(Picked::KeyFile)
                                    });
                                }));
                            }
                        });
                        ui.add_space(4.0);
                    }
                    let hint = match (!pubkey_only, key_locked) {
                        (true, false) => "Password",
                        (true, true) => "Password or SSH key passphrase",
                        (false, true) => "SSH key passphrase",
                        (false, false) => "",
                    };
                    if !hint.is_empty() {
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut **input)
                                .password(true)
                                .hint_text(hint)
                                .desired_width(f32::INFINITY),
                        );
                        if *focus && !busy {
                            r.request_focus();
                            *focus = false;
                        }
                        submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    }
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(p.danger));
                    }
                    if busy {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            theme::muted(ui, "Unlocking…");
                        });
                    }
                    ui.add_space(6.0);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        let ready = !(pubkey_only && key_file.is_none());
                        submit |= theme::primary(ui, "Unlock", !busy && ready).clicked();
                        if theme::secondary(ui, "Cancel").clicked() {
                            action = Some(Box::new(|app, ctx| {
                                app.prompt = None;
                                app.queue.clear();
                                if app.compact {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }));
                        }
                    });
                    if submit && !busy {
                        let pw = Zeroizing::new(input.as_bytes().to_vec());
                        let (path, purpose) = (path.clone(), purpose.clone());
                        *error = None;
                        action = Some(Box::new(move |app, ctx| {
                            if foreign {
                                if pw.is_empty() {
                                    return;
                                }
                                app.pending = Some(purpose);
                                app.job = Some(jobs::open_foreign(ctx, path, Some(pw)));
                                return;
                            }
                            let set_error = |app: &mut LodeApp, msg: String| {
                                if let Some(Prompt::Password { error, .. }) = &mut app.prompt {
                                    *error = Some(msg);
                                }
                            };
                            let mut creds = Vec::new();
                            if !pw.is_empty() && !pubkey_only {
                                creds.push(Credential::Password(pw.clone()));
                            }
                            let mut locked = Vec::new();
                            if let Some(k) = app.key_file.clone().filter(|_| has_keys) {
                                let text = match std::fs::read_to_string(&k) {
                                    Ok(t) => Zeroizing::new(t),
                                    Err(e) => return set_error(app, format!("Private key: {e}")),
                                };
                                match SecretKey::parse_file(&text) {
                                    Ok(sk) => creds.push(Credential::Secret(sk)),
                                    Err(lode::Error::KeyLocked) => locked.push(k),
                                    Err(e) => return set_error(app, format!("Private key: {}", short_err(e))),
                                }
                            }
                            if pw.is_empty() && creds.is_empty() {
                                if !locked.is_empty() {
                                    set_error(app, "Enter the passphrase of the SSH key.".into());
                                } else if pubkey_only {
                                    set_error(app, "Choose the private key file.".into());
                                }
                                return;
                            }
                            app.pending = Some(purpose);
                            let pass = (!pw.is_empty()).then_some(pw);
                            app.job = Some(jobs::open_with_ssh(ctx, path, creds, locked, pass));
                        }));
                    }
                });
            }
            Some(Prompt::Keys { slots, pw1, pw2, pubkey, change, confirm_remove, error }) => {
                use lode::keyslots::{NewSlot, SlotKind};
                egui::Modal::new(egui::Id::unique("keys")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
                    ui.set_width(540.0);
                    theme::h2(ui, "Passwords and keys");
                    theme::muted(
                        ui,
                        "Any one of these opens the archive. Changes rewrite the archive and check it before \
                         replacing the old file; its contents stay the same.",
                    );
                    ui.add_space(6.0);
                    let only_one = slots.len() == 1;
                    for (i, kind) in slots.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let text = match kind {
                                SlotKind::Password(k) => format!("🔒 Password · Argon2id {} MiB", k.m_kib / 1024),
                                SlotKind::PublicKey => "🔑 Public key (Lode or SSH)".to_string(),
                            };
                            ui.label(RichText::new(text).size(14.0));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if *confirm_remove == Some(i) {
                                    if theme::danger(ui, "Yes, remove").clicked() && !busy {
                                        action = Some(Box::new(move |app, ctx| {
                                            app.prompt = None;
                                            if let Some(a) = app.opened.as_ref().and_then(|o| o.archive.as_ref()) {
                                                app.job = Some(jobs::keys(ctx, a, jobs::KeyOp::Remove(i)));
                                            }
                                        }));
                                    }
                                } else if !only_one && theme::secondary(ui, "Remove").clicked() {
                                    *confirm_remove = Some(i);
                                }
                                if matches!(kind, SlotKind::Password(_)) && theme::secondary(ui, "Change…").clicked()
                                {
                                    *change = Some(i);
                                    *confirm_remove = None;
                                }
                            });
                        });
                    }
                    if let Some(i) = *confirm_remove {
                        ui.label(
                            RichText::new(format!(
                                "Remove slot {}? Make sure you can open the archive another way: with a password \
                                 you know or a key you have.",
                                i + 1
                            ))
                            .color(p.danger),
                        );
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(match change {
                            Some(i) => format!("New password for slot {}", *i + 1),
                            None => "Add a password".to_string(),
                        })
                        .strong(),
                    );
                    ui.add(egui::TextEdit::singleline(&mut **pw1).password(true).hint_text("Password"));
                    ui.add(egui::TextEdit::singleline(&mut **pw2).password(true).hint_text("Repeat password"));
                    ui.add_space(6.0);
                    ui.label(RichText::new("Add a public key").strong());
                    ui.add(
                        egui::TextEdit::singleline(pubkey)
                            .hint_text("ssh-ed25519 AAAA… or lodepk1…")
                            .desired_width(f32::INFINITY),
                    );
                    if let Some(e) = error.as_ref() {
                        ui.label(RichText::new(e.as_str()).color(p.danger));
                    }
                    ui.add_space(8.0);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        let has_pw = !pw1.is_empty();
                        let has_key = !pubkey.trim().is_empty();
                        let label = if change.is_some() { "Change password" } else { "Add" };
                        if theme::primary(ui, label, (has_pw || has_key) && !busy).clicked() {
                            let op = if has_pw {
                                if **pw1 != **pw2 {
                                    *error = Some("The passwords do not match.".into());
                                    None
                                } else {
                                    let pw = Zeroizing::new(pw1.as_bytes().to_vec());
                                    Some(match *change {
                                        Some(i) => jobs::KeyOp::Passwd(i, pw),
                                        None => jobs::KeyOp::Add(NewSlot::Password(pw, Default::default())),
                                    })
                                }
                            } else {
                                match lode::crypto::PublicKey::parse(pubkey.trim()) {
                                    Ok(k) => Some(jobs::KeyOp::Add(NewSlot::PublicKey(k))),
                                    Err(e) => {
                                        *error = Some(format!("That is not a public key: {}", short_err(e)));
                                        None
                                    }
                                }
                            };
                            if let Some(op) = op {
                                action = Some(Box::new(move |app, ctx| {
                                    app.prompt = None;
                                    if let Some(a) = app.opened.as_ref().and_then(|o| o.archive.as_ref()) {
                                        app.job = Some(jobs::keys(ctx, a, op));
                                    }
                                }));
                            }
                        }
                        if theme::secondary(ui, "Close").clicked() {
                            action = Some(Box::new(|app, _| app.prompt = None));
                        }
                    });
                });
            }
            Some(Prompt::Versions { versions, remove, free_space, confirm }) => {
                egui::Modal::new(egui::Id::unique("versions")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
                    ui.set_width(520.0);
                    theme::h2(ui, "Manage versions");
                    theme::muted(
                        ui,
                        "Each time files are added, the archive keeps a new version. Remove the versions you no \
                         longer need; the others stay exactly as they are.",
                    );
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                        for (n, created, label, snap) in versions.iter().rev() {
                            let mut on = remove.contains(n);
                            let text = format!(
                                "Version {n} · {}{}{}",
                                crate::local_time(*created),
                                if *snap { " · snapshot" } else { "" },
                                if label.is_empty() { String::new() } else { format!(" · {label}") }
                            );
                            if theme::checkbox(ui, &mut on, &text).changed() {
                                if on {
                                    remove.insert(*n);
                                } else {
                                    remove.remove(n);
                                }
                                *confirm = false;
                            }
                        }
                    });
                    ui.add_space(4.0);
                    if theme::checkbox(ui, free_space, "Free the space now (rewrite the archive without their data)")
                        .changed()
                    {
                        *confirm = false;
                    }
                    let all = !versions.is_empty() && remove.len() == versions.len();
                    if all {
                        ui.label(RichText::new("At least one version must stay.").color(p.danger));
                    } else if *confirm {
                        ui.label(
                            RichText::new(if *free_space {
                                "The removed versions' files will be deleted from the archive for good."
                            } else {
                                "The removed versions will no longer be listed. Their data stays in the file \
                                 until you compact it."
                            })
                            .color(p.danger),
                        );
                    } else if !*free_space && !remove.is_empty() {
                        theme::muted(ui, "Without freeing the space, the archive does not get smaller yet.");
                    }
                    ui.add_space(8.0);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        let n = remove.len();
                        let label = match (n, *confirm) {
                            (0, _) => "Remove versions".to_string(),
                            (_, true) => format!("Yes, remove {n}"),
                            (1, false) => "Remove 1 version".to_string(),
                            (_, false) => format!("Remove {n} versions"),
                        };
                        if theme::primary(ui, &label, n > 0 && !all && !busy).clicked() {
                            if *confirm {
                                let (list, compact) = (remove.iter().copied().collect::<Vec<_>>(), *free_space);
                                action = Some(Box::new(move |app, ctx| {
                                    app.prompt = None;
                                    if let Some(a) = app.opened.as_ref().and_then(|o| o.archive.as_ref()) {
                                        app.job = Some(jobs::maintain(ctx, a, list, compact));
                                    }
                                }));
                            } else {
                                *confirm = true;
                            }
                        }
                        if theme::secondary(ui, "Compact")
                            .on_hover_text(
                                "Rewrite the archive with only the data its versions use (after versions were \
                                 removed earlier). It is checked before it replaces the old file.",
                            )
                            .clicked()
                            && !busy
                        {
                            action = Some(Box::new(|app, ctx| {
                                app.prompt = None;
                                if let Some(a) = app.opened.as_ref().and_then(|o| o.archive.as_ref()) {
                                    app.job = Some(jobs::maintain(ctx, a, Vec::new(), true));
                                }
                            }));
                        }
                        if theme::secondary(ui, "Cancel").clicked() {
                            action = Some(Box::new(|app, _| app.prompt = None));
                        }
                    });
                });
            }
            Some(Prompt::Exists { message, .. }) => {
                let msg = message.clone();
                egui::Modal::new(egui::Id::unique("exists")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
                    ui.set_width(440.0);
                    theme::h2(ui, "Files already exist");
                    ui.add(egui::Label::new(msg).wrap());
                    theme::muted(ui, "Choose what to do with files that already exist in the destination.");
                    ui.add_space(8.0);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        if theme::primary(ui, "Overwrite", true).clicked() {
                            action = Some(Box::new(|app, ctx| app.retry_exists(ctx, Overwrite::Replace)));
                        }
                        if theme::secondary(ui, "Skip existing").clicked() {
                            action = Some(Box::new(|app, ctx| app.retry_exists(ctx, Overwrite::Skip)));
                        }
                        if theme::secondary(ui, "Cancel").clicked() {
                            action = Some(Box::new(|app, ctx| {
                                app.prompt = None;
                                if app.compact {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }));
                        }
                    });
                });
            }
        }
        if let Some(a) = action {
            a(self, ctx);
        }
    }

    fn retry_exists(&mut self, ctx: &egui::Context, ow: Overwrite) {
        if let Some(Prompt::Exists { retry, .. }) = self.prompt.take() {
            retry(self, ctx, ow);
        }
    }
}

/// "about 5s left", "about 3 min left", "about 1 h 10 min left".
fn time_left(secs: f64) -> String {
    let s = secs.max(1.0) as u64;
    match s {
        0..=59 => format!("about {s}s left"),
        60..=3599 => format!("about {} min left", s.div_ceil(60)),
        _ => format!("about {} h {} min left", s / 3600, (s % 3600) / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_keys() {
        let lode_key = lode::crypto::SecretKey::generate().unwrap().public().to_string();
        let text = format!(
            "\n# work laptop\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIdnnSPJqdZ01tKWI4SQUC5/kfpCNhVJvZGKXoI++/uv a@b\n\
             ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 x\n{lode_key}\nhello\n"
        );
        let k = parse_key_lines(&text);
        assert_eq!(k.len(), 4);
        assert!(k[0].key.is_ok() && k[0].label.starts_with("ed25519 · a@b · SHA256:"));
        assert_eq!(k[0].line, 3);
        assert!(k[1].key.is_err());
        assert!(k[2].key.is_ok() && k[2].label == "Lode public key");
        assert!(k[3].key.is_err());
        assert!(parse_key_lines("  \n# only a comment\n").is_empty());
    }

    #[test]
    fn tilde_roundtrip() {
        let home = crate::config::home();
        let p = home.join("Documents/a b.lode");
        assert_eq!(tilde(&p), "~/Documents/a b.lode");
        assert_eq!(expand_tilde(&tilde(&p)), p);
        assert_eq!(expand_tilde("/abs/x.lode"), PathBuf::from("/abs/x.lode"));
        assert_eq!(expand_tilde("~"), home);
        assert_eq!(plural(1, "file"), "1 file");
        assert_eq!(plural(3, "folder"), "3 folders");
        assert!(file_uri(Path::new("/a b/ü")).starts_with("file:///a%20b/%C3%BC"));
    }
}
