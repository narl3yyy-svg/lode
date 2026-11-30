//! Lode's own file dialog, drawn with the app's theme so choosing files looks
//! and feels like the rest of Lode (instead of the desktop's dialog).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use eframe::egui::{self, Align, CornerRadius, Key, Layout, Margin, RichText, Sense, Stroke, Vec2};

use crate::config::home;
use crate::theme::{self, human, palette};

/// What the dialog is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Choose files and folders to add (multi-select). With `folders` set,
    /// the main button adds the current folder when nothing is selected.
    Add { folders: bool },
    /// Choose a destination folder.
    Folder { action: &'static str },
    /// Choose an existing `.lode` archive.
    OpenArchive,
    /// Choose any single file (e.g. a key file).
    OpenFile,
    /// Choose where to save a new `.lode` archive.
    SaveArchive,
}

pub enum Outcome {
    Open,
    Cancel,
    Picked(Vec<PathBuf>),
}

#[derive(Clone)]
struct FsEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
    mtime: i64,
}

pub struct FileDialog {
    kind: Kind,
    title: String,
    dir: PathBuf,
    back: Vec<PathBuf>,
    entries: Result<Vec<FsEntry>, String>,
    selected: BTreeSet<PathBuf>,
    name: String,
    show_hidden: bool,
    editing_path: Option<String>,
    error: Option<String>,
    places: Vec<(String, PathBuf, bool)>,
    focus_name: bool,
    focus_path: bool,
    /// Name being typed for a new folder, while that row is shown.
    new_folder: Option<String>,
    focus_new_folder: bool,
    /// Scroll the list to this entry on the next frame.
    scroll_to: Option<PathBuf>,
}

/// `~/.config/user-dirs.dirs` entries such as `XDG_DESKTOP_DIR="$HOME/Desktop"`.
fn user_dir(key: &str) -> Option<PathBuf> {
    let cfg = crate::config::config_home().join("user-dirs.dirs");
    let text = std::fs::read_to_string(cfg).ok()?;
    let line = text.lines().find(|l| l.trim_start().starts_with(&format!("XDG_{key}_DIR=")))?;
    let val = line.split_once('=')?.1.trim().trim_matches('"');
    let p = match val.strip_prefix("$HOME") {
        Some(rest) => home().join(rest.trim_start_matches('/')),
        None => PathBuf::from(val),
    };
    (p != home()).then_some(p)
}

fn places() -> Vec<(String, PathBuf, bool)> {
    let h = home();
    let mut v = vec![("Home".to_string(), h.clone(), false)];
    for (key, label) in [
        ("DESKTOP", "Desktop"),
        ("DOCUMENTS", "Documents"),
        ("DOWNLOAD", "Downloads"),
        ("PICTURES", "Pictures"),
        ("MUSIC", "Music"),
        ("VIDEOS", "Videos"),
    ] {
        let p = user_dir(key).unwrap_or_else(|| h.join(label));
        if p.is_dir() {
            v.push((label.to_string(), p, false));
        }
    }
    // Mounted drives (USB sticks, other disks).
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        let mut seen = BTreeSet::new();
        for line in mounts.lines() {
            let Some(mp) = line.split_whitespace().nth(1) else { continue };
            let mp = mp.replace("\\040", " ");
            if (mp.starts_with("/media/") || mp.starts_with("/run/media/") || mp.starts_with("/mnt/"))
                && seen.insert(mp.clone())
            {
                let p = PathBuf::from(&mp);
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(mp.clone());
                v.push((name, p, true));
            }
        }
    }
    v.push(("Computer".to_string(), PathBuf::from("/"), true));
    v
}

/// Location-bar crumbs: a "Home" crumb for paths under the home folder, at
/// most the last four folders (with "…" to jump above them). Each crumb has
/// its target, `None` for the current folder.
fn crumbs(dir: &Path) -> Vec<(String, Option<PathBuf>)> {
    let h = home();
    let (base_label, base, rest): (String, PathBuf, Vec<String>) = match dir.strip_prefix(&h) {
        Ok(rel) => ("Home".into(), h.clone(), rel.iter().map(|c| c.to_string_lossy().into_owned()).collect()),
        Err(_) => {
            ("/".into(), PathBuf::from("/"), dir.iter().skip(1).map(|c| c.to_string_lossy().into_owned()).collect())
        }
    };
    let mut out = Vec::new();
    let skip = rest.len().saturating_sub(4);
    let target_of = |n: usize| -> PathBuf {
        let mut p = base.clone();
        for c in &rest[..n] {
            p.push(c);
        }
        p
    };
    out.push((base_label, Some(base.clone())));
    if skip > 0 {
        out.push(("…".into(), Some(target_of(skip))));
    }
    for (i, name) in rest.iter().enumerate().skip(skip) {
        out.push((name.clone(), Some(target_of(i + 1))));
    }
    if let Some(last) = out.last_mut() {
        last.1 = None;
    }
    out
}

/// Check a folder name typed by the user. Returns it trimmed.
fn folder_name(typed: &str) -> Result<String, String> {
    let name = typed.trim();
    if name.is_empty() {
        return Err("Type a name for the new folder.".into());
    }
    if name.contains('/') || name.contains('\0') {
        return Err("A folder name cannot contain “/”.".into());
    }
    if name == "." || name == ".." {
        return Err("Choose another name.".into());
    }
    if name.len() > 255 {
        return Err("That name is too long.".into());
    }
    Ok(name.to_string())
}

fn list(dir: &Path) -> Result<Vec<FsEntry>, String> {
    let rd = std::fs::read_dir(dir).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => "You do not have permission to open this folder.".to_string(),
        _ => format!("Cannot open this folder: {e}"),
    })?;
    let mut v: Vec<FsEntry> = rd
        .flatten()
        .filter_map(|de| {
            let path = de.path();
            let md = std::fs::metadata(&path).or_else(|_| std::fs::symlink_metadata(&path)).ok()?;
            use std::os::unix::fs::MetadataExt;
            Some(FsEntry {
                name: de.file_name().to_string_lossy().into_owned(),
                is_dir: md.is_dir(),
                size: md.len(),
                mtime: md.mtime(),
                path,
            })
        })
        .collect();
    v.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(v)
}

impl FileDialog {
    pub fn new(kind: Kind, title: &str, start: Option<&Path>) -> Self {
        let mut dir = start.map(Path::to_path_buf).unwrap_or_else(home);
        let mut name = String::new();
        if kind == Kind::SaveArchive {
            if let Some(n) = start.and_then(|s| s.file_name()) {
                name = n.to_string_lossy().into_owned();
                dir = start.and_then(Path::parent).map(Path::to_path_buf).unwrap_or_else(home);
            }
        }
        while !dir.is_dir() {
            match dir.parent() {
                Some(p) => dir = p.to_path_buf(),
                None => {
                    dir = home();
                    break;
                }
            }
        }
        let entries = list(&dir);
        Self {
            kind,
            title: title.to_string(),
            dir,
            back: Vec::new(),
            entries,
            selected: BTreeSet::new(),
            name,
            show_hidden: false,
            editing_path: None,
            error: None,
            places: places(),
            focus_name: true,
            focus_path: false,
            new_folder: None,
            focus_new_folder: false,
            scroll_to: None,
        }
    }

    fn go(&mut self, dir: PathBuf, remember: bool) {
        if dir == self.dir {
            return;
        }
        if remember {
            self.back.push(self.dir.clone());
        }
        self.entries = list(&dir);
        self.dir = dir;
        self.selected.clear();
        self.error = None;
        self.new_folder = None;
    }

    /// "New folder" is offered where the result is a place to write to.
    fn can_create_folders(&self) -> bool {
        matches!(self.kind, Kind::Folder { .. } | Kind::SaveArchive)
    }

    /// Show the "New folder" row with `name` typed in.
    pub fn start_new_folder(&mut self, name: String) {
        self.new_folder = Some(name);
        self.focus_new_folder = true;
        self.editing_path = None;
    }

    /// Create the folder typed in the "New folder" row inside the current
    /// folder. A destination dialog selects it (so the main button reads
    /// "Extract into “name”"); the save dialog opens it.
    fn create_folder(&mut self) {
        let Some(typed) = &self.new_folder else { return };
        let name = match folder_name(typed) {
            Ok(n) => n,
            Err(e) => {
                self.error = Some(e);
                self.focus_new_folder = true;
                return;
            }
        };
        let path = self.dir.join(&name);
        if path.symlink_metadata().is_ok() {
            self.error = Some(format!("“{name}” already exists here."));
            self.focus_new_folder = true;
            return;
        }
        if let Err(e) = std::fs::create_dir(&path) {
            self.error = Some(match e.kind() {
                std::io::ErrorKind::PermissionDenied => "You do not have permission to create a folder here.".into(),
                _ => format!("Cannot create “{name}”: {e}"),
            });
            return;
        }
        self.new_folder = None;
        self.error = None;
        if self.kind == Kind::SaveArchive {
            self.go(path, true);
        } else {
            self.entries = list(&self.dir);
            self.selected.clear();
            self.selected.insert(path.clone());
            self.scroll_to = Some(path);
        }
    }

    fn visible(&self, e: &FsEntry) -> bool {
        if !self.show_hidden && e.name.starts_with('.') {
            return false;
        }
        match self.kind {
            Kind::Folder { .. } => e.is_dir,
            Kind::OpenArchive | Kind::SaveArchive => e.is_dir || e.name.to_lowercase().ends_with(".lode"),
            _ => true,
        }
    }

    fn primary_label(&self) -> String {
        let n = self.selected.len();
        match &self.kind {
            Kind::Add { folders } => match n {
                0 if *folders => format!("Add “{}”", self.dir_name()),
                0 => "Add".into(),
                1 => "Add".into(),
                n => format!("Add {n} items"),
            },
            Kind::Folder { action } => match self.single_selected_dir() {
                Some(d) => format!("{} into “{}”", action.trim_end_matches(" here"), d),
                None => action.to_string(),
            },
            Kind::OpenArchive | Kind::OpenFile => "Open".into(),
            Kind::SaveArchive => "Save".into(),
        }
    }

    fn single_selected_dir(&self) -> Option<String> {
        let mut it = self.selected.iter();
        let first = it.next()?;
        (it.next().is_none() && first.is_dir())
            .then(|| first.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
    }

    fn dir_name(&self) -> String {
        self.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into())
    }

    fn can_accept(&self) -> bool {
        match &self.kind {
            Kind::Add { folders } => *folders || !self.selected.is_empty(),
            Kind::Folder { .. } => true,
            Kind::OpenArchive | Kind::OpenFile => {
                self.selected.len() == 1 && self.selected.iter().next().is_some_and(|p| !p.is_dir())
            }
            Kind::SaveArchive => !self.name.trim().is_empty(),
        }
    }

    fn accept(&mut self) -> Option<Vec<PathBuf>> {
        match &self.kind {
            Kind::Add { .. } if self.selected.is_empty() => Some(vec![self.dir.clone()]),
            Kind::Add { .. } => Some(self.selected.iter().cloned().collect()),
            Kind::Folder { .. } => {
                let one_dir = (self.selected.len() == 1).then(|| self.selected.iter().next().cloned()).flatten();
                Some(vec![one_dir.filter(|p| p.is_dir()).unwrap_or_else(|| self.dir.clone())])
            }
            Kind::OpenArchive | Kind::OpenFile => Some(self.selected.iter().cloned().collect()),
            Kind::SaveArchive => {
                let mut name = self.name.trim().to_string();
                if name.contains('/') {
                    self.error = Some("A file name cannot contain “/”.".into());
                    return None;
                }
                if !name.to_lowercase().ends_with(".lode") {
                    name.push_str(".lode");
                }
                let p = self.dir.join(&name);
                if p.symlink_metadata().is_ok() {
                    self.error = Some(format!("“{name}” already exists here. Choose another name."));
                    return None;
                }
                Some(vec![p])
            }
        }
    }

    /// Draw the dialog. Returns `Outcome::Open` while it should stay open.
    pub fn show(&mut self, ctx: &egui::Context) -> Outcome {
        let p = palette(ctx);
        let mut outcome = Outcome::Open;
        let screen = ctx.content_rect().size();
        let width = (screen.x - 72.0).clamp(400.0, 900.0);
        let row = if self.new_folder.is_some() { 56.0 } else { 0.0 }; // the "New folder" row
        let list_h = (screen.y - 300.0 - row).clamp(120.0, 420.0);
        let mut nav: Option<PathBuf> = None;
        let mut go_back = false;
        // While a new folder is being named, Enter and Escape belong to that row.
        let naming = self.new_folder.is_some();

        let modal =
            egui::Modal::new(egui::Id::unique("lode-file-dialog")).frame(theme::modal_frame(ctx)).show(ctx, |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    theme::h2(ui, &self.title);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::close_button(ui, 28.0, "Cancel").clicked() {
                            outcome = Outcome::Cancel;
                        }
                        theme::checkbox(ui, &mut self.show_hidden, "Hidden files");
                    });
                });

                // Toolbar: back, up, location.
                ui.horizontal(|ui| {
                    if ui.add_enabled(!self.back.is_empty(), egui::Button::new("⬅")).on_hover_text("Back").clicked() {
                        go_back = true;
                    }
                    let parent = self.dir.parent().map(Path::to_path_buf);
                    if ui.add_enabled(parent.is_some(), egui::Button::new("⬆")).on_hover_text("Up one folder").clicked()
                    {
                        nav = parent;
                    }
                    match &mut self.editing_path {
                        Some(text) => {
                            let r = ui.add(egui::TextEdit::singleline(text).desired_width(f32::INFINITY));
                            // Once only: requesting focus every frame starves the window of events.
                            if std::mem::take(&mut self.focus_path) {
                                r.request_focus();
                            }
                            if r.lost_focus() {
                                if ui.input(|i| i.key_pressed(Key::Enter)) {
                                    let t = text.trim();
                                    let target = if let Some(rest) = t.strip_prefix("~/") {
                                        home().join(rest)
                                    } else if t == "~" {
                                        home()
                                    } else {
                                        PathBuf::from(t)
                                    };
                                    if target.is_dir() {
                                        nav = Some(target);
                                    } else {
                                        self.error = Some(format!("“{t}” is not a folder."));
                                    }
                                }
                                self.editing_path = None;
                            }
                        }
                        None => {
                            egui::Frame::NONE
                                .fill(p.input)
                                .stroke(Stroke::new(1.0, p.border))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(8, 4))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 5.0;
                                        for (i, (label, target)) in crumbs(&self.dir).into_iter().enumerate() {
                                            if i > 0 {
                                                ui.label(RichText::new("›").color(p.muted));
                                            }
                                            let last = target.is_none();
                                            if theme::ghost(ui, &label, if last { p.text } else { p.accent }).clicked()
                                            {
                                                if let Some(t) = target {
                                                    nav = Some(t);
                                                }
                                            }
                                        }
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if theme::ghost(ui, "✏", p.muted).on_hover_text("Type a location").clicked()
                                            {
                                                self.editing_path = Some(self.dir.display().to_string());
                                                self.focus_path = true;
                                            }
                                        });
                                    });
                                });
                        }
                    }
                });

                // "New folder" row: name, Create, Cancel.
                let mut create = false;
                let mut close_row = false;
                if let Some(name) = &mut self.new_folder {
                    egui::Frame::NONE
                        .fill(p.input)
                        .stroke(Stroke::new(1.0, p.accent.gamma_multiply(0.6)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::new(22.0, 22.0), Sense::hover());
                                theme::paint_file_icon(ui.painter(), r.center(), true, p.gold);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if theme::toolbar_button(ui, "Cancel").clicked() {
                                        close_row = true;
                                    }
                                    create |= theme::toolbar_button(ui, "Create").clicked();
                                    let r = ui.add(
                                        egui::TextEdit::singleline(name)
                                            .hint_text("New folder name")
                                            .desired_width(ui.available_width()),
                                    );
                                    // Once only: requesting focus every frame starves the window of events.
                                    if std::mem::take(&mut self.focus_new_folder) {
                                        r.request_focus();
                                    }
                                    create |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                                });
                            });
                        });
                }
                if close_row {
                    self.new_folder = None;
                    self.error = None;
                } else if create {
                    self.create_folder();
                }

                ui.horizontal_top(|ui| {
                    // Places.
                    egui::Frame::NONE.inner_margin(Margin::symmetric(0, 2)).show(ui, |ui| {
                        ui.set_width(170.0);
                        ui.set_min_height(list_h);
                        egui::ScrollArea::vertical().id_salt("places").max_height(list_h).show(ui, |ui| {
                            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                let mut device_header = false;
                                for (name, path, device) in &self.places {
                                    if *device && !device_header {
                                        device_header = true;
                                        ui.add_space(6.0);
                                        ui.label(RichText::new("Devices").size(12.0).color(p.muted));
                                    }
                                    let active = &self.dir == path;
                                    let (rect, resp) =
                                        ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
                                    if active {
                                        ui.painter().rect_filled(
                                            rect,
                                            CornerRadius::same(8),
                                            p.accent.linear_multiply(0.18),
                                        );
                                    } else if resp.hovered() {
                                        ui.painter().rect_filled(rect, CornerRadius::same(8), p.card_hover);
                                    }
                                    let color = if active { p.accent } else { p.text };
                                    if *device {
                                        theme::paint_drive_icon(
                                            ui.painter(),
                                            rect.left_center() + Vec2::new(16.0, 0.0),
                                            color,
                                        );
                                    } else {
                                        theme::paint_file_icon(
                                            ui.painter(),
                                            rect.left_center() + Vec2::new(16.0, 0.0),
                                            true,
                                            if active { p.accent } else { p.gold },
                                        );
                                    }
                                    ui.painter().text(
                                        rect.left_center() + Vec2::new(32.0, 0.0),
                                        egui::Align2::LEFT_CENTER,
                                        name,
                                        egui::FontId::proportional(14.0),
                                        color,
                                    );
                                    if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                        nav = Some(path.clone());
                                    }
                                }
                            });
                        });
                    });

                    // File list.
                    egui::Frame::NONE
                        .fill(p.input)
                        .stroke(Stroke::new(1.0, p.border))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.set_height(list_h);
                            ui.with_layout(Layout::top_down(Align::Min), |ui| match &self.entries {
                                Err(e) => {
                                    ui.add_space(20.0);
                                    ui.vertical_centered(|ui| ui.label(RichText::new(e.as_str()).color(p.muted)));
                                }
                                Ok(entries) => {
                                    let shown: Vec<FsEntry> =
                                        entries.iter().filter(|e| self.visible(e)).cloned().collect();
                                    if shown.is_empty() {
                                        ui.add_space(20.0);
                                        ui.vertical_centered(|ui| {
                                            ui.label(RichText::new("This folder is empty.").color(p.muted))
                                        });
                                    }
                                    let row_h = 28.0;
                                    let multi = matches!(self.kind, Kind::Add { .. });
                                    let mut area =
                                        egui::ScrollArea::vertical().id_salt("files").auto_shrink([false, false]);
                                    if let Some(target) = self.scroll_to.take() {
                                        if let Some(i) = shown.iter().position(|e| e.path == target) {
                                            let step = row_h + ui.spacing().item_spacing.y;
                                            area =
                                                area.vertical_scroll_offset((i as f32 * step - list_h / 3.0).max(0.0));
                                        }
                                    }
                                    area.show_rows(ui, row_h, shown.len(), |ui, range| {
                                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                            for e in &shown[range] {
                                                let (rect, resp) = ui.allocate_exact_size(
                                                    Vec2::new(ui.available_width(), row_h),
                                                    Sense::click(),
                                                );
                                                let sel = self.selected.contains(&e.path);
                                                let painter = ui.painter();
                                                if sel {
                                                    painter.rect_filled(
                                                        rect,
                                                        CornerRadius::same(6),
                                                        p.accent.linear_multiply(0.22),
                                                    );
                                                } else if resp.hovered() {
                                                    painter.rect_filled(rect, CornerRadius::same(6), p.card_hover);
                                                }
                                                theme::paint_file_icon(
                                                    painter,
                                                    rect.left_center() + Vec2::new(16.0, 0.0),
                                                    e.is_dir,
                                                    if e.is_dir { p.gold } else { p.muted },
                                                );
                                                let name_w = (rect.width() - 260.0).max(80.0);
                                                let galley = painter.layout(
                                                    e.name.clone(),
                                                    egui::FontId::proportional(14.0),
                                                    p.text,
                                                    name_w,
                                                );
                                                let pos = rect.left_center() + Vec2::new(32.0, -galley.size().y / 2.0);
                                                painter
                                                    .with_clip_rect(egui::Rect::from_min_size(
                                                        rect.min,
                                                        Vec2::new(name_w + 30.0, rect.height()),
                                                    ))
                                                    .galley(pos, galley, p.text);
                                                if !e.is_dir {
                                                    painter.text(
                                                        egui::pos2(rect.right() - 150.0, rect.center().y),
                                                        egui::Align2::RIGHT_CENTER,
                                                        human(e.size),
                                                        egui::FontId::proportional(12.5),
                                                        p.muted,
                                                    );
                                                }
                                                painter.text(
                                                    egui::pos2(rect.right() - 6.0, rect.center().y),
                                                    egui::Align2::RIGHT_CENTER,
                                                    crate::local_time(e.mtime),
                                                    egui::FontId::proportional(12.5),
                                                    p.muted,
                                                );
                                                if resp.double_clicked() {
                                                    if e.is_dir {
                                                        nav = Some(e.path.clone());
                                                    } else if matches!(
                                                        self.kind,
                                                        Kind::OpenArchive | Kind::OpenFile | Kind::Add { .. }
                                                    ) {
                                                        outcome = Outcome::Picked(vec![e.path.clone()]);
                                                    } else if self.kind == Kind::SaveArchive {
                                                        self.name = e.name.clone();
                                                    }
                                                } else if resp.clicked() {
                                                    let ctrl = ui.input(|i| i.modifiers.command);
                                                    if multi && ctrl {
                                                        if !self.selected.remove(&e.path) {
                                                            self.selected.insert(e.path.clone());
                                                        }
                                                    } else {
                                                        self.selected.clear();
                                                        self.selected.insert(e.path.clone());
                                                    }
                                                    if self.kind == Kind::SaveArchive && !e.is_dir {
                                                        self.name = e.name.clone();
                                                    }
                                                }
                                            }
                                        });
                                    });
                                }
                            });
                        });
                });

                if self.kind == Kind::SaveArchive {
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.name)
                                .hint_text("archive.lode")
                                .desired_width(f32::INFINITY),
                        );
                        if self.focus_name {
                            r.request_focus();
                            self.focus_name = false;
                        }
                    });
                }
                if let Some(e) = &self.error {
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }
                ui.horizontal(|ui| {
                    // Bottom left: "New folder" where the result is a place to
                    // write to, otherwise a short hint.
                    if self.can_create_folders() {
                        if theme::toolbar_button(ui, "+  New folder").on_hover_text("Create a folder here").clicked() {
                            self.start_new_folder(String::new());
                        }
                    } else if matches!(self.kind, Kind::Add { .. }) {
                        theme::muted(ui, "Ctrl+click to select several. Double-click a folder to open it.");
                    } else {
                        theme::muted(ui, "Double-click a folder to open it.");
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let label = self.primary_label();
                        if theme::primary(ui, &label, self.can_accept()).clicked() {
                            if let Some(v) = self.accept() {
                                outcome = Outcome::Picked(v);
                            }
                        }
                        if theme::secondary(ui, "Cancel").clicked() {
                            outcome = Outcome::Cancel;
                        }
                    });
                });
            });

        if naming && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.new_folder = None;
            self.error = None;
        } else if modal.should_close() && matches!(outcome, Outcome::Open) {
            outcome = Outcome::Cancel; // Escape or click outside
        }
        // Keyboard: Enter confirms, Backspace goes up (when not typing).
        let typing = ctx.memory(|m| m.focused().is_some());
        if matches!(outcome, Outcome::Open)
            && ctx.input(|i| i.key_pressed(Key::Enter))
            && self.editing_path.is_none()
            && !naming
            && self.can_accept()
        {
            if let Some(v) = self.accept() {
                outcome = Outcome::Picked(v);
            }
        }
        if !typing && ctx.input(|i| i.key_pressed(Key::Backspace)) {
            nav = self.dir.parent().map(Path::to_path_buf);
        }
        if go_back {
            if let Some(prev) = self.back.pop() {
                self.go(prev, false);
            }
        } else if let Some(d) = nav {
            self.go(d, true);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_appends_extension_and_refuses_existing() {
        let d = std::env::temp_dir().join(format!("lode-fd-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("taken.lode"), b"x").unwrap();
        let mut fd = FileDialog::new(Kind::SaveArchive, "Save", Some(&d.join("new")));
        assert_eq!(fd.name, "new");
        assert_eq!(fd.accept().unwrap(), vec![d.join("new.lode")]);
        fd.name = "taken".into();
        assert!(fd.accept().is_none() && fd.error.is_some());
        fd.name = "a/b".into();
        assert!(fd.accept().is_none());
        let mut add = FileDialog::new(Kind::Add { folders: true }, "Add", Some(&d));
        assert_eq!(add.accept().unwrap(), vec![d.clone()]);
        let names: Vec<String> = add.entries.as_ref().unwrap().iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, vec!["taken.lode".to_string()]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn new_folder() {
        assert_eq!(folder_name("  Photos 2026 ").unwrap(), "Photos 2026");
        for bad in ["", "   ", "a/b", ".", ".."] {
            assert!(folder_name(bad).is_err(), "{bad:?}");
        }
        let d = std::env::temp_dir().join(format!("lode-fd-new-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // Destination dialog: the new folder is created and selected.
        let mut fd = FileDialog::new(Kind::Folder { action: "Extract here" }, "Extract to", Some(&d));
        assert!(fd.can_create_folders());
        fd.new_folder = Some("Games".into());
        fd.create_folder();
        assert!(d.join("Games").is_dir() && fd.new_folder.is_none() && fd.error.is_none());
        assert_eq!(fd.accept().unwrap(), vec![d.join("Games")]);
        assert_eq!(fd.primary_label(), "Extract into “Games”");
        // Existing name: refused, the row stays open.
        fd.new_folder = Some("Games".into());
        fd.create_folder();
        assert!(fd.error.is_some() && fd.new_folder.is_some());
        // Save dialog: opens the new folder.
        let mut save = FileDialog::new(Kind::SaveArchive, "Save", Some(&d.join("x.lode")));
        save.new_folder = Some("Backups".into());
        save.create_folder();
        assert_eq!(save.dir, d.join("Backups"));
        assert!(!FileDialog::new(Kind::OpenArchive, "Open", Some(&d)).can_create_folders());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn crumbs_are_short_and_navigable() {
        let h = home();
        let c = crumbs(&h.join("a/b/c/d/e/f"));
        let labels: Vec<&str> = c.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(labels, ["Home", "…", "c", "d", "e", "f"]);
        assert_eq!(c[1].1.as_deref(), Some(h.join("a/b").as_path()));
        assert_eq!(c[2].1.as_deref(), Some(h.join("a/b/c").as_path()));
        assert!(c.last().unwrap().1.is_none());
        let c = crumbs(&h);
        assert_eq!(c.len(), 1);
        let c = crumbs(Path::new("/usr/share"));
        assert_eq!(c.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["/", "usr", "share"]);
    }

    #[test]
    fn start_in_missing_dir_falls_back_to_parent() {
        let fd = FileDialog::new(Kind::OpenArchive, "Open", Some(Path::new("/definitely/not/here/x")));
        assert_eq!(fd.dir, PathBuf::from("/"));
    }
}
