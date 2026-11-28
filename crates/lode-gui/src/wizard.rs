//! First-run setup wizard.

use eframe::egui::{self, Align, CornerRadius, Layout, Margin, RichText, Stroke, Vec2};

use crate::config::{Config, ModeChoice};
use crate::integrate;
use crate::theme::{self, palette};

const STEPS: usize = 5;

pub struct Wizard {
    step: usize,
    mode: ModeChoice,
    recovery: f32,
    desktop: bool,
    context_menu: bool,
    encrypt: bool,
}

impl Wizard {
    pub fn new(cfg: &Config) -> Self {
        Self {
            step: 0,
            mode: cfg.mode,
            recovery: cfg.recovery_percent,
            desktop: true,
            context_menu: true,
            encrypt: cfg.encrypt_by_default,
        }
    }

    #[cfg(feature = "screenshot")]
    pub fn set_step(&mut self, step: usize) {
        self.step = step.min(STEPS - 1);
    }

    /// Draw the wizard. Returns `Some` when finished, with the result of
    /// applying the desktop integration choices.
    pub fn show(&mut self, ui: &mut egui::Ui, cfg: &mut Config) -> Option<Result<(), String>> {
        let ctx = ui.ctx().clone();
        let p = palette(&ctx);
        let mut finished = None;
        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(p.bg)).show(ui, |ui| {
            let avail = ui.available_size();
            let width = avail.x.clamp(360.0, 680.0);
            ui.add_space(((avail.y - 580.0) / 2.0).max(16.0));
            ui.vertical_centered(|ui| {
                ui.set_max_width(width);
                egui::Frame::NONE
                    .fill(p.card)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(18))
                    .inner_margin(Margin::same(32))
                    .show(ui, |ui| {
                        ui.set_width(width - 64.0);
                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            // Fixed height keeps the footer in the same place on every step.
                            egui::ScrollArea::vertical().max_height(430.0).auto_shrink([false, false]).show(ui, |ui| {
                                match self.step {
                                    0 => self.welcome(ui),
                                    1 => self.how(ui),
                                    2 => self.defaults(ui),
                                    3 => self.integration(ui),
                                    _ => self.done(ui),
                                }
                            });
                        });
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            // Step dots.
                            for i in 0..STEPS {
                                let (r, _) = ui.allocate_exact_size(
                                    Vec2::new(if i == self.step { 22.0 } else { 8.0 }, 8.0),
                                    egui::Sense::hover(),
                                );
                                let c = if i <= self.step { p.accent } else { p.border };
                                ui.painter().rect_filled(r, CornerRadius::same(4), c);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let last = self.step + 1 == STEPS;
                                if theme::primary(ui, if last { "Start using Lode" } else { "Next" }, true).clicked() {
                                    if last {
                                        finished = Some(self.apply(cfg));
                                    } else {
                                        self.step += 1;
                                    }
                                }
                                if self.step > 0 && theme::secondary(ui, "Back").clicked() {
                                    self.step -= 1;
                                }
                                if self.step == 0
                                    && ui
                                        .add(egui::Button::new(RichText::new("Skip setup").color(p.muted)).frame(false))
                                        .clicked()
                                {
                                    self.step = STEPS - 1;
                                }
                            });
                        });
                    });
            });
        });
        finished
    }

    fn apply(&self, cfg: &mut Config) -> Result<(), String> {
        cfg.mode = self.mode;
        cfg.recovery_percent = self.recovery;
        cfg.encrypt_by_default = self.encrypt;
        cfg.wizard_done = true;
        cfg.save();
        let exe = integrate::current_exe();
        let mut errs = Vec::new();
        let r = if self.desktop { integrate::enable_desktop(&exe) } else { integrate::disable_desktop() };
        if let Err(e) = r {
            errs.push(e.to_string());
        }
        if let Err(e) = integrate::set_context_menu(self.context_menu, &exe) {
            errs.push(e.to_string());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui.ctx());
        ui.vertical_centered(|ui| {
            ui.add_space(6.0);
            ui.add(
                egui::Image::new(egui::include_image!("../../../assets/lode.svg"))
                    .fit_to_exact_size(Vec2::splat(104.0)),
            );
            ui.add_space(8.0);
            ui.label(RichText::new("Welcome to Lode").size(28.0).strong());
            ui.label(RichText::new("Archives that are smaller, safer and repair themselves.").color(p.muted));
        });
        ui.add_space(18.0);
        for (icon, title, text) in [
            (
                "♻",
                "Stores duplicate data only once",
                "Copies of files and unchanged data in later backups cost almost nothing.",
            ),
            ("🛡", "Repairs itself", "Built-in recovery data rebuilds archives damaged by disk errors."),
            ("🔑", "Private by design", "Passwords encrypt contents and file names, and any tampering is detected."),
        ] {
            feature(ui, icon, title, text);
        }
        ui.add_space(4.0);
        ui.vertical_centered(|ui| theme::muted(ui, "This setup takes less than a minute."));
    }

    fn how(&mut self, ui: &mut egui::Ui) {
        theme::h1(ui, "How Lode works");
        theme::muted(ui, "A quick tour of what happens when you create an archive.");
        ui.add_space(10.0);
        for (icon, title, text) in [
            ("✨", "Picks the best compressor for each kind of data", "Text, programs, pictures and already-compressed files are each handled differently. Lode tests and chooses automatically."),
            ("♻", "Deduplication", "Files are split into pieces by content. A piece Lode has already stored is never stored twice."),
            ("🛡", "Recovery data", "A few percent of extra data lets Lode rebuild damaged parts. Use Verify and Repair any time."),
            ("🔑", "Encryption", "XChaCha20-Poly1305 with Argon2id password hashing. Without the password, nobody can see even the file names."),
            ("🕘", "Versions", "Add newer copies of a folder to the same archive. Only changes are stored, and every version can be restored."),
        ] {
            feature(ui, icon, title, text);
        }
    }

    fn defaults(&mut self, ui: &mut egui::Ui) {
        theme::h1(ui, "Choose your defaults");
        theme::muted(
            ui,
            "Used for quick compression from the right-click menu. You can change them later in Settings.",
        );
        ui.add_space(14.0);
        theme::h2(ui, "Compression");
        theme::segmented(
            ui,
            &mut self.mode,
            &[(ModeChoice::Fast, "Fast"), (ModeChoice::Balanced, "Balanced"), (ModeChoice::Smallest, "Smallest")],
        );
        theme::muted(ui, self.mode.describe());
        ui.add_space(16.0);
        theme::h2(ui, "Recovery data");
        ui.add(egui::Slider::new(&mut self.recovery, 0.0..=20.0).step_by(0.5).suffix(" %"));
        ui.add(
            egui::Label::new(RichText::new(theme::recovery_hint(self.recovery)).color(palette(ui.ctx()).muted)).wrap(),
        );
        ui.add_space(16.0);
        theme::h2(ui, "Privacy");
        theme::switch_row(
            ui,
            &mut self.encrypt,
            "Always protect new archives with a password",
            "Hides contents and file names. Lode asks for a password when you compress.",
        );
    }

    fn integration(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui.ctx());
        theme::h1(ui, "Desktop integration");
        theme::muted(ui, "Choose how Lode fits into your desktop. You can change this later in Settings.");
        ui.add_space(14.0);
        theme::switch_row(
            ui,
            &mut self.desktop,
            "Show Lode in the application menu",
            "Adds the launcher and icon, and opens .lode files with Lode when you double-click them.",
        );
        ui.add_space(10.0);
        theme::switch_row(
            ui,
            &mut self.context_menu,
            "Add Lode to the right-click menu",
            "Compress and extract straight from Dolphin.",
        );
        if self.context_menu {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add_space(54.0);
                egui::Frame::NONE
                    .fill(p.input)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::Image::new(egui::include_image!("../../../assets/lode.svg"))
                                        .fit_to_exact_size(Vec2::splat(16.0)),
                                );
                                ui.label(RichText::new("Lode  ›").strong());
                            });
                            for (item, note) in [
                                ("Compress here (.lode)", ""),
                                ("Compress with password…", ""),
                                ("Compress to…", ""),
                                ("Extract here", "on .lode files"),
                                ("Extract to…", "on .lode files"),
                                ("Verify archive", "on .lode files"),
                            ] {
                                ui.horizontal(|ui| {
                                    ui.add_space(22.0);
                                    ui.label(RichText::new(item).size(13.0));
                                    if !note.is_empty() {
                                        ui.label(RichText::new(note).size(11.5).color(p.muted));
                                    }
                                });
                            }
                        });
                    });
            });
        }
    }

    fn done(&mut self, ui: &mut egui::Ui) {
        let p = palette(ui.ctx());
        ui.vertical_centered(|ui| {
            ui.add_space(10.0);
            ui.label(RichText::new("✔").size(44.0).color(p.success));
            ui.label(RichText::new("You're all set").size(26.0).strong());
        });
        ui.add_space(14.0);
        let mode = match self.mode {
            ModeChoice::Fast => "Fast",
            ModeChoice::Balanced => "Balanced",
            ModeChoice::Smallest => "Smallest",
        };
        feature(ui, "⚙", "Defaults", &format!("{mode} compression with {:.1} % recovery data.", self.recovery));
        feature(
            ui,
            "🖱",
            "Right-click menu",
            if self.context_menu {
                "Right-click files in Dolphin and choose Lode › Compress here."
            } else {
                "Off. Turn it on any time in Settings."
            },
        );
        feature(
            ui,
            "⬇",
            "Drag and drop",
            "Drop files on the Lode window to archive them, or drop a .lode file to open it.",
        );
    }
}

fn feature(ui: &mut egui::Ui, icon: &str, title: &str, text: &str) {
    let p = palette(ui.ctx());
    ui.horizontal_top(|ui| {
        egui::Frame::NONE
            .fill(p.accent.linear_multiply(0.14))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                ui.set_min_size(Vec2::splat(22.0));
                ui.label(RichText::new(icon).size(18.0).color(p.accent));
            });
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).strong());
            ui.add(egui::Label::new(RichText::new(text).color(p.muted)).wrap());
        });
    });
    ui.add_space(6.0);
}
