//! Persistent settings in `$XDG_CONFIG_HOME/lode/gui.toml`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ModeChoice {
    Fast,
    #[default]
    Balanced,
    Smallest,
}

impl ModeChoice {
    pub fn to_mode(self) -> lode::codec::Mode {
        match self {
            ModeChoice::Fast => lode::codec::Mode::Fast,
            ModeChoice::Balanced => lode::codec::Mode::Balanced,
            ModeChoice::Smallest => lode::codec::Mode::Smallest,
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            ModeChoice::Fast => "Near disk speed. Good for large files you archive often.",
            ModeChoice::Balanced => "Strong compression at zstd speed. The right choice almost always.",
            ModeChoice::Smallest => "Maximum compression with context mixing. Slow to create and to extract.",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The first-run wizard has been completed.
    pub wizard_done: bool,
    pub theme: ThemeChoice,
    pub mode: ModeChoice,
    /// Recovery data in percent.
    pub recovery_percent: f32,
    /// Always encrypt new archives (contents and file names).
    pub encrypt_by_default: bool,
    pub recent: Vec<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            wizard_done: false,
            theme: ThemeChoice::System,
            mode: ModeChoice::Balanced,
            recovery_percent: 3.0,
            encrypt_by_default: false,
            recent: Vec::new(),
        }
    }
}

/// `$XDG_CONFIG_HOME`, default `~/.config`.
pub fn config_home() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config"))
}

pub fn config_dir() -> PathBuf {
    config_home().join("lode")
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

fn path() -> PathBuf {
    config_dir().join("gui.toml")
}

impl Config {
    pub fn load() -> Self {
        std::fs::read_to_string(path()).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&self) {
        let dir = config_dir();
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        if let Ok(s) = toml::to_string_pretty(self) {
            // Write atomically so a crash never leaves a truncated file.
            let tmp = dir.join(".gui.toml.tmp");
            if std::fs::write(&tmp, s).is_ok() {
                let _ = std::fs::rename(&tmp, path());
            }
        }
    }

    pub fn add_recent(&mut self, p: PathBuf) {
        self.recent.retain(|r| r != &p);
        self.recent.insert(0, p);
        self.recent.truncate(8);
        self.save();
    }

    pub fn recovery_ppm(&self) -> u32 {
        (self.recovery_percent.clamp(0.0, 50.0) * 10_000.0).round() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_defaults() {
        let c = Config { wizard_done: true, mode: ModeChoice::Smallest, ..Default::default() };
        let s = toml::to_string_pretty(&c).unwrap();
        let d: Config = toml::from_str(&s).unwrap();
        assert!(d.wizard_done && d.mode == ModeChoice::Smallest);
        // Unknown or missing keys fall back to defaults.
        let d: Config = toml::from_str("theme = \"dark\"\n").unwrap();
        assert_eq!(d.theme, ThemeChoice::Dark);
        assert!(!d.wizard_done);
        assert_eq!(d.recovery_ppm(), 30_000);
    }
}
