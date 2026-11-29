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

/// What opens an encrypted archive made in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Lock {
    #[default]
    Password,
    Ssh,
    /// A password or an SSH key: either one opens it.
    Both,
}

impl Lock {
    pub fn password(self) -> bool {
        self != Lock::Ssh
    }

    pub fn ssh(self) -> bool {
        self != Lock::Password
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The first-run wizard has been completed.
    pub wizard_done: bool,
    pub theme: ThemeChoice,
    /// Recovery data in percent.
    pub recovery_percent: f32,
    pub recent: Vec<PathBuf>,
    /// Last choice of password, SSH key or both.
    pub lock: Lock,
    /// SSH public keys last used to encrypt (public, not secret).
    pub ssh_keys: String,
    /// Where the user keeps the private key chosen to open archives (the
    /// path only; the key itself is never copied).
    pub key_file: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            wizard_done: false,
            theme: ThemeChoice::System,
            recovery_percent: 3.0,
            recent: Vec::new(),
            lock: Lock::Password,
            ssh_keys: String::new(),
            key_file: None,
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

    /// Lode always uses Balanced compression in the desktop app: strong
    /// compression at zstd speed, with fast extraction.
    pub fn codec() -> lode::codec::CodecSettings {
        lode::codec::CodecSettings { mode: lode::codec::Mode::Balanced, zstd_level: None }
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
        let c = Config { wizard_done: true, recovery_percent: 7.5, ..Default::default() };
        let s = toml::to_string_pretty(&c).unwrap();
        let d: Config = toml::from_str(&s).unwrap();
        assert!(d.wizard_done && d.recovery_percent == 7.5);
        // Settings files from older versions (with a compression mode) still load.
        let old: Config =
            toml::from_str("mode = \"smallest\"\nencrypt_by_default = true\nwizard_done = true\n").unwrap();
        assert!(old.wizard_done);
        // Unknown or missing keys fall back to defaults.
        let d: Config = toml::from_str("theme = \"dark\"\n").unwrap();
        assert_eq!(d.theme, ThemeChoice::Dark);
        assert!(!d.wizard_done);
        assert_eq!(d.recovery_ppm(), 30_000);
    }
}
