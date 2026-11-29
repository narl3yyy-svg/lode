//! Persistent settings in `$XDG_CONFIG_HOME/lode/gui.toml`.

use std::path::PathBuf;

use crate::kv::{self, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

/// What opens an encrypted archive made in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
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

#[derive(Debug, Clone)]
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
        std::fs::read_to_string(path()).ok().and_then(|s| Self::parse(&s)).unwrap_or_default()
    }

    /// Read settings text; missing or unknown keys keep their defaults.
    pub fn parse(text: &str) -> Option<Self> {
        let m = kv::parse(text)?;
        let mut c = Self::default();
        if let Some(v) = m.get("wizard_done").and_then(Value::bool) {
            c.wizard_done = v;
        }
        c.theme = match m.get("theme").and_then(Value::str) {
            Some("light") => ThemeChoice::Light,
            Some("dark") => ThemeChoice::Dark,
            _ => ThemeChoice::System,
        };
        if let Some(v) = m.get("recovery_percent").and_then(Value::num) {
            c.recovery_percent = v as f32;
        }
        if let Some(v) = m.get("recent").and_then(Value::list) {
            c.recent = v.iter().filter_map(Value::str).map(PathBuf::from).collect();
        }
        c.lock = match m.get("lock").and_then(Value::str) {
            Some("ssh") => Lock::Ssh,
            Some("both") => Lock::Both,
            _ => Lock::Password,
        };
        if let Some(v) = m.get("ssh_keys").and_then(Value::str) {
            c.ssh_keys = v.to_string();
        }
        c.key_file = m.get("key_file").and_then(Value::str).map(PathBuf::from);
        Some(c)
    }

    /// The settings as text (TOML).
    pub fn to_text(&self) -> String {
        let mut t = format!("wizard_done = {}\n", self.wizard_done);
        let theme = match self.theme {
            ThemeChoice::System => "system",
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
        };
        t += &format!("theme = {}\n", kv::quote(theme));
        t += &format!("recovery_percent = {}\n", kv::number(self.recovery_percent as f64));
        t += "recent = [";
        for r in &self.recent {
            t += &format!("\n    {},", kv::quote(&r.to_string_lossy()));
        }
        t += if self.recent.is_empty() { "]\n" } else { "\n]\n" };
        let lock = match self.lock {
            Lock::Password => "password",
            Lock::Ssh => "ssh",
            Lock::Both => "both",
        };
        t += &format!("lock = {}\n", kv::quote(lock));
        t += &format!("ssh_keys = {}\n", kv::quote(&self.ssh_keys));
        if let Some(k) = &self.key_file {
            t += &format!("key_file = {}\n", kv::quote(&k.to_string_lossy()));
        }
        t
    }

    pub fn save(&self) {
        let dir = config_dir();
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        // Write atomically so a crash never leaves a truncated file.
        let tmp = dir.join(".gui.toml.tmp");
        if std::fs::write(&tmp, self.to_text()).is_ok() {
            let _ = std::fs::rename(&tmp, path());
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
        let c = Config {
            wizard_done: true,
            recovery_percent: 7.5,
            recent: vec![PathBuf::from("/a \"b\".lode")],
            lock: Lock::Both,
            ssh_keys: "ssh-ed25519 AAAA one\nssh-ed25519 BBBB two".into(),
            key_file: Some(PathBuf::from("/keys/k")),
            ..Default::default()
        };
        let d = Config::parse(&c.to_text()).unwrap();
        assert!(d.wizard_done && d.recovery_percent == 7.5 && d.lock == Lock::Both);
        assert_eq!(d.recent, c.recent);
        assert_eq!(d.ssh_keys, c.ssh_keys);
        assert_eq!(d.key_file, c.key_file);
        // Settings files from older versions (with a compression mode) still load.
        let old = Config::parse("mode = \"smallest\"\nencrypt_by_default = true\nwizard_done = true\n").unwrap();
        assert!(old.wizard_done);
        // Unknown or missing keys fall back to defaults.
        let d = Config::parse("theme = \"dark\"\n").unwrap();
        assert_eq!(d.theme, ThemeChoice::Dark);
        assert!(!d.wizard_done);
        assert_eq!(d.recovery_ppm(), 30_000);
    }
}
