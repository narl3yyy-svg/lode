//! Terminal output helpers: sizes, times, progress meter.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lode::catalog::Kind;
use lode::writer::{Progress, Stage};

pub fn human(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

/// Parse sizes like `512K`, `16M`, `2G`, `1.5G`, `4096`.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().find(|(_, c)| c.is_ascii_alphabetic()) {
        Some((i, _)) => {
            let unit = s[i..].to_ascii_lowercase();
            let m: u64 = match unit.trim_end_matches("ib").trim_end_matches('b') {
                "" => 1,
                "k" => 1 << 10,
                "m" => 1 << 20,
                "g" => 1 << 30,
                "t" => 1 << 40,
                _ => return Err(format!("unknown size unit in '{s}'")),
            };
            (&s[..i], m)
        }
        None => (s, 1),
    };
    let v: f64 = num.trim().parse().map_err(|_| format!("invalid size '{s}'"))?;
    if !(0.0..1e19).contains(&v) {
        return Err(format!("invalid size '{s}'"));
    }
    Ok((v * mult as f64) as u64)
}

/// Printable form of a raw path: valid UTF-8 is kept, control characters,
/// backslashes and invalid bytes are escaped (`\n`, `\t`, `\\`, `\xNN`)
/// so every entry is exactly one unambiguous line.
pub fn escape(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn mode_string(kind: Kind, mode: u32) -> String {
    let mut s = String::with_capacity(10);
    s.push(kind.ls_char());
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (i, (bit, c)) in bits.iter().enumerate() {
        let set = mode & bit != 0;
        let special = match i {
            2 => mode & 0o4000 != 0,
            5 => mode & 0o2000 != 0,
            8 => mode & 0o1000 != 0,
            _ => false,
        };
        let ch = if special {
            let base = if i == 8 { 't' } else { 's' };
            if set {
                base
            } else {
                base.to_ascii_uppercase()
            }
        } else if set {
            *c
        } else {
            '-'
        };
        s.push(ch);
    }
    s
}

/// Format a Unix time in the local time zone as `YYYY-MM-DD HH:MM`.
pub fn local_time(sec: i64) -> String {
    match lode::sys::local_time(sec) {
        Some(t) => format!("{:04}-{:02}-{:02} {:02}:{:02}", t.year, t.month, t.day, t.hour, t.minute),
        None => "????-??-?? ??:??".into(),
    }
}

extern "C" {
    fn tcgetattr(fd: std::ffi::c_int, termios: *mut u8) -> std::ffi::c_int;
    fn tcsetattr(fd: std::ffi::c_int, action: std::ffi::c_int, termios: *const u8) -> std::ffi::c_int;
}

/// Ask for a password on the terminal without showing what is typed.
/// Falls back to standard input when there is no terminal.
pub fn read_password(prompt: &str) -> std::io::Result<lode::zeroize::Zeroizing<Vec<u8>>> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;
    // `struct termios` on Linux: four u32 flag words, then c_line, c_cc[32]
    // and two speeds (60 bytes); `c_lflag` is the fourth word.
    const LFLAG: usize = 12;
    const ECHO: u32 = 0o10;
    const ECHONL: u32 = 0o100;
    let mut line = lode::zeroize::Zeroizing::new(String::new());
    match std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(tty) => {
            let fd = tty.as_raw_fd();
            let mut saved = [0u8; 64];
            // SAFETY: the buffer is larger than `struct termios`.
            let have = unsafe { tcgetattr(fd, saved.as_mut_ptr()) } == 0;
            if have {
                let mut quiet = saved;
                let mut flags = u32::from_ne_bytes(quiet[LFLAG..LFLAG + 4].try_into().unwrap());
                flags = (flags & !ECHO) | ECHONL;
                quiet[LFLAG..LFLAG + 4].copy_from_slice(&flags.to_ne_bytes());
                // SAFETY: as above; TCSANOW = 0.
                unsafe { tcsetattr(fd, 0, quiet.as_ptr()) };
            }
            (&tty).write_all(prompt.as_bytes())?;
            (&tty).flush()?;
            let res = std::io::BufReader::new(&tty).read_line(&mut line);
            if have {
                // SAFETY: restores the settings read above.
                unsafe { tcsetattr(fd, 0, saved.as_ptr()) };
            }
            res?;
        }
        Err(_) => {
            eprint!("{prompt}");
            std::io::stdin().lock().read_line(&mut line)?;
        }
    }
    let trimmed = line.trim_end_matches(['\n', '\r']).as_bytes().to_vec();
    Ok(lode::zeroize::Zeroizing::new(trimmed))
}

#[derive(Clone, Copy)]
enum Basis {
    Read,
    Written,
}

/// A one-line progress meter on standard error.
pub struct Meter {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Meter {
    pub fn start(p: Arc<Progress>, label: &'static str) -> Self {
        Self::spawn(p, label, Basis::Read)
    }

    pub fn start_extract(p: Arc<Progress>, label: &'static str) -> Self {
        Self::spawn(p, label, Basis::Written)
    }

    pub fn start_verify(p: Arc<Progress>, label: &'static str) -> Self {
        Self::spawn(p, label, Basis::Read)
    }

    fn spawn(p: Arc<Progress>, label: &'static str, basis: Basis) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let t0 = Instant::now();
            let mut shown = false;
            let (mut shown_stage, mut stage_t0) = (Stage::Files, t0);
            while !s.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                if t0.elapsed() < Duration::from_millis(600) {
                    continue;
                }
                let stage = p.stage();
                if stage != shown_stage {
                    shown_stage = stage;
                    stage_t0 = Instant::now();
                }
                let (label, done, total) = match (stage, basis) {
                    (Stage::Files, Basis::Read) => {
                        (label, p.bytes_read.load(Ordering::Relaxed), p.total_bytes.load(Ordering::Relaxed))
                    }
                    (Stage::Files, Basis::Written) => {
                        (label, p.bytes_written.load(Ordering::Relaxed), p.total_bytes.load(Ordering::Relaxed))
                    }
                    // Unpacking another format is the extraction itself.
                    (Stage::Unpacking, _) => {
                        (label, p.stage_done.load(Ordering::Relaxed), p.stage_total.load(Ordering::Relaxed))
                    }
                    (s, _) => (s.label(), p.stage_done.load(Ordering::Relaxed), p.stage_total.load(Ordering::Relaxed)),
                };
                if total == 0 && stage != Stage::Files {
                    eprint!("\r\x1b[K{label}…");
                    let _ = std::io::stderr().flush();
                    shown = true;
                    continue;
                }
                // Unpacking another format is the main work, timed from the start.
                let start = if matches!(stage, Stage::Files | Stage::Unpacking) { t0 } else { stage_t0 };
                let secs = start.elapsed().as_secs_f64().max(0.001);
                let rate = done as f64 / secs;
                let pct = if total > 0 { (done as f64 * 100.0 / total as f64).min(100.0) } else { 0.0 };
                let width = 24usize;
                let fill = ((pct / 100.0) * width as f64) as usize;
                let bar: String = "█".repeat(fill) + &"░".repeat(width - fill);
                let eta = if rate > 0.0 && total > done {
                    format!(" ETA {}s", ((total - done) as f64 / rate).ceil() as u64)
                } else {
                    String::new()
                };
                let files = match stage {
                    Stage::Files => format!("  {} files", p.files_done.load(Ordering::Relaxed)),
                    _ => String::new(),
                };
                eprint!(
                    "\r\x1b[K{label} {bar} {pct:5.1}%  {} / {}  {}/s{files}{eta}",
                    human(done),
                    human(total),
                    human(rate as u64)
                );
                let _ = std::io::stderr().flush();
                shown = true;
            }
            if shown {
                eprint!("\r\x1b[K");
                let _ = std::io::stderr().flush();
            }
        });
        Self { stop, handle: Some(handle) }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4096").unwrap(), 4096);
        assert_eq!(parse_size("256K").unwrap(), 256 << 10);
        assert_eq!(parse_size("16MiB").unwrap(), 16 << 20);
        assert_eq!(parse_size("2g").unwrap(), 2 << 30);
        assert_eq!(parse_size("1.5G").unwrap(), 3 << 29);
        assert!(parse_size("12Q").is_err());
        assert!(parse_size("-1").is_err());
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(escape(b"a\nb\\c\xffd\x01"), "a\\nb\\\\c\\xffd\\x01");
        assert_eq!(escape("名前".as_bytes()), "名前");
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(Kind::File, 0o755), "-rwxr-xr-x");
        assert_eq!(mode_string(Kind::Dir, 0o1777), "drwxrwxrwt");
        assert_eq!(mode_string(Kind::File, 0o4644), "-rwSr--r--");
    }
}
