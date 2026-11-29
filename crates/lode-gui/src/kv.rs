//! Reading and writing Lode's small settings files: `key = value` lines in
//! the TOML syntax (strings, numbers, booleans and arrays of them), so files
//! written by earlier versions keep loading and any TOML reader can read
//! what this writes.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Num(f64),
    Bool(bool),
    List(Vec<Value>),
}

impl Value {
    pub fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn num(&self) -> Option<f64> {
        match self {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn list(&self) -> Option<&[Value]> {
        match self {
            Value::List(v) => Some(v),
            _ => None,
        }
    }
}

/// Parse a settings file. Unknown syntax makes the whole file count as
/// unreadable (`None`), as a damaged file should fall back to defaults.
pub fn parse(text: &str) -> Option<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    loop {
        p.skip_space_and_comments(true);
        if p.i >= p.s.len() {
            return Some(out);
        }
        if p.s[p.i] == b'[' {
            return None; // tables are not used by Lode's files
        }
        let key = p.key()?;
        p.skip_space_and_comments(false);
        p.expect(b'=')?;
        p.skip_space_and_comments(false);
        let v = p.value()?;
        p.skip_space_and_comments(false);
        if p.i < p.s.len() && p.s[p.i] != b'\n' && p.s[p.i] != b'\r' {
            return None;
        }
        out.insert(key, v);
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn skip_space_and_comments(&mut self, newlines: bool) {
        while self.i < self.s.len() {
            match self.s[self.i] {
                b' ' | b'\t' => self.i += 1,
                b'\n' | b'\r' if newlines => self.i += 1,
                b'#' => {
                    while self.i < self.s.len() && self.s[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn expect(&mut self, c: u8) -> Option<()> {
        (self.s.get(self.i) == Some(&c)).then(|| self.i += 1)
    }

    fn key(&mut self) -> Option<String> {
        if self.s.get(self.i) == Some(&b'"') {
            return self.string();
        }
        let start = self.i;
        while self.i < self.s.len() && (self.s[self.i].is_ascii_alphanumeric() || b"_-".contains(&self.s[self.i])) {
            self.i += 1;
        }
        (self.i > start).then(|| String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }

    fn value(&mut self) -> Option<Value> {
        match *self.s.get(self.i)? {
            b'"' | b'\'' => self.string().map(Value::Str),
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space_and_comments(true);
                    if self.expect(b']').is_some() {
                        return Some(Value::List(items));
                    }
                    items.push(self.value()?);
                    self.skip_space_and_comments(true);
                    if self.expect(b',').is_none() {
                        self.skip_space_and_comments(true);
                        self.expect(b']')?;
                        return Some(Value::List(items));
                    }
                }
            }
            b't' if self.s[self.i..].starts_with(b"true") => {
                self.i += 4;
                Some(Value::Bool(true))
            }
            b'f' if self.s[self.i..].starts_with(b"false") => {
                self.i += 5;
                Some(Value::Bool(false))
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i].is_ascii_alphanumeric() || b"+-._".contains(&self.s[self.i]))
                {
                    self.i += 1;
                }
                let t: String = String::from_utf8_lossy(&self.s[start..self.i]).replace('_', "");
                t.parse::<f64>().ok().map(Value::Num)
            }
        }
    }

    /// A basic ("…", with escapes) or literal ('…') string, single-line or
    /// triple-quoted.
    fn string(&mut self) -> Option<String> {
        let q = self.s[self.i];
        let triple = self.s[self.i..].starts_with(if q == b'"' { b"\"\"\"" } else { b"'''" });
        self.i += if triple { 3 } else { 1 };
        if triple && self.s.get(self.i) == Some(&b'\n') {
            self.i += 1;
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.s.get(self.i)?;
            if c == q && (!triple || self.s[self.i..].starts_with(&[q, q, q])) {
                self.i += if triple { 3 } else { 1 };
                return String::from_utf8(out).ok();
            }
            if c == b'\n' && !triple {
                return None;
            }
            self.i += 1;
            if c == b'\\' && q == b'"' {
                let e = *self.s.get(self.i)?;
                self.i += 1;
                match e {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'u' | b'U' => {
                        let n = if e == b'u' { 4 } else { 8 };
                        let hex = std::str::from_utf8(self.s.get(self.i..self.i + n)?).ok()?;
                        self.i += n;
                        let ch = char::from_u32(u32::from_str_radix(hex, 16).ok()?)?;
                        out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    b'\n' if triple => {
                        // Line-ending backslash: skip the newline and indentation.
                        while self.i < self.s.len() && b" \t\r\n".contains(&self.s[self.i]) {
                            self.i += 1;
                        }
                    }
                    _ => return None,
                }
            } else {
                out.push(c);
            }
        }
    }
}

/// A TOML basic string.
pub fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => o.push_str(&format!("\\u{:04X}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// A number as TOML writes floats (always with a decimal point).
pub fn number(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{n:.1}")
    } else {
        format!("{n}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_earlier_versions_wrote() {
        let text = "wizard_done = true\ntheme = \"system\"\nrecovery_percent = 3.0\nrecent = [\n    \"/home/u/a b.lode\",\n    \"/tmp/x\\\"y.lode\",\n]\nlock = \"password\"\nssh_keys = \"ssh-ed25519 AAAA x@y\\nssh-ed25519 BBBB\"\n# comment\ncenter = [3034.0, -1623.5]\n";
        let m = parse(text).unwrap();
        assert_eq!(m["wizard_done"].bool(), Some(true));
        assert_eq!(m["theme"].str(), Some("system"));
        assert_eq!(m["recovery_percent"].num(), Some(3.0));
        let recent: Vec<&str> = m["recent"].list().unwrap().iter().filter_map(Value::str).collect();
        assert_eq!(recent, ["/home/u/a b.lode", "/tmp/x\"y.lode"]);
        assert_eq!(m["ssh_keys"].str(), Some("ssh-ed25519 AAAA x@y\nssh-ed25519 BBBB"));
        assert_eq!(m["center"].list().unwrap()[1].num(), Some(-1623.5));
        assert!(parse("[table]\na = 1\n").is_none());
        assert!(parse("a = \"unterminated\n").is_none());
    }

    #[test]
    fn quoting_round_trips() {
        for s in ["plain", "with \"quotes\" and \\ back", "line\nbreak\ttab", "ünïcødé", "\u{1}ctl"] {
            let text = format!("k = {}\n", quote(s));
            assert_eq!(parse(&text).unwrap()["k"].str(), Some(s));
        }
        assert_eq!(number(3.0), "3.0");
        assert_eq!(number(2.5), "2.5");
    }
}
