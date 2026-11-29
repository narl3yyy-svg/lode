//! A small command-line parser: each command declares its options and
//! positional arguments in a table, from which parsing and `--help` text
//! are derived.
//!
//! Supported forms: `--long value`, `--long=value`, `-s value`, `-svalue`,
//! grouped short flags (`-qf`), `--` to end options, and options anywhere
//! among the positional arguments.

use std::collections::HashMap;

/// An option (`--name`, maybe `-n`), a flag unless it takes a value.
pub struct Opt {
    pub short: Option<char>,
    pub long: &'static str,
    /// Placeholder shown in help when the option takes a value.
    pub value: Option<&'static str>,
    pub help: &'static str,
}

pub const fn flag(short: Option<char>, long: &'static str, help: &'static str) -> Opt {
    Opt { short, long, value: None, help }
}

pub const fn opt(short: Option<char>, long: &'static str, value: &'static str, help: &'static str) -> Opt {
    Opt { short, long, value: Some(value), help }
}

/// A positional argument; at most one (the last) may repeat.
pub struct Pos {
    pub name: &'static str,
    pub required: bool,
    pub repeat: bool,
    pub help: &'static str,
}

pub struct Command {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub about: &'static str,
    pub positionals: Vec<Pos>,
    pub options: Vec<Opt>,
}

/// The parsed arguments of one command.
#[derive(Default, Debug)]
pub struct Matches {
    values: HashMap<&'static str, Vec<String>>,
    flags: HashMap<&'static str, usize>,
    positionals: HashMap<&'static str, Vec<String>>,
}

impl Matches {
    pub fn flag(&self, long: &str) -> bool {
        self.flags.contains_key(long)
    }

    /// The last value given for an option.
    pub fn value(&self, long: &str) -> Option<&str> {
        self.values.get(long).and_then(|v| v.last()).map(String::as_str)
    }

    pub fn values(&self, long: &str) -> &[String] {
        self.values.get(long).map_or(&[], Vec::as_slice)
    }

    pub fn has(&self, long: &str) -> bool {
        self.values.contains_key(long)
    }

    pub fn positional(&self, name: &str) -> Option<&str> {
        self.positionals.get(name).and_then(|v| v.first()).map(String::as_str)
    }

    pub fn positionals(&self, name: &str) -> &[String] {
        self.positionals.get(name).map_or(&[], Vec::as_slice)
    }
}

/// Global options accepted by every command.
/// Word-wrap `text` to `width` columns, indenting continuation lines.
pub fn wrap(text: &str, indent: usize, width: usize) -> String {
    let mut out = String::new();
    let mut col = indent;
    for word in text.split_whitespace() {
        if col > indent && col + 1 + word.len() > width {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            col = indent;
        } else if col > indent {
            out.push(' ');
            col += 1;
        }
        out.push_str(word);
        col += word.len();
    }
    out
}

pub fn global_options() -> Vec<Opt> {
    vec![
        flag(Some('q'), "quiet", "Suppress progress output"),
        flag(Some('h'), "help", "Print help"),
        flag(Some('V'), "version", "Print the version"),
    ]
}

impl Command {
    fn find_long(&self, name: &str) -> Option<&Opt> {
        self.options.iter().find(|o| o.long == name)
    }

    fn find_short(&self, c: char) -> Option<&Opt> {
        self.options.iter().find(|o| o.short == Some(c))
    }

    /// Parse the arguments after the command name.
    pub fn parse(&self, args: &[String]) -> Result<Matches, String> {
        let mut m = Matches::default();
        let mut loose: Vec<String> = Vec::new();
        let mut i = 0;
        let mut only_positional = false;
        let take_value = |i: &mut usize, name: &str| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("option {name} needs a value"))
        };
        while i < args.len() {
            let a = &args[i];
            if only_positional || a == "-" || !a.starts_with('-') {
                loose.push(a.clone());
            } else if a == "--" {
                only_positional = true;
            } else if let Some(body) = a.strip_prefix("--") {
                let (name, inline) = match body.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (body, None),
                };
                let o = self.find_long(name).ok_or_else(|| format!("unknown option --{name}"))?;
                match (o.value, inline) {
                    (None, None) => *m.flags.entry(o.long).or_default() += 1,
                    (None, Some(_)) => return Err(format!("option --{name} does not take a value")),
                    (Some(_), Some(v)) => m.values.entry(o.long).or_default().push(v),
                    (Some(_), None) => {
                        let v = take_value(&mut i, &format!("--{name}"))?;
                        m.values.entry(o.long).or_default().push(v);
                    }
                }
            } else {
                // One or more short options.
                let chars: Vec<char> = a[1..].chars().collect();
                let mut k = 0;
                while k < chars.len() {
                    let c = chars[k];
                    let o = self.find_short(c).ok_or_else(|| format!("unknown option -{c}"))?;
                    if o.value.is_some() {
                        let rest: String = chars[k + 1..].iter().collect();
                        let v = if rest.is_empty() { take_value(&mut i, &format!("-{c}"))? } else { rest };
                        m.values.entry(o.long).or_default().push(v);
                        break;
                    }
                    *m.flags.entry(o.long).or_default() += 1;
                    k += 1;
                }
            }
            i += 1;
        }
        if m.flag("help") || m.flag("version") {
            return Ok(m);
        }
        // Assign positional arguments in order; a repeating one takes the rest.
        let mut it = loose.into_iter().peekable();
        for p in &self.positionals {
            let mut got = Vec::new();
            if p.repeat {
                got.extend(it.by_ref());
            } else if let Some(v) = it.next() {
                got.push(v);
            }
            if got.is_empty() && p.required {
                return Err(format!("missing argument <{}>", p.name.to_uppercase()));
            }
            m.positionals.insert(p.name, got);
        }
        if let Some(extra) = it.next() {
            return Err(format!("unexpected argument '{extra}'"));
        }
        Ok(m)
    }

    pub fn usage(&self) -> String {
        let mut u = format!("lode {}", self.name);
        if self.options.len() > global_options().len() {
            u += " [OPTIONS]";
        }
        for p in &self.positionals {
            let n = p.name.to_uppercase();
            let n = if p.repeat { format!("{n}...") } else { n };
            u += &if p.required { format!(" <{n}>") } else { format!(" [{n}]") };
        }
        u
    }

    pub fn help(&self) -> String {
        let mut h = format!("{}\n\nUsage: {}\n", wrap(self.about, 0, 100), self.usage());
        if !self.aliases.is_empty() {
            h += &format!("Aliases: {}\n", self.aliases.join(", "));
        }
        if !self.positionals.is_empty() {
            h += "\nArguments:\n";
            for p in &self.positionals {
                h += &format!("  {:<26}{}\n", format!("<{}>", p.name.to_uppercase()), wrap(p.help, 28, 100));
            }
        }
        h += "\nOptions:\n";
        for o in &self.options {
            let mut left = match o.short {
                Some(c) => format!("-{c}, --{}", o.long),
                None => format!("    --{}", o.long),
            };
            if let Some(v) = o.value {
                left += &format!(" <{v}>");
            }
            if left.len() >= 26 {
                h += &format!("  {left}\n  {:<26}{}\n", "", wrap(o.help, 28, 100));
            } else {
                h += &format!("  {left:<26}{}\n", wrap(o.help, 28, 100));
            }
        }
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd() -> Command {
        let mut options = vec![
            opt(Some('C'), "dest", "DIR", "Destination"),
            opt(Some('x'), "exclude", "GLOB", "Exclude"),
            flag(Some('f'), "force", "Force"),
            opt(None, "level", "N", "Level"),
        ];
        options.extend(global_options());
        Command {
            name: "create",
            aliases: &["c"],
            about: "Create",
            positionals: vec![
                Pos { name: "archive", required: true, repeat: false, help: "Archive" },
                Pos { name: "paths", required: true, repeat: true, help: "Paths" },
            ],
            options,
        }
    }

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_all_forms() {
        let m = cmd().parse(&args("a.lode -x *.o src -Cout --level=9 -qf docs --exclude tmp -- -weird")).unwrap();
        assert_eq!(m.positional("archive"), Some("a.lode"));
        assert_eq!(m.positionals("paths"), ["src", "docs", "-weird"]);
        assert_eq!(m.values("exclude"), ["*.o", "tmp"]);
        assert_eq!(m.value("dest"), Some("out"));
        assert_eq!(m.value("level"), Some("9"));
        assert!(m.flag("force") && m.flag("quiet") && !m.flag("help"));
        assert!(cmd().parse(&args("a.lode")).unwrap_err().contains("PATHS"));
        assert!(cmd().parse(&args("a.lode b --nope")).unwrap_err().contains("--nope"));
        assert!(cmd().parse(&args("a.lode b -C")).unwrap_err().contains("needs a value"));
        assert!(cmd().parse(&args("--help")).unwrap().flag("help"));
        assert_eq!(cmd().parse(&args("- dir")).unwrap().positional("archive"), Some("-"));
        assert!(cmd().help().contains("--exclude <GLOB>"));
    }
}
