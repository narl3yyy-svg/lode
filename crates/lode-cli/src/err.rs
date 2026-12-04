//! Error handling for the command line: one message, with context added
//! as it travels up ("reading key.txt: No such file or directory").

use std::fmt;

pub struct Error {
    msg: String,
    /// The library error at the bottom, if any (to recognise cancellation).
    lode: Option<lode::Error>,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn msg(msg: impl Into<String>) -> Self {
        Self { msg: msg.into(), lode: None }
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self.lode, Some(lode::Error::Cancelled))
    }

    /// The archive's contents are damaged (not a missing key or file).
    pub fn is_corrupt(&self) -> bool {
        matches!(self.lode, Some(lode::Error::Corrupt(_)))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl From<lode::Error> for Error {
    fn from(e: lode::Error) -> Self {
        Self { msg: e.to_string(), lode: Some(e) }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::msg(e.to_string())
    }
}

impl From<std::fmt::Error> for Error {
    fn from(e: std::fmt::Error) -> Self {
        Self::msg(e.to_string())
    }
}

impl From<std::num::ParseIntError> for Error {
    fn from(e: std::num::ParseIntError) -> Self {
        Self::msg(e.to_string())
    }
}

/// Add context to an error: `"context: original message"`.
pub trait Context<T> {
    fn context(self, c: impl fmt::Display) -> Result<T>;
    fn with_context<C: fmt::Display>(self, f: impl FnOnce() -> C) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, c: impl fmt::Display) -> Result<T> {
        self.map_err(|e| {
            let mut e = e.into();
            e.msg = format!("{c}: {}", e.msg);
            e
        })
    }

    fn with_context<C: fmt::Display>(self, f: impl FnOnce() -> C) -> Result<T> {
        self.map_err(|e| {
            let mut e = e.into();
            e.msg = format!("{}: {}", f(), e.msg);
            e
        })
    }
}

impl<T> Context<T> for Option<T> {
    fn context(self, c: impl fmt::Display) -> Result<T> {
        self.ok_or_else(|| Error::msg(c.to_string()))
    }

    fn with_context<C: fmt::Display>(self, f: impl FnOnce() -> C) -> Result<T> {
        self.ok_or_else(|| Error::msg(f().to_string()))
    }
}

/// Return early with a formatted error message.
macro_rules! bail {
    ($($t:tt)*) => {
        return Err($crate::err::Error::msg(format!($($t)*)))
    };
}

/// Make an error from a formatted message.
macro_rules! anyhow {
    ($($t:tt)*) => {
        $crate::err::Error::msg(format!($($t)*))
    };
}

pub(crate) use {anyhow, bail};
