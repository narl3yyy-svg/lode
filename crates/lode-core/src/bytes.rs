//! Bounds-checked binary encoding helpers.
//!
//! Every structure in the Lode format is serialised with these helpers so the
//! on-disk encoding is explicit (and documented in `docs/FORMAT.md`) rather
//! than depending on a serialisation crate's internal layout. All integers are
//! little-endian; variable-length integers are unsigned LEB128, signed values
//! use zig-zag encoding first.
//!
//! The reader never panics on malformed input: every read is bounds checked
//! and returns [`Error::Corrupt`].

use crate::error::{Error, Result};

/// Append-only byte buffer writer.
#[derive(Default, Debug, Clone)]
pub struct ByteWriter {
    pub buf: Vec<u8>,
}

impl ByteWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(n: usize) -> Self {
        Self { buf: Vec::with_capacity(n) }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    pub fn zeros(&mut self, n: usize) {
        self.buf.resize(self.buf.len() + n, 0);
    }

    /// Unsigned LEB128.
    pub fn varint(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(byte);
                return;
            }
            self.buf.push(byte | 0x80);
        }
    }

    /// Zig-zag + LEB128 for signed values.
    pub fn svarint(&mut self, v: i64) {
        self.varint(((v << 1) ^ (v >> 63)) as u64);
    }

    /// Length-prefixed byte string.
    pub fn bytes(&mut self, v: &[u8]) {
        self.varint(v.len() as u64);
        self.raw(v);
    }
}

/// Cursor over a byte slice with checked reads.
#[derive(Debug, Clone)]
pub struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let r = &self.data[self.pos..];
        self.pos = self.data.len();
        r
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(Error::corrupt(format!("truncated structure: need {n} bytes, {} left", self.remaining())));
        }
        let r = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(r)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub fn varint(&mut self) -> Result<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift == 63 && b > 1 {
                return Err(Error::corrupt("varint overflow"));
            }
            result |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 63 {
                return Err(Error::corrupt("varint too long"));
            }
        }
    }

    pub fn svarint(&mut self) -> Result<i64> {
        let v = self.varint()?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }

    /// A varint that must fit a `usize` and not exceed `max`.
    pub fn varint_usize(&mut self, max: usize) -> Result<usize> {
        let v = self.varint()?;
        if v > max as u64 {
            return Err(Error::corrupt(format!("value {v} exceeds limit {max}")));
        }
        Ok(v as usize)
    }

    /// A count of items that will each consume at least `min_item_bytes` of
    /// the remaining input. Prevents huge allocations from tiny inputs.
    pub fn count(&mut self, min_item_bytes: usize) -> Result<usize> {
        let max = self.remaining() / min_item_bytes.max(1);
        self.varint_usize(max)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.varint_usize(self.remaining())?;
        self.take(n)
    }

    pub fn expect_end(&self) -> Result<()> {
        if self.remaining() != 0 {
            return Err(Error::corrupt(format!("{} unexpected trailing bytes", self.remaining())));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        let mut rng = crate::testrand::Rng::new(5);
        let mut values = vec![0, 1, 127, 128, u64::MAX, u64::MAX - 1, 1 << 63];
        for _ in 0..1000 {
            let bits = rng.below(65) as u32;
            values.push(rng.u64().checked_shr(64 - bits).unwrap_or(0));
        }
        for v in values {
            let s = v as i64;
            let mut w = ByteWriter::new();
            w.varint(v);
            w.svarint(s);
            w.svarint(s.wrapping_neg());
            let mut r = ByteReader::new(&w.buf);
            assert_eq!(r.varint().unwrap(), v);
            assert_eq!(r.svarint().unwrap(), s);
            assert_eq!(r.svarint().unwrap(), s.wrapping_neg());
            assert!(r.is_empty());
        }
    }

    #[test]
    fn reader_never_panics() {
        let mut rng = crate::testrand::Rng::new(6);
        for _ in 0..1000 {
            let data = rng.bytes(200, 256);
            let mut r = ByteReader::new(&data);
            while !r.is_empty() {
                if r.bytes().is_err() {
                    break;
                }
                let _ = r.varint();
            }
        }
    }

    #[test]
    fn varint_rejects_overlong() {
        let data = [0xffu8; 11];
        assert!(ByteReader::new(&data).varint().is_err());
        let data = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert!(ByteReader::new(&data).varint().is_err());
        let data = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(ByteReader::new(&data).varint().unwrap(), u64::MAX);
    }
}
