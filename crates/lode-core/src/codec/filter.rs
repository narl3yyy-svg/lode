//! Reversible pre-compression filters.
//!
//! A filter rewrites data so that the compressor sees more repetition, and is
//! undone exactly after decompression. Filters are applied **per chunk** with
//! chunk-local positions, so a deduplicated chunk always filters identically.
//!
//! * **x86** — `CALL rel32` (E8) and `JMP rel32` (E9) operands are converted
//!   from relative to absolute form. Repeated calls to the same function then
//!   become identical byte strings. The mapping works modulo 2^25 on operands
//!   whose top byte is `00` or `FF` (i.e. 25-bit signed displacements), which
//!   keeps the top byte in the same set after conversion, so the decoder can
//!   tell which operands were transformed. The four operand bytes after every
//!   E8/E9 are always skipped, so they are never examined as opcodes and both
//!   directions visit identical positions; together this makes it a bijection.
//! * **arm64** — the 26-bit word offset of `BL` instructions at 4-byte aligned
//!   positions is converted to absolute (mod 2^26). Every 26-bit value maps to
//!   a 26-bit value, so it is trivially reversible.
//! * **delta(n)** — each byte is replaced by its difference from the byte `n`
//!   positions earlier. Good for uncompressed audio, images and tables.

/// Filter identifiers as stored in data block bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Filter {
    None,
    X86,
    Arm64,
    /// Delta with stride 1..=16.
    Delta(u8),
}

impl Filter {
    pub fn id(self) -> (u8, u8) {
        match self {
            Filter::None => (0, 0),
            Filter::X86 => (1, 0),
            Filter::Arm64 => (2, 0),
            Filter::Delta(n) => (3, n),
        }
    }

    pub fn from_id(id: u8, param: u8) -> Option<Self> {
        match (id, param) {
            (0, 0) => Some(Filter::None),
            (1, 0) => Some(Filter::X86),
            (2, 0) => Some(Filter::Arm64),
            (3, n @ 1..=16) => Some(Filter::Delta(n)),
            _ => None,
        }
    }

    pub fn name(self) -> String {
        match self {
            Filter::None => "none".into(),
            Filter::X86 => "x86".into(),
            Filter::Arm64 => "arm64".into(),
            Filter::Delta(n) => format!("delta{n}"),
        }
    }

    pub fn encode(self, buf: &mut [u8]) {
        match self {
            Filter::None => {}
            Filter::X86 => x86(buf, true),
            Filter::Arm64 => arm64(buf, true),
            Filter::Delta(n) => delta_encode(buf, n as usize),
        }
    }

    pub fn decode(self, buf: &mut [u8]) {
        match self {
            Filter::None => {}
            Filter::X86 => x86(buf, false),
            Filter::Arm64 => arm64(buf, false),
            Filter::Delta(n) => delta_decode(buf, n as usize),
        }
    }
}

fn x86(buf: &mut [u8], encode: bool) {
    let n = buf.len();
    let mut i = 0usize;
    while i + 5 <= n {
        let op = buf[i];
        if op == 0xE8 || op == 0xE9 {
            let x = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let top = x >> 24;
            if top == 0 || top == 0xFF {
                let pos = (i as u32).wrapping_add(5);
                let mut y = if encode { x.wrapping_add(pos) } else { x.wrapping_sub(pos) };
                y &= 0x01FF_FFFF;
                if y & 0x0100_0000 != 0 {
                    y |= 0xFE00_0000;
                }
                buf[i + 1..i + 5].copy_from_slice(&y.to_le_bytes());
            }
            // Always skip the operand, transformed or not. Operand bytes are
            // therefore never inspected as opcodes, so encoder and decoder
            // visit exactly the same opcode positions.
            i += 5;
            continue;
        }
        i += 1;
    }
}

fn arm64(buf: &mut [u8], encode: bool) {
    let n = buf.len() & !3;
    let mut i = 0usize;
    while i < n {
        let w = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        if w >> 26 == 0b100101 {
            let pc = (i as u32) >> 2;
            let imm = w & 0x03FF_FFFF;
            let new = if encode { imm.wrapping_add(pc) } else { imm.wrapping_sub(pc) } & 0x03FF_FFFF;
            let out = (w & 0xFC00_0000) | new;
            buf[i..i + 4].copy_from_slice(&out.to_le_bytes());
        }
        i += 4;
    }
}

fn delta_encode(buf: &mut [u8], d: usize) {
    for i in (d..buf.len()).rev() {
        buf[i] = buf[i].wrapping_sub(buf[i - d]);
    }
}

fn delta_decode(buf: &mut [u8], d: usize) {
    for i in d..buf.len() {
        buf[i] = buf[i].wrapping_add(buf[i - d]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_filters() -> Vec<Filter> {
        let mut v = vec![Filter::None, Filter::X86, Filter::Arm64];
        for n in 1..=16 {
            v.push(Filter::Delta(n));
        }
        v
    }

    #[test]
    fn filters_roundtrip() {
        let mut r = crate::testrand::Rng::new(3);
        for _ in 0..if cfg!(miri) { 4 } else { 512 } {
            let data = r.bytes(4096, 256);
            for f in all_filters() {
                let mut b = data.clone();
                f.encode(&mut b);
                f.decode(&mut b);
                assert_eq!(b, data, "filter {f:?}");
            }
        }
    }

    #[test]
    fn x86_roundtrip_dense() {
        // Data made almost entirely of E8/E9 opcodes with operands near the
        // 00/FF boundaries stresses the position-decision logic.
        let mut r = crate::testrand::Rng::new(4);
        for case in 0..if cfg!(miri) { 32 } else { 512 } {
            let n = r.below(800);
            let mut data = Vec::new();
            for i in 0..n {
                // The first cases start with a run of calls (a past failure).
                let k = if case < 8 && i < 27 { 0 } else { r.below(4) };
                let v = r.u32();
                data.push(match k {
                    0 => 0xE8,
                    1 => 0xE9,
                    2 => 0x00,
                    _ => 0xFF,
                });
                let v = match v % 4 {
                    0 => v & 0x00FF_FFFF,
                    1 => v | 0xFF00_0000,
                    _ => v,
                };
                data.extend_from_slice(&v.to_le_bytes()[..(v as usize % 5)]);
            }
            let mut b = data.clone();
            Filter::X86.encode(&mut b);
            Filter::X86.decode(&mut b);
            assert_eq!(b, data);
        }
    }

    #[test]
    fn ids_roundtrip() {
        for f in all_filters() {
            let (a, b) = f.id();
            assert_eq!(Filter::from_id(a, b), Some(f));
        }
        assert_eq!(Filter::from_id(3, 0), None);
        assert_eq!(Filter::from_id(3, 17), None);
        assert_eq!(Filter::from_id(9, 0), None);
    }

    #[test]
    fn x86_makes_repeated_calls_identical() {
        // Two calls to the same absolute target from different places.
        let mut code = vec![0x90u8; 64];
        let target: i64 = 1000;
        for &at in &[3usize, 40] {
            let rel = (target - (at as i64 + 5)) as i32;
            code[at] = 0xE8;
            code[at + 1..at + 5].copy_from_slice(&rel.to_le_bytes());
        }
        Filter::X86.encode(&mut code);
        assert_eq!(code[4..8], code[41..45]);
    }
}
