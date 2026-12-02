//! Constant-time helpers, and the hooks of Lode's constant-time checker.
//!
//! Secret data must never decide a branch or a memory address: either can be
//! measured from outside (timing, cache). The helpers here turn comparisons
//! and selections into plain arithmetic on masks, and pass each mask through
//! [`std::hint::black_box`] so the optimizer cannot turn it back into a
//! branch.
//!
//! # The checker
//!
//! Built with `RUSTFLAGS="--cfg lode_ctgrind"` and run under Valgrind's
//! memcheck, [`secret`] marks bytes as *undefined*. Memcheck then reports every
//! conditional jump and every memory address that depends on them, in the
//! machine code the compiler actually produced, not in the source. Results
//! that are public by design (whether a tag matched, whether a character was
//! a letter or a line break) are released with [`public`]. Without the cfg,
//! both are no-ops that compile to nothing. See `tests/ctgrind.rs` and
//! `docs/SECURITY.md`.

/// All ones if `bit` is 1, all zeros if it is 0.
#[inline]
pub fn mask64(bit: u64) -> u64 {
    std::hint::black_box(0u64.wrapping_sub(bit & 1))
}

/// All ones if `bit` is 1, all zeros if it is 0.
#[inline]
pub fn mask8(bit: u8) -> u8 {
    std::hint::black_box(0u8.wrapping_sub(bit & 1))
}

/// 1 if `x` is zero, else 0, without branching.
#[inline]
pub fn is_zero_u64(x: u64) -> u64 {
    // The top bit of x | -x is set exactly when x != 0.
    1 ^ ((x | x.wrapping_neg()) >> 63)
}

/// 0xFF if `a < b` (as unsigned bytes), else 0.
#[inline]
fn lt_mask(a: u8, b: u8) -> u8 {
    ((a as u16).wrapping_sub(b as u16) >> 8) as u8
}

/// 0xFF if `lo <= x <= hi`, else 0.
#[inline]
fn range_mask(x: u8, lo: u8, hi: u8) -> u8 {
    !lt_mask(x, lo) & !lt_mask(hi, x)
}

/// Whether `a` and `b` are equal, taking the same time for any contents of
/// the same length. Lengths are public.
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    public(is_zero_u64(std::hint::black_box(d) as u64) == 1)
}

/// Whether every byte is zero, in constant time.
pub fn all_zero(a: &[u8]) -> bool {
    let mut d = 0u8;
    for x in a {
        d |= x;
    }
    public(is_zero_u64(std::hint::black_box(d) as u64) == 1)
}

/// The value of one hex digit, or -1. No branches or table lookups.
#[inline]
pub fn hex_digit(c: u8) -> i16 {
    let digit = range_mask(c, b'0', b'9');
    let lower = range_mask(c, b'a', b'f');
    let upper = range_mask(c, b'A', b'F');
    let v = (digit & c.wrapping_sub(b'0')) | (lower & c.wrapping_sub(b'a' - 10)) | (upper & c.wrapping_sub(b'A' - 10));
    let valid = digit | lower | upper;
    // valid ? v : -1 (valid is 0 or all ones)
    let m = valid as i8 as i16;
    (v as i16 & m) | !m
}

/// Decode hex in constant time (its length is public). `None` if the length
/// is odd or any character is not a hex digit.
pub fn hex_decode(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut bad = 0i16;
    for pair in s.chunks(2) {
        let (hi, lo) = (hex_digit(pair[0]), hex_digit(pair[1]));
        bad |= hi | lo;
        out.push(((hi << 4) | lo) as u8);
    }
    // bad is negative if any digit was invalid; that is public.
    if public(bad < 0) {
        crate::zeroize::Zeroize::zeroize(&mut out);
        return None;
    }
    Some(out)
}

/// Encode bytes as lowercase hex in constant time.
pub fn hex_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2);
    for &x in b {
        for n in [x >> 4, x & 15] {
            // '0' + n, plus 39 more ('a' - '9' - 1) when n > 9.
            let above9 = lt_mask(9, n);
            out.push((b'0' + n + (above9 & 39)) as char);
        }
    }
    out
}

/// Whether `c` is ASCII whitespace. Only that class is made public, not the
/// character.
#[inline]
pub fn is_space(c: u8) -> bool {
    let m = range_mask(c, b'\t', b'\r') | range_mask(c, b' ', b' ');
    public(m != 0)
}

/// `s` without leading and trailing ASCII whitespace, in constant time in
/// the other characters.
pub fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|&c| !is_space(c)).map_or(start, |e| e + 1);
    &s[start..end]
}

/// The value of one base64 character (standard alphabet), or -1. No
/// branches or table lookups.
#[inline]
pub fn base64_value(c: u8) -> i16 {
    let upper = range_mask(c, b'A', b'Z');
    let lower = range_mask(c, b'a', b'z');
    let digit = range_mask(c, b'0', b'9');
    let plus = range_mask(c, b'+', b'+');
    let slash = range_mask(c, b'/', b'/');
    let v = (upper & c.wrapping_sub(b'A'))
        | (lower & c.wrapping_sub(b'a' - 26))
        | (digit & c.wrapping_add(4)) // '0' (48) -> 52
        | (plus & 62)
        | (slash & 63);
    let valid = upper | lower | digit | plus | slash;
    // valid ? v : -1 (valid is 0 or all ones)
    let m = valid as i8 as i16;
    (v as i16 & m) | !m
}

/// Mark `bytes` as secret for the constant-time checker. A no-op in normal
/// builds.
#[inline]
pub fn secret(bytes: &[u8]) {
    #[cfg(lode_ctgrind)]
    valgrind::make_undefined(bytes.as_ptr(), bytes.len());
    #[cfg(not(lode_ctgrind))]
    let _ = bytes;
}

/// Declare a value derived from secrets public (for example whether an
/// authentication tag matched). A no-op in normal builds.
#[inline]
pub fn public<T: Copy>(x: T) -> T {
    #[cfg(lode_ctgrind)]
    {
        let y = x;
        valgrind::make_defined(&y as *const T as *const u8, std::mem::size_of::<T>());
        // Read it back through memory, so the defined copy is the one used.
        // SAFETY: `y` is a live, initialised local of type T.
        unsafe { std::ptr::read_volatile(&y) }
    }
    #[cfg(not(lode_ctgrind))]
    x
}

/// Declare bytes derived from secrets public. A no-op in normal builds.
#[inline]
pub fn public_bytes(bytes: &[u8]) {
    #[cfg(lode_ctgrind)]
    valgrind::make_defined(bytes.as_ptr(), bytes.len());
    #[cfg(not(lode_ctgrind))]
    let _ = bytes;
}

/// Whether the program runs under Valgrind (always false in normal builds).
pub fn checker_active() -> bool {
    #[cfg(lode_ctgrind)]
    return valgrind::running();
    #[cfg(not(lode_ctgrind))]
    false
}

/// Valgrind client requests (valgrind.h and memcheck.h), written out so the
/// checker needs no C headers or crates. Outside Valgrind the magic
/// instruction sequence does nothing: four rotations of rdi by 128 bits in
/// total, and `xchg rbx, rbx`.
#[cfg(lode_ctgrind)]
mod valgrind {
    const RUNNING_ON_VALGRIND: usize = 0x1001;
    // VG_USERREQ_TOOL_BASE('M', 'C') + n
    const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
    const MAKE_MEM_DEFINED: usize = 0x4d43_0002;

    #[cfg(target_arch = "x86_64")]
    fn request(default: usize, req: usize, a1: usize, a2: usize) -> usize {
        let args: [usize; 6] = [req, a1, a2, 0, 0, 0];
        let mut result = default;
        // SAFETY: the sequence only rotates rdi back to its value and
        // exchanges rbx with itself; Valgrind recognises it and reads the
        // six words at rax. No memory is written by the instructions.
        unsafe {
            std::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                inout("rdx") result,
                in("rax") args.as_ptr(),
                inout("rdi") 0usize => _,
                options(nostack),
            );
        }
        result
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn request(default: usize, _req: usize, _a1: usize, _a2: usize) -> usize {
        default
    }

    pub fn make_undefined(p: *const u8, len: usize) {
        request(0, MAKE_MEM_UNDEFINED, p as usize, len);
    }

    pub fn make_defined(p: *const u8, len: usize) {
        request(0, MAKE_MEM_DEFINED, p as usize, len);
    }

    pub fn running() -> bool {
        request(0, RUNNING_ON_VALGRIND, 0, 0) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_zero() {
        assert_eq!(mask64(1), u64::MAX);
        assert_eq!(mask64(0), 0);
        assert_eq!(mask8(1), 0xFF);
        assert_eq!(is_zero_u64(0), 1);
        for x in [1u64, 2, 1 << 63, u64::MAX] {
            assert_eq!(is_zero_u64(x), 0);
        }
        assert!(all_zero(&[0; 5]) && !all_zero(&[0, 0, 1]));
        assert!(eq(b"abc", b"abc") && !eq(b"abc", b"abd") && !eq(b"ab", b"abc"));
    }

    #[test]
    fn hex_matches_the_obvious_decoder() {
        for c in 0..=255u8 {
            let want = (c as char).to_digit(16).map_or(-1, |d| d as i16);
            assert_eq!(hex_digit(c), want, "{c}");
        }
        assert_eq!(hex_decode(b"00ff7Ab3").unwrap(), [0, 255, 0x7a, 0xb3]);
        assert!(hex_decode(b"0").is_none() && hex_decode(b"0g").is_none());
        let all: Vec<u8> = (0..=255).collect();
        let want: String = all.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex_encode(&all), want);
        assert_eq!(hex_decode(want.as_bytes()).unwrap(), all);
        assert_eq!(trim(b" \t\r\nab c\n "), b"ab c");
        assert_eq!(trim(b"  "), b"");
    }

    #[test]
    fn base64_matches_the_alphabet() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for c in 0..=255u8 {
            let want = alphabet.iter().position(|&a| a == c).map_or(-1, |p| p as i16);
            assert_eq!(base64_value(c), want, "{c}");
        }
    }
}
