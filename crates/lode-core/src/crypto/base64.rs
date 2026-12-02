//! Base64 (RFC 4648, standard alphabet).

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode, with `=` padding if `pad`.
pub fn encode(data: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        let chars = c.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// Decode, ignoring whitespace; padding is optional. `None` on any other
/// invalid character or a truncated group.
///
/// Constant time in the data (OpenSSH private keys are base64): each
/// character is mapped by arithmetic, not a table or a `match`. Only whether a
/// character belongs to the alphabet is treated as public, since line breaks
/// and padding are layout, not key material.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut padding = 0;
    for &b in text.as_bytes() {
        let v = super::ct::base64_value(b);
        if super::ct::public(v < 0) {
            // Not in the alphabet, so not key material.
            match super::ct::public(b) {
                b'=' => padding += 1,
                b' ' | b'\t' | b'\r' | b'\n' => {}
                _ => {
                    crate::zeroize::Zeroize::zeroize(&mut out);
                    return None;
                }
            }
            continue;
        }
        if padding > 0 {
            crate::zeroize::Zeroize::zeroize(&mut out);
            return None; // data after padding
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 || padding > 2 {
        crate::zeroize::Zeroize::zeroize(&mut out);
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes(), true), enc);
            assert_eq!(decode(enc).unwrap(), plain.as_bytes());
            assert_eq!(decode(enc.trim_end_matches('=')).unwrap(), plain.as_bytes());
        }
        assert_eq!(encode(b"f", false), "Zg");
        assert!(decode("Zm9v!").is_none());
        assert!(decode("Z").is_none());
    }
}
