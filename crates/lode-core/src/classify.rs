//! Cheap data classification.
//!
//! Each file is assigned a [`Class`] from its first bytes: magic numbers for
//! known formats, ELF/PE headers for executables, a printable-text test and a
//! byte-entropy estimate. Files of the same class are packed together into the
//! same solid blocks, and the class steers which filters and codecs the block
//! encoder tries.

/// Data class of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    Text,
    Binary,
    ExecX86,
    ExecArm64,
    /// Already compressed or encrypted (JPEG, PNG, video, zip, ...).
    Compressed,
}

impl Class {
    pub const ALL: [Class; 5] = [Class::Text, Class::Binary, Class::ExecX86, Class::ExecArm64, Class::Compressed];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        match self {
            Class::Text => "text",
            Class::Binary => "binary",
            Class::ExecX86 => "x86 code",
            Class::ExecArm64 => "arm64 code",
            Class::Compressed => "compressed",
        }
    }
}

const COMPRESSED_MAGIC: &[&[u8]] = &[
    b"\xFF\xD8\xFF",           // JPEG
    b"\x89PNG\r\n\x1a\n",      // PNG
    b"GIF8",                   // GIF
    b"PK\x03\x04",             // zip, jar, docx, odt, apk
    b"\x1f\x8b",               // gzip
    b"\xFD7zXZ\x00",           // xz
    b"\x28\xB5\x2F\xFD",       // zstd
    b"BZh",                    // bzip2
    b"7z\xBC\xAF\x27\x1C",     // 7z
    b"Rar!\x1a\x07",           // rar
    b"\x04\x22\x4D\x18",       // lz4
    b"\x1A\x45\xDF\xA3",       // mkv / webm
    b"OggS",                   // ogg / opus
    b"fLaC",                   // flac
    b"ID3",                    // mp3
    b"\xFF\xFB",               // mp3 frame
    b"\x89LODE\r\n\x1a",       // Lode archives
    b"\x00\x00\x00\x0CJXL ",   // JPEG XL
    b"\xFF\x0A",               // JPEG XL codestream
    b"wOF2",                   // woff2
    b"-----BEGIN PGP MESSAGE", // armoured but encrypted
    b"age-encryption.org/",    // age
];

/// ISO BMFF brands that are compressed media (mp4, mov, heic, avif, 3gp...).
fn is_bmff(head: &[u8]) -> bool {
    head.len() >= 12 && &head[4..8] == b"ftyp"
}

fn is_webp(head: &[u8]) -> bool {
    head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP"
}

fn exec_class(head: &[u8]) -> Option<Class> {
    if head.len() >= 20 && &head[0..4] == b"\x7fELF" {
        let little = head[5] == 1;
        let machine =
            if little { u16::from_le_bytes([head[18], head[19]]) } else { u16::from_be_bytes([head[18], head[19]]) };
        return match machine {
            0x03 | 0x3E => Some(Class::ExecX86),
            0xB7 => Some(Class::ExecArm64),
            _ => Some(Class::Binary),
        };
    }
    if head.len() >= 2 && &head[0..2] == b"MZ" {
        return Some(Class::ExecX86);
    }
    None
}

/// Order-0 entropy in bits per byte.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

fn looks_like_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let mut bad = 0usize;
    for &b in data {
        match b {
            b'\t' | b'\n' | b'\r' | 0x0c | 0x20..=0x7e | 0x80..=0xff => {}
            _ => bad += 1,
        }
    }
    // UTF-8 validity on the sample (a cut at the end may split a character).
    let utf8_ok = match std::str::from_utf8(data) {
        Ok(_) => true,
        Err(e) => e.valid_up_to() + 4 >= data.len(),
    };
    bad * 100 <= data.len() && (utf8_ok || bad == 0)
}

/// Classify from the first bytes of a file (up to 64 KiB is plenty).
pub fn classify(head: &[u8]) -> Class {
    if COMPRESSED_MAGIC.iter().any(|m| head.starts_with(m)) || is_bmff(head) || is_webp(head) {
        return Class::Compressed;
    }
    if let Some(c) = exec_class(head) {
        return c;
    }
    if looks_like_text(head) {
        return Class::Text;
    }
    if head.len() >= 4096 && entropy(head) > 7.95 {
        return Class::Compressed;
    }
    Class::Binary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_formats() {
        assert_eq!(classify(b"\xFF\xD8\xFF\xE0\x00\x10JFIF"), Class::Compressed);
        assert_eq!(classify(b"\x89PNG\r\n\x1a\n...."), Class::Compressed);
        assert_eq!(classify(b"\x00\x00\x00\x18ftypmp42...."), Class::Compressed);
        assert_eq!(classify(b"fn main() {\n    println!(\"hi\");\n}\n"), Class::Text);
        assert_eq!(classify("héllo wörld\n".as_bytes()), Class::Text);
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[5] = 1;
        elf[18] = 0x3E;
        assert_eq!(classify(&elf), Class::ExecX86);
        elf[18] = 0xB7;
        assert_eq!(classify(&elf), Class::ExecArm64);
        assert_eq!(classify(&[0u8, 1, 2, 3, 0, 0, 0, 9]), Class::Binary);
        assert_eq!(classify(b""), Class::Text);
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[7u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
