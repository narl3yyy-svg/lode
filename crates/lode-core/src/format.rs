//! On-disk structures of the Lode format, version 1.
//!
//! See `docs/FORMAT.md` for the normative description. In short, a `.lode`
//! file is:
//!
//! ```text
//! Header | Record* | Index record | Header copy | Trailer | [Recovery | Trailer]
//! ```
//!
//! Every record starts with a 64-byte [`RecordHeader`] carrying a sync magic,
//! its type, sequence number, payload length and a BLAKE3 hash of header and
//! payload. Records can therefore be found and validated by scanning, even if
//! the index is lost.

use crate::bytes::{ByteReader, ByteWriter};
use crate::codec::{Codec, Filter, MAX_BLOCK_RAW};
use crate::crypto::{KeySlot, Keys, NONCE_LEN, TAG_LEN};
use crate::error::{Error, Result};

pub const FILE_MAGIC: [u8; 8] = *b"\x89LODE\r\n\x1a";
pub const RECORD_MAGIC: [u8; 8] = *b"\xF0LREC\r\n\x00";
pub const TRAILER_MAGIC: [u8; 8] = *b"\xF0LTRL\r\n\x00";
pub const RECOVERY_MAGIC: [u8; 8] = *b"\xF0LRCV\r\n\x00";

/// Format version written by this build.
pub const FORMAT_VERSION: u16 = 1;
/// Oldest reader version that can read what we write.
pub const MIN_READER_VERSION: u16 = 1;

pub const FLAG_ENCRYPTED: u64 = 1;

pub const RECORD_HEADER_LEN: usize = 64;
pub const TRAILER_LEN: usize = 128;
pub const MAX_HEADER_LEN: usize = 64 * 1024;
/// Largest catalog or index body we accept (decompressed).
pub const MAX_META_RAW: u64 = 16 * 1024 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Header

/// Archive header, stored at offset 0 and copied before the trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub flags: u64,
    pub archive_id: [u8; 16],
    pub slots: Vec<KeySlot>,
}

impl Header {
    pub fn encrypted(&self) -> bool {
        self.flags & FLAG_ENCRYPTED != 0
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = ByteWriter::new();
        w.raw(&FILE_MAGIC);
        w.u16(FORMAT_VERSION);
        w.u16(MIN_READER_VERSION);
        w.u32(0); // length, patched below
        w.u64(self.flags);
        w.raw(&self.archive_id);
        w.u16(self.slots.len() as u16);
        for s in &self.slots {
            s.encode(&mut w);
        }
        let total = w.len() + 32;
        w.buf[12..16].copy_from_slice(&(total as u32).to_le_bytes());
        let h = crate::blake3::hash(&w.buf);
        w.raw(h.as_bytes());
        w.into_inner()
    }

    /// Length of a header given its first 16 bytes.
    pub fn peek_len(first16: &[u8]) -> Result<usize> {
        if first16.len() < 16 || first16[..8] != FILE_MAGIC {
            return Err(Error::NotAnArchive);
        }
        let len = u32::from_le_bytes(first16[12..16].try_into().unwrap()) as usize;
        if !(42 + 32..=MAX_HEADER_LEN).contains(&len) {
            return Err(Error::corrupt("bad header length"));
        }
        Ok(len)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let len = Self::peek_len(buf)?;
        if buf.len() < len {
            return Err(Error::corrupt("truncated header"));
        }
        let buf = &buf[..len];
        let (body, hash) = buf.split_at(len - 32);
        if crate::blake3::hash(body).as_bytes() != hash {
            return Err(Error::corrupt("header checksum mismatch"));
        }
        let mut r = ByteReader::new(body);
        r.take(8)?;
        let version = r.u16()?;
        let min_version = r.u16()?;
        if min_version > FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version, FORMAT_VERSION));
        }
        r.u32()?;
        let flags = r.u64()?;
        let archive_id = r.array()?;
        let n = r.u16()? as usize;
        let mut slots = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            slots.push(KeySlot::decode(&mut r)?);
        }
        r.expect_end()?;
        if (flags & FLAG_ENCRYPTED != 0) == slots.is_empty() {
            return Err(Error::corrupt("encryption flag and key slots disagree"));
        }
        Ok(Self { version, flags, archive_id, slots })
    }
}

// ---------------------------------------------------------------------------
// Records

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RecordType {
    Data = 1,
    Catalog = 2,
    Index = 3,
}

impl RecordType {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(RecordType::Data),
            2 => Ok(RecordType::Catalog),
            3 => Ok(RecordType::Index),
            _ => Err(Error::corrupt(format!("unknown record type {v}"))),
        }
    }
}

const RFLAG_ENCRYPTED: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    pub rtype: RecordType,
    pub encrypted: bool,
    pub seq: u64,
    pub payload_len: u64,
    pub hash: [u8; 32],
}

impl RecordHeader {
    pub fn total_len(&self) -> u64 {
        RECORD_HEADER_LEN as u64 + self.payload_len
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < RECORD_HEADER_LEN || b[..8] != RECORD_MAGIC {
            return Err(Error::corrupt("record magic not found"));
        }
        let rtype = RecordType::from_u8(b[8])?;
        let flags = b[9];
        if flags & !RFLAG_ENCRYPTED != 0 || b[10..16].iter().any(|&x| x != 0) {
            return Err(Error::corrupt("record header has unknown flags"));
        }
        let seq = u64::from_le_bytes(b[16..24].try_into().unwrap());
        let payload_len = u64::from_le_bytes(b[24..32].try_into().unwrap());
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&b[32..64]);
        Ok(Self { rtype, encrypted: flags & RFLAG_ENCRYPTED != 0, seq, payload_len, hash })
    }
}

fn record_hash(head32: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = crate::blake3::Hasher::new();
    h.update(head32);
    if payload.len() >= 1 << 20 {
        h.update_parallel(payload);
    } else {
        h.update(payload);
    }
    *h.finalize().as_bytes()
}

fn record_aad(archive_id: &[u8; 16], head32: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(48);
    a.extend_from_slice(archive_id);
    a.extend_from_slice(head32);
    a
}

/// Build a data record around `data`, the compressed block, in its own
/// buffer: the record header and the data body's fields are put in front of
/// it, so the record never exists twice in memory (growing a large buffer
/// is usually a remap, not a copy).
pub fn build_data_record(
    seq: u64,
    body: &DataBody,
    mut data: Vec<u8>,
    keys: &Keys,
    archive_id: &[u8; 16],
) -> Result<Vec<u8>> {
    let enc = keys.encrypted();
    let fields = body.encode_fields();
    let payload_len = fields.len() + data.len() + if enc { NONCE_LEN + TAG_LEN } else { 0 };
    let mut prefix = Vec::with_capacity(RECORD_HEADER_LEN + NONCE_LEN + fields.len());
    prefix.extend_from_slice(&RECORD_MAGIC);
    prefix.push(RecordType::Data as u8);
    prefix.push(if enc { RFLAG_ENCRYPTED } else { 0 });
    prefix.extend_from_slice(&[0u8; 6]);
    prefix.extend_from_slice(&seq.to_le_bytes());
    prefix.extend_from_slice(&(payload_len as u64).to_le_bytes());
    prefix.extend_from_slice(&[0u8; 32]);
    if enc {
        prefix.extend_from_slice(&[0u8; NONCE_LEN]);
    }
    let start = prefix.len();
    prefix.extend_from_slice(&fields);
    let total = prefix.len() + data.len() + if enc { TAG_LEN } else { 0 };
    let mut buf = if data.capacity() <= total + total / 8 {
        // Close to the final size: grow in place.
        data.reserve_exact(total - data.len());
        data.splice(0..0, prefix);
        data
    } else {
        // The compressor reserved much more than it used: an exact copy keeps
        // records waiting to be written small.
        let mut b = Vec::with_capacity(total);
        b.extend_from_slice(&prefix);
        b.extend_from_slice(&data);
        b
    };
    if enc {
        let aad = record_aad(archive_id, &buf[..32]);
        keys.seal_in_place(&mut buf, start, &aad)?;
    }
    debug_assert_eq!(buf.len(), RECORD_HEADER_LEN + payload_len);
    let h = record_hash(&buf[..32], &buf[RECORD_HEADER_LEN..]);
    buf[32..64].copy_from_slice(&h);
    Ok(buf)
}

/// Build a complete record (header + payload) from a plaintext body.
pub fn build_record(rtype: RecordType, seq: u64, body: &[u8], keys: &Keys, archive_id: &[u8; 16]) -> Result<Vec<u8>> {
    let enc = keys.encrypted();
    let payload_len = body.len() + if enc { NONCE_LEN + TAG_LEN } else { 0 };
    let mut buf = Vec::with_capacity(RECORD_HEADER_LEN + payload_len);
    buf.extend_from_slice(&RECORD_MAGIC);
    buf.push(rtype as u8);
    buf.push(if enc { RFLAG_ENCRYPTED } else { 0 });
    buf.extend_from_slice(&[0u8; 6]);
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&(payload_len as u64).to_le_bytes());
    buf.extend_from_slice(&[0u8; 32]);
    if enc {
        let aad = record_aad(archive_id, &buf[..32]);
        buf.extend_from_slice(&[0u8; NONCE_LEN]);
        let start = buf.len();
        buf.extend_from_slice(body);
        keys.seal_in_place(&mut buf, start, &aad)?;
    } else {
        buf.extend_from_slice(body);
    }
    debug_assert_eq!(buf.len(), RECORD_HEADER_LEN + payload_len);
    let h = record_hash(&buf[..32], &buf[RECORD_HEADER_LEN..]);
    buf[32..64].copy_from_slice(&h);
    Ok(buf)
}

/// Check a record's hash without needing any key.
pub fn check_record(head: &[u8], payload: &[u8]) -> Result<RecordHeader> {
    let rh = RecordHeader::parse(head)?;
    if rh.payload_len != payload.len() as u64 {
        return Err(Error::corrupt("record length mismatch"));
    }
    if record_hash(&head[..32], payload) != rh.hash {
        return Err(Error::corrupt(format!("record {} checksum mismatch", rh.seq)));
    }
    Ok(rh)
}

/// Verify and (if needed) decrypt a record, returning its plaintext body.
pub fn open_record(head: &[u8], payload: &[u8], keys: &Keys, archive_id: &[u8; 16]) -> Result<(RecordHeader, Vec<u8>)> {
    open_record_owned(head, payload.to_vec(), keys, archive_id)
}

/// [`open_record`] on a payload the caller hands over: it is checked and
/// decrypted in place and returned as the body, so no second copy of the
/// record's size is made.
pub fn open_record_owned(
    head: &[u8],
    mut payload: Vec<u8>,
    keys: &Keys,
    archive_id: &[u8; 16],
) -> Result<(RecordHeader, Vec<u8>)> {
    let rh = check_record(head, &payload)?;
    if rh.encrypted != keys.encrypted() {
        return Err(if rh.encrypted {
            Error::KeyRequired
        } else {
            Error::corrupt("unencrypted record in encrypted archive")
        });
    }
    if rh.encrypted {
        let aad = record_aad(archive_id, &head[..32]);
        keys.open_in_place(&mut payload, &aad, &format!("record {}", rh.seq))?;
    }
    Ok((rh, payload))
}

// ---------------------------------------------------------------------------
// Data block body

pub type ChunkId = [u8; 32];

#[derive(Debug, Clone)]
pub struct DataBody {
    pub codec: Codec,
    pub filter: Filter,
    pub raw_len: u64,
    pub chunks: Vec<(ChunkId, u32)>,
    pub data: Vec<u8>,
}

impl DataBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_fields();
        out.extend_from_slice(&self.data);
        out
    }

    /// Everything of the body that comes before the compressed data.
    fn encode_fields(&self) -> Vec<u8> {
        let mut w = ByteWriter::with_capacity(24 + self.chunks.len() * 36);
        let (cid, cparam) = self.codec.id();
        let (fid, fparam) = self.filter.id();
        w.u8(1);
        w.u8(cid);
        w.u8(fid);
        w.u8(fparam);
        w.u32(cparam);
        w.u64(self.raw_len);
        w.u32(self.chunks.len() as u32);
        for (id, len) in &self.chunks {
            w.raw(id);
            w.u32(*len);
        }
        w.into_inner()
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        Self::decode_owned(body.to_vec())
    }

    /// [`Self::decode`], keeping the compressed data in `body`'s own buffer
    /// (the fields before it are moved out of the way, nothing is copied to
    /// a new buffer).
    pub fn decode_owned(mut body: Vec<u8>) -> Result<Self> {
        let mut r = ByteReader::new(&body);
        if r.u8()? != 1 {
            return Err(Error::corrupt("unknown data block version"));
        }
        let cid = r.u8()?;
        let fid = r.u8()?;
        let fparam = r.u8()?;
        let cparam = r.u32()?;
        let codec = Codec::from_id(cid, cparam)?;
        let filter = Filter::from_id(fid, fparam).ok_or_else(|| Error::corrupt(format!("unknown filter {fid}")))?;
        let raw_len = r.u64()?;
        if raw_len > MAX_BLOCK_RAW as u64 {
            return Err(Error::corrupt("data block too large"));
        }
        let n = r.u32()? as usize;
        if n > r.remaining() / 36 {
            return Err(Error::corrupt("chunk table truncated"));
        }
        let mut chunks = Vec::with_capacity(n);
        let mut sum = 0u64;
        for _ in 0..n {
            let id: ChunkId = r.array()?;
            let len = r.u32()?;
            sum += u64::from(len);
            chunks.push((id, len));
        }
        if sum != raw_len {
            return Err(Error::corrupt("chunk table does not add up to block size"));
        }
        let start = body.len() - r.remaining();
        body.drain(..start);
        Ok(Self { codec, filter, raw_len, chunks, data: body })
    }
}

// ---------------------------------------------------------------------------
// Catalog / index body: a compressed blob

pub fn encode_meta(raw: &[u8]) -> Result<Vec<u8>> {
    let mut w = ByteWriter::new();
    w.u8(1);
    let comp = crate::zstd::compress(raw, &crate::zstd::Params::level(9));
    if comp.len() < raw.len() {
        w.u8(1);
        w.u64(raw.len() as u64);
        w.raw(&comp);
    } else {
        w.u8(0);
        w.u64(raw.len() as u64);
        w.raw(raw);
    }
    Ok(w.into_inner())
}

pub fn decode_meta(body: &[u8]) -> Result<Vec<u8>> {
    let mut r = ByteReader::new(body);
    if r.u8()? != 1 {
        return Err(Error::corrupt("unknown metadata version"));
    }
    let codec = r.u8()?;
    let raw_len = r.u64()?;
    if raw_len > MAX_META_RAW {
        return Err(Error::corrupt("metadata too large"));
    }
    let data = r.rest();
    // Decompression-bomb guard: real catalogs and indexes compress far less
    // than 1000:1, so a larger declared size means a hostile archive.
    if codec == 1 && raw_len > 1024 * 1024 && raw_len / 1000 > data.len() as u64 {
        return Err(Error::corrupt("metadata expansion ratio is implausible"));
    }
    let out = match codec {
        0 => data.to_vec(),
        1 => crate::zstd::decompress(data, raw_len as usize)?,
        c => return Err(Error::corrupt(format!("unknown metadata codec {c}"))),
    };
    if out.len() as u64 != raw_len {
        return Err(Error::corrupt("metadata length mismatch"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Trailer

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Trailer {
    pub archive_id: [u8; 16],
    pub index_offset: u64,
    pub index_len: u64,
    pub header_copy_offset: u64,
    /// Bytes `0..protected_len` are covered by the recovery data. For a
    /// trailer without recovery this is the offset just past the trailer.
    pub protected_len: u64,
    pub recovery_offset: u64,
    pub recovery_len: u64,
    pub generation: u64,
}

impl Trailer {
    pub fn encode(&self) -> [u8; TRAILER_LEN] {
        let mut w = ByteWriter::with_capacity(TRAILER_LEN);
        w.raw(&TRAILER_MAGIC);
        w.u16(FORMAT_VERSION);
        w.zeros(6);
        w.raw(&self.archive_id);
        w.u64(self.index_offset);
        w.u64(self.index_len);
        w.u64(self.header_copy_offset);
        w.u64(self.protected_len);
        w.u64(self.recovery_offset);
        w.u64(self.recovery_len);
        w.u64(self.generation);
        w.zeros(8);
        let h = crate::blake3::hash(&w.buf);
        w.raw(h.as_bytes());
        let mut out = [0u8; TRAILER_LEN];
        out.copy_from_slice(&w.buf);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < TRAILER_LEN || b[..8] != TRAILER_MAGIC {
            return Err(Error::corrupt("trailer not found"));
        }
        let b = &b[..TRAILER_LEN];
        if crate::blake3::hash(&b[..96]).as_bytes() != &b[96..] {
            return Err(Error::corrupt("trailer checksum mismatch"));
        }
        let mut r = ByteReader::new(&b[8..96]);
        let _version = r.u16()?;
        r.take(6)?;
        Ok(Self {
            archive_id: r.array()?,
            index_offset: r.u64()?,
            index_len: r.u64()?,
            header_copy_offset: r.u64()?,
            protected_len: r.u64()?,
            recovery_offset: r.u64()?,
            recovery_len: r.u64()?,
            generation: r.u64()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_record_built_in_place_matches() {
        let body = DataBody {
            codec: Codec::Zstd { level: 3 },
            filter: Filter::Delta(4),
            raw_len: 10,
            chunks: vec![([7u8; 32], 4), ([9u8; 32], 6)],
            data: b"compressed".to_vec(),
        };
        let id = [3u8; 16];
        // Unencrypted: byte for byte the same as building from the encoded body.
        let plain = Keys::plain();
        let a = build_data_record(5, &body, body.data.clone(), &plain, &id).unwrap();
        assert_eq!(a, build_record(RecordType::Data, 5, &body.encode(), &plain, &id).unwrap());
        // Encrypted (random nonce): opens to the same body.
        let keys = Keys::from_data_key(&crate::crypto::DataKey::generate().unwrap());
        let r = build_data_record(5, &body, body.data.clone(), &keys, &id).unwrap();
        let (rh, got) = open_record(&r[..64], &r[64..], &keys, &id).unwrap();
        assert_eq!((rh.seq, rh.rtype), (5, RecordType::Data));
        assert_eq!(got, body.encode());
        assert_eq!(DataBody::decode_owned(got).unwrap().data, body.data);
    }
    use crate::crypto::{DataKey, KdfParams};

    #[test]
    fn header_roundtrip() {
        let h = Header { version: FORMAT_VERSION, flags: 0, archive_id: [5; 16], slots: vec![] };
        let b = h.encode();
        assert_eq!(Header::decode(&b).unwrap(), h);
        let mut bad = b.clone();
        bad[20] ^= 1;
        assert!(Header::decode(&bad).is_err());

        let dk = DataKey::generate().unwrap();
        let slot = KeySlot::new_password(&dk, b"pw", KdfParams { m_kib: 64, t: 1, p: 1 }, &[5; 16]).unwrap();
        let h = Header { version: FORMAT_VERSION, flags: FLAG_ENCRYPTED, archive_id: [5; 16], slots: vec![slot] };
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
    }

    #[test]
    fn record_roundtrip_plain_and_encrypted() {
        let id = [1u8; 16];
        for keys in [Keys::plain(), Keys::from_data_key(&DataKey::generate().unwrap())] {
            let rec = build_record(RecordType::Catalog, 42, b"hello body", &keys, &id).unwrap();
            let (rh, body) = open_record(&rec[..64], &rec[64..], &keys, &id).unwrap();
            assert_eq!(rh.seq, 42);
            assert_eq!(rh.rtype, RecordType::Catalog);
            assert_eq!(body, b"hello body");
            let mut bad = rec.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0x80;
            assert!(open_record(&bad[..64], &bad[64..], &keys, &id).is_err());
            if keys.encrypted() {
                // Same record presented as belonging to another archive fails.
                assert!(open_record(&rec[..64], &rec[64..], &keys, &[2u8; 16]).is_err());
                assert!(open_record(&rec[..64], &rec[64..], &Keys::plain(), &id).is_err());
            }
        }
    }

    #[test]
    fn trailer_roundtrip() {
        let t = Trailer {
            archive_id: [7; 16],
            index_offset: 1,
            index_len: 2,
            header_copy_offset: 3,
            protected_len: 4,
            recovery_offset: 5,
            recovery_len: 6,
            generation: 7,
        };
        let b = t.encode();
        assert_eq!(Trailer::decode(&b).unwrap(), t);
        let mut bad = b;
        bad[40] ^= 1;
        assert!(Trailer::decode(&bad).is_err());
    }

    #[test]
    fn meta_roundtrip() {
        for raw in [vec![], vec![1u8; 100_000], (0..=255u8).collect::<Vec<_>>()] {
            assert_eq!(decode_meta(&encode_meta(&raw).unwrap()).unwrap(), raw);
        }
        let mut lie = encode_meta(&[3u8; 1000]).unwrap();
        lie[2..10].copy_from_slice(&5000u64.to_le_bytes());
        assert!(decode_meta(&lie).is_err());
    }

    #[test]
    fn data_body_roundtrip() {
        let b = DataBody {
            codec: Codec::Zstd { level: 3 },
            filter: Filter::X86,
            raw_len: 30,
            chunks: vec![([1; 32], 10), ([2; 32], 20)],
            data: b"compressed".to_vec(),
        };
        let d = DataBody::decode(&b.encode()).unwrap();
        assert_eq!(d.chunks, b.chunks);
        assert_eq!(d.data, b.data);
        assert_eq!(d.codec, b.codec);
        let mut bad = b.clone();
        bad.raw_len = 31;
        assert!(DataBody::decode(&bad.encode()).is_err());
    }
}
