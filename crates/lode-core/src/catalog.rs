//! File metadata (catalog) and the archive index.
//!
//! Catalog records hold file entries and are written *during* archiving, so a
//! damaged or truncated archive can still be salvaged by scanning. The index,
//! written at the end, lists every record's location plus a copy of every data
//! block's chunk table, so the archive can be opened (and appended to with
//! deduplication) without reading the data blocks.

use crate::bytes::{ByteReader, ByteWriter};
use crate::error::{Error, Result};
use crate::format::{ChunkId, RecordType};

/// File type of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    /// Hard link to an earlier entry (`link_target` is its path).
    Hardlink,
    CharDevice,
    BlockDevice,
    Fifo,
    /// Marks a path as deleted in a later generation.
    Whiteout,
}

impl Kind {
    fn to_u8(self) -> u8 {
        match self {
            Kind::File => 0,
            Kind::Dir => 1,
            Kind::Symlink => 2,
            Kind::Hardlink => 3,
            Kind::CharDevice => 4,
            Kind::BlockDevice => 5,
            Kind::Fifo => 6,
            Kind::Whiteout => 7,
        }
    }

    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Kind::File,
            1 => Kind::Dir,
            2 => Kind::Symlink,
            3 => Kind::Hardlink,
            4 => Kind::CharDevice,
            5 => Kind::BlockDevice,
            6 => Kind::Fifo,
            7 => Kind::Whiteout,
            _ => return Err(Error::corrupt(format!("unknown entry kind {v}"))),
        })
    }

    pub fn ls_char(self) -> char {
        match self {
            Kind::File | Kind::Hardlink => '-',
            Kind::Dir => 'd',
            Kind::Symlink => 'l',
            Kind::CharDevice => 'c',
            Kind::BlockDevice => 'b',
            Kind::Fifo => 'p',
            Kind::Whiteout => 'w',
        }
    }
}

/// Seconds + nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, PartialOrd, Ord)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

/// Reference to a chunk: the data record holding it and its position there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkRef {
    pub block: u64,
    pub idx: u32,
    pub len: u32,
}

/// One extent of a file's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    Chunk(ChunkRef),
    /// A hole of this many bytes (reads as zeros, restored sparse).
    Hole(u64),
}

impl Segment {
    pub fn len(&self) -> u64 {
        match self {
            Segment::Chunk(c) => u64::from(c.len),
            Segment::Hole(n) => *n,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A file, directory, link or special file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    /// Relative path, `/`-separated, raw bytes (Linux paths need not be UTF-8).
    pub path: Vec<u8>,
    pub kind: Option<Kind>,
    /// Permission bits including setuid/setgid/sticky (`& 0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub user: Vec<u8>,
    pub group: Vec<u8>,
    pub mtime: Timestamp,
    pub atime: Timestamp,
    pub ctime: Timestamp,
    /// Source device and inode (used to skip unchanged files on append).
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub segments: Vec<Segment>,
    /// Symlink target, or hard-link target path.
    pub link_target: Vec<u8>,
    pub rdev: u64,
    /// Extended attributes, including POSIX ACLs (`system.posix_acl_*`),
    /// SELinux labels (`security.selinux`) and file capabilities.
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Entry {
    pub fn kind(&self) -> Kind {
        self.kind.unwrap_or(Kind::File)
    }

    pub fn path_lossy(&self) -> String {
        String::from_utf8_lossy(&self.path).into_owned()
    }

    pub fn encode(&self, w: &mut ByteWriter) {
        let kind = self.kind();
        w.u8(kind.to_u8());
        w.bytes(&self.path);
        w.varint(u64::from(self.mode));
        w.varint(u64::from(self.uid));
        w.varint(u64::from(self.gid));
        w.bytes(&self.user);
        w.bytes(&self.group);
        for t in [self.mtime, self.atime, self.ctime] {
            w.svarint(t.sec);
            w.varint(u64::from(t.nsec));
        }
        w.varint(self.dev);
        w.varint(self.ino);
        match kind {
            Kind::File => {
                w.varint(self.size);
                w.varint(self.segments.len() as u64);
                for s in &self.segments {
                    match s {
                        Segment::Chunk(c) => {
                            w.u8(0);
                            w.varint(c.block);
                            w.varint(u64::from(c.idx));
                            w.varint(u64::from(c.len));
                        }
                        Segment::Hole(n) => {
                            w.u8(1);
                            w.varint(*n);
                        }
                    }
                }
            }
            Kind::Symlink | Kind::Hardlink => w.bytes(&self.link_target),
            Kind::CharDevice | Kind::BlockDevice => w.varint(self.rdev),
            Kind::Dir | Kind::Fifo | Kind::Whiteout => {}
        }
        w.varint(self.xattrs.len() as u64);
        for (k, v) in &self.xattrs {
            w.bytes(k);
            w.bytes(v);
        }
    }

    pub fn decode(r: &mut ByteReader<'_>) -> Result<Self> {
        let kind = Kind::from_u8(r.u8()?)?;
        let mut e = Entry {
            kind: Some(kind),
            path: r.bytes()?.to_vec(),
            mode: r.varint_usize(0o7777)? as u32,
            uid: r.varint_usize(u32::MAX as usize)? as u32,
            gid: r.varint_usize(u32::MAX as usize)? as u32,
            user: r.bytes()?.to_vec(),
            group: r.bytes()?.to_vec(),
            ..Default::default()
        };
        let mut ts = [Timestamp::default(); 3];
        for t in &mut ts {
            t.sec = r.svarint()?;
            t.nsec = r.varint_usize(999_999_999)? as u32;
        }
        [e.mtime, e.atime, e.ctime] = ts;
        e.dev = r.varint()?;
        e.ino = r.varint()?;
        match kind {
            Kind::File => {
                e.size = r.varint()?;
                let n = r.count(2)?;
                let mut total: u64 = 0;
                e.segments.reserve(n);
                for _ in 0..n {
                    let s = match r.u8()? {
                        0 => Segment::Chunk(ChunkRef {
                            block: r.varint()?,
                            idx: r.varint_usize(u32::MAX as usize)? as u32,
                            len: r.varint_usize(u32::MAX as usize)? as u32,
                        }),
                        1 => Segment::Hole(r.varint()?),
                        t => return Err(Error::corrupt(format!("unknown segment type {t}"))),
                    };
                    total = total.checked_add(s.len()).ok_or_else(|| Error::corrupt("file size overflow"))?;
                    e.segments.push(s);
                }
                if total != e.size {
                    return Err(Error::corrupt(format!(
                        "{}: segments add up to {total}, size is {}",
                        e.path_lossy(),
                        e.size
                    )));
                }
            }
            Kind::Symlink | Kind::Hardlink => e.link_target = r.bytes()?.to_vec(),
            Kind::CharDevice | Kind::BlockDevice => e.rdev = r.varint()?,
            Kind::Dir | Kind::Fifo | Kind::Whiteout => {}
        }
        let n = r.count(2)?;
        e.xattrs.reserve(n);
        for _ in 0..n {
            let k = r.bytes()?.to_vec();
            let v = r.bytes()?.to_vec();
            e.xattrs.push((k, v));
        }
        Ok(e)
    }
}

/// Encode a catalog record body (before compression).
pub fn encode_catalog(generation: u64, entries: &[Entry]) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.u8(1);
    w.varint(generation);
    w.varint(entries.len() as u64);
    for e in entries {
        e.encode(&mut w);
    }
    w.into_inner()
}

pub fn decode_catalog(raw: &[u8]) -> Result<(u64, Vec<Entry>)> {
    let mut r = ByteReader::new(raw);
    if r.u8()? != 1 {
        return Err(Error::corrupt("unknown catalog version"));
    }
    let generation = r.varint()?;
    let n = r.count(8)?;
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        entries.push(Entry::decode(&mut r)?);
    }
    r.expect_end()?;
    Ok((generation, entries))
}

// ---------------------------------------------------------------------------
// Index

/// One archiving session (create or append).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Generation {
    pub number: u64,
    /// When set, this generation is a full snapshot that replaces the view of
    /// all earlier generations (backup mode). Otherwise it adds to them.
    pub replace: bool,
    pub created: i64,
    pub label: String,
    pub catalogs: Vec<u64>,
}

/// Location and summary of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordInfo {
    pub rtype: RecordType,
    pub seq: u64,
    pub offset: u64,
    pub len: u64,
    pub hash: [u8; 32],
    /// Data records only.
    pub data: Option<DataInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataInfo {
    pub raw_len: u64,
    pub codec: u8,
    pub filter: u8,
    pub chunks: Vec<(ChunkId, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    pub generations: Vec<Generation>,
    pub records: Vec<RecordInfo>,
    pub next_seq: u64,
}

impl Index {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = ByteWriter::new();
        w.u8(1);
        w.varint(self.next_seq);
        w.varint(self.generations.len() as u64);
        for g in &self.generations {
            w.varint(g.number);
            w.u8(u8::from(g.replace));
            w.svarint(g.created);
            w.bytes(g.label.as_bytes());
            w.varint(g.catalogs.len() as u64);
            for &c in &g.catalogs {
                w.varint(c);
            }
        }
        w.varint(self.records.len() as u64);
        for r in &self.records {
            w.u8(r.rtype as u8);
            w.varint(r.seq);
            w.varint(r.offset);
            w.varint(r.len);
            w.raw(&r.hash);
            if r.rtype == RecordType::Data {
                let d = r.data.clone().unwrap_or_default();
                w.varint(d.raw_len);
                w.u8(d.codec);
                w.u8(d.filter);
                w.varint(d.chunks.len() as u64);
                for (id, len) in &d.chunks {
                    w.raw(id);
                    w.varint(u64::from(*len));
                }
            }
        }
        w.into_inner()
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(raw);
        if r.u8()? != 1 {
            return Err(Error::corrupt("unknown index version"));
        }
        let next_seq = r.varint()?;
        let ng = r.count(5)?;
        let mut generations = Vec::with_capacity(ng);
        for _ in 0..ng {
            let number = r.varint()?;
            let replace = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::corrupt("bad generation flags")),
            };
            let created = r.svarint()?;
            let label = String::from_utf8_lossy(r.bytes()?).into_owned();
            let nc = r.count(1)?;
            let mut catalogs = Vec::with_capacity(nc);
            for _ in 0..nc {
                catalogs.push(r.varint()?);
            }
            generations.push(Generation { number, replace, created, label, catalogs });
        }
        let nr = r.count(36)?;
        let mut records = Vec::with_capacity(nr);
        for _ in 0..nr {
            let rtype = match r.u8()? {
                1 => RecordType::Data,
                2 => RecordType::Catalog,
                3 => RecordType::Index,
                t => return Err(Error::corrupt(format!("bad record type {t} in index"))),
            };
            let seq = r.varint()?;
            let offset = r.varint()?;
            let len = r.varint()?;
            let hash = r.array()?;
            let data = if rtype == RecordType::Data {
                let raw_len = r.varint()?;
                let codec = r.u8()?;
                let filter = r.u8()?;
                let nch = r.count(33)?;
                let mut chunks = Vec::with_capacity(nch);
                for _ in 0..nch {
                    let id = r.array()?;
                    let l = r.varint_usize(u32::MAX as usize)? as u32;
                    chunks.push((id, l));
                }
                Some(DataInfo { raw_len, codec, filter, chunks })
            } else {
                None
            };
            records.push(RecordInfo { rtype, seq, offset, len, hash, data });
        }
        r.expect_end()?;
        Ok(Self { generations, records, next_seq })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<Entry> {
        vec![
            Entry {
                path: b"dir".to_vec(),
                kind: Some(Kind::Dir),
                mode: 0o755,
                mtime: Timestamp { sec: -5, nsec: 999_999_999 },
                ..Default::default()
            },
            Entry {
                path: b"dir/f\xffile".to_vec(),
                kind: Some(Kind::File),
                mode: 0o4755,
                uid: 1000,
                gid: 1000,
                user: b"me".to_vec(),
                size: 30,
                segments: vec![Segment::Chunk(ChunkRef { block: 3, idx: 1, len: 10 }), Segment::Hole(20)],
                xattrs: vec![(b"user.x".to_vec(), vec![0, 1, 2])],
                ..Default::default()
            },
            Entry {
                path: b"l".to_vec(),
                kind: Some(Kind::Symlink),
                link_target: b"../x".to_vec(),
                ..Default::default()
            },
            Entry { path: b"dev".to_vec(), kind: Some(Kind::CharDevice), rdev: 0x0103, ..Default::default() },
        ]
    }

    #[test]
    fn catalog_roundtrip() {
        let e = sample_entries();
        let raw = encode_catalog(4, &e);
        let (g, d) = decode_catalog(&raw).unwrap();
        assert_eq!(g, 4);
        assert_eq!(d, e);
    }

    #[test]
    fn catalog_rejects_inconsistent_sizes() {
        let mut e = sample_entries();
        e[1].size = 31;
        assert!(decode_catalog(&encode_catalog(1, &e)).is_err());
    }

    #[test]
    fn catalog_fuzz_no_panic() {
        let raw = encode_catalog(4, &sample_entries());
        for i in 0..raw.len() {
            for bit in [1u8, 0x80] {
                let mut m = raw.clone();
                m[i] ^= bit;
                let _ = decode_catalog(&m);
            }
            let _ = decode_catalog(&raw[..i]);
        }
    }

    #[test]
    fn index_roundtrip() {
        let idx = Index {
            generations: vec![Generation {
                number: 1,
                replace: true,
                created: 1_700_000_000,
                label: "nightly".into(),
                catalogs: vec![2, 5],
            }],
            records: vec![
                RecordInfo {
                    rtype: RecordType::Data,
                    seq: 0,
                    offset: 100,
                    len: 200,
                    hash: [1; 32],
                    data: Some(DataInfo {
                        raw_len: 30,
                        codec: 1,
                        filter: 0,
                        chunks: vec![([2; 32], 10), ([3; 32], 20)],
                    }),
                },
                RecordInfo { rtype: RecordType::Catalog, seq: 2, offset: 300, len: 50, hash: [4; 32], data: None },
            ],
            next_seq: 6,
        };
        assert_eq!(Index::decode(&idx.encode()).unwrap(), idx);
        let raw = idx.encode();
        for i in 0..raw.len() {
            let _ = Index::decode(&raw[..i]);
        }
    }
}
