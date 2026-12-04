//! Opening and reading archives.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::catalog::{decode_catalog, ChunkRef, Entry, Index, Kind, RecordInfo, Segment};
use crate::codec::decode_block_owned;
use crate::crypto::{unlock, Credential, DataKey, Keys};
use crate::error::{Error, IoContext, Result};
use crate::format::{
    decode_meta, open_record, open_record_owned, DataBody, Header, RecordHeader, RecordType, Trailer, MAX_HEADER_LEN,
    RECORD_HEADER_LEN, TRAILER_LEN, TRAILER_MAGIC,
};

/// A decoded data block.
#[derive(Debug)]
pub struct Block {
    pub raw: Vec<u8>,
    offsets: Vec<usize>,
}

impl Block {
    pub fn chunk(&self, idx: u32, len: u32) -> Result<&[u8]> {
        let i = idx as usize;
        if i + 1 >= self.offsets.len() {
            return Err(Error::corrupt(format!("chunk index {idx} out of range")));
        }
        let (a, b) = (self.offsets[i], self.offsets[i + 1]);
        if b - a != len as usize {
            return Err(Error::corrupt("chunk length mismatch"));
        }
        Ok(&self.raw[a..b])
    }
}

/// Decoded blocks kept per open archive for reads of single files (preview,
/// `cat`, the mounted view): four default-size blocks. Extraction and
/// verification manage their own blocks and do not fill it.
const BLOCK_CACHE_BYTES: usize = 64 << 20;

struct BlockCache {
    map: HashMap<u64, Arc<Block>>,
    order: VecDeque<u64>,
    bytes: usize,
    cap: usize,
}

impl BlockCache {
    fn get(&mut self, seq: u64) -> Option<Arc<Block>> {
        let b = self.map.get(&seq).cloned()?;
        if let Some(pos) = self.order.iter().position(|&s| s == seq) {
            self.order.remove(pos);
        }
        self.order.push_back(seq);
        Some(b)
    }

    fn put(&mut self, seq: u64, b: Arc<Block>) {
        if self.map.contains_key(&seq) {
            return;
        }
        self.bytes += b.raw.len();
        self.map.insert(seq, b);
        self.order.push_back(seq);
        while self.bytes > self.cap && self.order.len() > 1 {
            if let Some(old) = self.order.pop_front() {
                if let Some(b) = self.map.remove(&old) {
                    self.bytes -= b.raw.len();
                }
            }
        }
    }
}

/// An open archive.
pub struct Archive {
    file: File,
    path: PathBuf,
    len: u64,
    header: Header,
    keys: Keys,
    /// The data key of an encrypted archive (wiped on drop), so a program can
    /// reopen or rewrite the archive without asking for the password again.
    data_key: Option<DataKey>,
    trailer: Trailer,
    index: Index,
    by_seq: HashMap<u64, usize>,
    cache: Mutex<BlockCache>,
    root_hash: [u8; 32],
    /// Problems noticed while opening (e.g. a damaged header copy was used).
    pub notes: Vec<String>,
}

pub(crate) fn read_at(file: &File, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    file.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}

fn read_header_at(file: &File, offset: u64, file_len: u64) -> Result<Header> {
    if offset >= file_len {
        return Err(Error::corrupt("header offset beyond end of file"));
    }
    let n = (file_len - offset).min(MAX_HEADER_LEN as u64) as usize;
    let buf = read_at(file, offset, n)?;
    let len = Header::peek_len(&buf)?;
    Header::decode(&buf[..len.min(buf.len())])
}

/// Read the first bytes of a file and report whether it is a Lode archive and
/// whether it is encrypted, without needing a key.
pub fn probe(path: &Path) -> Result<Header> {
    let file = File::open(path).at(path)?;
    let len = file.metadata()?.len();
    match read_header_at(&file, 0, len) {
        Ok(h) => Ok(h),
        Err(Error::NotAnArchive) => {
            // No Lode magic at the start: either another kind of file, or an
            // archive whose first bytes were damaged. Only the last bytes are
            // read to tell (a full search would read all of a large ISO or
            // zip): an intact final trailer names the header copy.
            match final_trailer(&file, len) {
                Some(t) => read_header_at(&file, t.header_copy_offset, len).map_err(|_| Error::NotAnArchive),
                None => Err(Error::NotAnArchive),
            }
        }
        Err(e) => {
            // Damaged primary header: try the copy referenced by the trailer.
            let t = find_trailer(&file, len, None).map_err(|_| e)?;
            read_header_at(&file, t.header_copy_offset, len)
        }
    }
}

/// The trailer in the last bytes of the file, if it is intact.
fn final_trailer(file: &File, len: u64) -> Option<Trailer> {
    let at = len.checked_sub(TRAILER_LEN as u64)?;
    let t = Trailer::decode(&read_at(file, at, TRAILER_LEN).ok()?).ok()?;
    (trailer_plausible(&t, len) && index_record_ok(file, &t)).then_some(t)
}

fn trailer_plausible(t: &Trailer, file_len: u64) -> bool {
    t.index_len >= RECORD_HEADER_LEN as u64
        && t.index_offset.checked_add(t.index_len).is_some_and(|e| e <= file_len)
        && t.protected_len <= file_len
        && t.header_copy_offset < file_len
}

/// Find the most recent valid trailer: normally the last 128 bytes; if those
/// are damaged, scan backwards (this also finds the previous version's
/// trailer after an interrupted append).
pub(crate) fn find_trailer(file: &File, len: u64, archive_id: Option<[u8; 16]>) -> Result<Trailer> {
    let accept = |t: &Trailer| trailer_plausible(t, len) && archive_id.is_none_or(|id| id == t.archive_id);
    if len >= TRAILER_LEN as u64 {
        let b = read_at(file, len - TRAILER_LEN as u64, TRAILER_LEN)?;
        if let Ok(t) = Trailer::decode(&b) {
            if accept(&t) {
                return Ok(t);
            }
        }
    }
    const WIN: u64 = 1 << 20;
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(WIN);
        let read_end = (end + TRAILER_LEN as u64).min(len);
        let buf = read_at(file, start, (read_end - start) as usize)?;
        let limit = (end - start) as usize;
        let mut i = limit;
        while i > 0 {
            i -= 1;
            if buf[i] == TRAILER_MAGIC[0] && buf[i..].starts_with(&TRAILER_MAGIC) && i + TRAILER_LEN <= buf.len() {
                if let Ok(t) = Trailer::decode(&buf[i..i + TRAILER_LEN]) {
                    if accept(&t) && index_record_ok(file, &t) {
                        return Ok(t);
                    }
                }
            }
        }
        end = start;
    }
    Err(Error::corrupt("no valid trailer found (try `lode repair` or `lode salvage`)"))
}

/// The root hash of an archive (the hash of its index record) without its
/// key: it is the record's hash, checked against the record's contents.
pub fn root_hash(path: &Path) -> Result<[u8; 32]> {
    let file = File::open(path).at(path)?;
    let len = file.metadata()?.len();
    let t = find_trailer(&file, len, None)?;
    let buf = read_at(&file, t.index_offset, t.index_len as usize)?;
    if buf.len() < RECORD_HEADER_LEN {
        return Err(Error::corrupt("index record too short"));
    }
    let h = crate::format::check_record(&buf[..RECORD_HEADER_LEN], &buf[RECORD_HEADER_LEN..])?;
    if h.rtype != RecordType::Index {
        return Err(Error::corrupt("trailer does not point at an index"));
    }
    Ok(h.hash)
}

/// The trailer that ends the protected region of an archive file (recovery
/// fields cleared), for adding or replacing recovery data.
pub fn latest_trailer(file: &File) -> Result<Trailer> {
    let len = file.metadata()?.len();
    let mut t = find_trailer(file, len, None)?;
    t.recovery_offset = 0;
    t.recovery_len = 0;
    Ok(t)
}

fn index_record_ok(file: &File, t: &Trailer) -> bool {
    let Ok(buf) = read_at(file, t.index_offset, t.index_len as usize) else {
        return false;
    };
    crate::format::check_record(&buf[..RECORD_HEADER_LEN], &buf[RECORD_HEADER_LEN..]).is_ok()
}

impl Archive {
    /// Open an archive. Encrypted archives need a matching credential.
    pub fn open(path: &Path, creds: &[Credential]) -> Result<Self> {
        let file = File::open(path).at(path)?;
        let len = file.metadata()?.len();
        let mut notes = Vec::new();
        let primary = read_header_at(&file, 0, len);
        if let Err(Error::NotAnArchive) = primary {
            // Only give up if there is not even a trailer to recover from.
            if find_trailer(&file, len, None).is_err() {
                return Err(Error::NotAnArchive);
            }
        }
        let trailer = find_trailer(&file, len, primary.as_ref().ok().map(|h| h.archive_id))?;
        let header = match primary {
            Ok(h) => h,
            Err(e) => {
                notes.push(format!("primary header unusable ({e}); using header copy"));
                let h = read_header_at(&file, trailer.header_copy_offset, len)?;
                if h.archive_id != trailer.archive_id {
                    return Err(Error::corrupt("header copy belongs to another archive"));
                }
                h
            }
        };
        let expected_len = if trailer.recovery_len > 0 {
            trailer.recovery_offset + trailer.recovery_len + TRAILER_LEN as u64
        } else {
            trailer.protected_len
        };
        if expected_len != len {
            notes.push("archive end is damaged or was interrupted; opened the last complete version".into());
        }
        let data_key = if header.encrypted() { Some(unlock(&header.slots, creds, &header.archive_id)?) } else { None };
        let keys = data_key.as_ref().map_or_else(Keys::plain, Keys::from_data_key);
        let idx_buf = read_at(&file, trailer.index_offset, trailer.index_len as usize)?;
        let (rh, body) =
            open_record(&idx_buf[..RECORD_HEADER_LEN], &idx_buf[RECORD_HEADER_LEN..], &keys, &header.archive_id)?;
        if rh.rtype != RecordType::Index {
            return Err(Error::corrupt("trailer does not point at an index"));
        }
        let index = Index::decode(&decode_meta(&body)?)?;
        let root_hash = rh.hash;
        let mut by_seq = HashMap::with_capacity(index.records.len());
        for (i, r) in index.records.iter().enumerate() {
            if r.offset.checked_add(r.len).is_none_or(|e| e > trailer.index_offset) || r.len < RECORD_HEADER_LEN as u64
            {
                return Err(Error::corrupt(format!("record {} lies outside the archive", r.seq)));
            }
            if by_seq.insert(r.seq, i).is_some() {
                return Err(Error::corrupt(format!("duplicate record {}", r.seq)));
            }
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
            len,
            header,
            keys,
            data_key,
            trailer,
            index,
            by_seq,
            cache: Mutex::new(BlockCache {
                map: HashMap::new(),
                order: VecDeque::new(),
                bytes: 0,
                cap: BLOCK_CACHE_BYTES,
            }),
            root_hash,
            notes,
        })
    }

    /// Build an archive object from salvaged parts (no trailer needed).
    pub(crate) fn from_parts(
        file: File,
        path: &Path,
        len: u64,
        header: Header,
        keys: Keys,
        index: Index,
    ) -> Result<Self> {
        let mut by_seq = HashMap::with_capacity(index.records.len());
        for (i, r) in index.records.iter().enumerate() {
            by_seq.insert(r.seq, i);
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
            len,
            trailer: Trailer { archive_id: header.archive_id, ..Default::default() },
            header,
            keys,
            data_key: None,
            index,
            by_seq,
            cache: Mutex::new(BlockCache {
                map: HashMap::new(),
                order: VecDeque::new(),
                bytes: 0,
                cap: BLOCK_CACHE_BYTES,
            }),
            root_hash: [0; 32],
            notes: Vec::new(),
        })
    }

    /// The data key of an encrypted archive.
    pub(crate) fn data_key(&self) -> Option<&DataKey> {
        self.data_key.as_ref()
    }

    /// Credentials that open this archive again: its data key if it is
    /// encrypted, none otherwise. For rewriting an open archive (prune,
    /// compact) without asking for the password again.
    pub fn credentials(&self) -> Vec<Credential> {
        self.data_key.iter().cloned().map(Credential::DataKey).collect()
    }

    /// Hash of the index record. The index lists every record's hash, so this
    /// single value commits to the entire archive content (a Merkle root):
    /// publish or sign it to let others check an archive is authentic.
    pub fn root_hash(&self) -> [u8; 32] {
        self.root_hash
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_len(&self) -> u64 {
        self.len
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn trailer(&self) -> &Trailer {
        &self.trailer
    }

    pub fn index(&self) -> &Index {
        &self.index
    }

    pub fn record(&self, seq: u64) -> Result<&RecordInfo> {
        self.by_seq
            .get(&seq)
            .map(|&i| &self.index.records[i])
            .ok_or_else(|| Error::corrupt(format!("reference to missing record {seq}")))
    }

    /// Read and authenticate a record listed in the index.
    pub fn read_record(&self, info: &RecordInfo) -> Result<(RecordHeader, Vec<u8>)> {
        // Header and payload are read separately, so the payload buffer is
        // checked, decrypted and returned without being copied.
        let len = info.len as usize;
        if len < RECORD_HEADER_LEN {
            return Err(Error::corrupt(format!("record {} is too short", info.seq)));
        }
        let head = read_at(&self.file, info.offset, RECORD_HEADER_LEN)?;
        let payload = read_at(&self.file, info.offset + RECORD_HEADER_LEN as u64, len - RECORD_HEADER_LEN)?;
        let (rh, body) = open_record_owned(&head, payload, &self.keys, &self.header.archive_id)?;
        if rh.seq != info.seq || rh.rtype != info.rtype || rh.hash != info.hash {
            return Err(Error::corrupt(format!("record {} does not match the index", info.seq)));
        }
        Ok((rh, body))
    }

    /// Entries of one catalog record.
    pub fn catalog(&self, seq: u64) -> Result<(u64, Vec<Entry>)> {
        let info = self.record(seq)?;
        if info.rtype != RecordType::Catalog {
            return Err(Error::corrupt(format!("record {seq} is not a catalog")));
        }
        let (_, body) = self.read_record(info)?;
        decode_catalog(&decode_meta(&body)?)
    }

    /// The archive contents as of `generation` (default: latest), in archive
    /// order. Later generations override earlier ones path by path; a
    /// snapshot generation starts from an empty view.
    pub fn view(&self, generation: Option<u64>) -> Result<Vec<Entry>> {
        let mut gens: Vec<_> = self.index.generations.iter().collect();
        gens.sort_by_key(|g| g.number);
        let upto = generation.unwrap_or(u64::MAX);
        if generation.is_some() && !gens.iter().any(|g| g.number == upto) {
            return Err(Error::NotFound(format!("generation {upto}")));
        }
        let gens: Vec<_> = gens.into_iter().filter(|g| g.number <= upto).collect();
        let start = gens.iter().rposition(|g| g.replace).unwrap_or(0);
        let mut slots: Vec<Option<Entry>> = Vec::new();
        let mut pos: HashMap<Vec<u8>, usize> = HashMap::new();
        for g in &gens[start..] {
            for &c in &g.catalogs {
                let (cgen, entries) = self.catalog(c)?;
                if cgen != g.number {
                    return Err(Error::corrupt("catalog generation mismatch"));
                }
                for e in entries {
                    if let Some(&p) = pos.get(&e.path) {
                        slots[p] = None;
                    }
                    if e.kind() == Kind::Whiteout {
                        pos.remove(&e.path);
                        continue;
                    }
                    pos.insert(e.path.clone(), slots.len());
                    slots.push(Some(e));
                }
            }
        }
        Ok(slots.into_iter().flatten().collect())
    }

    /// The largest decoded block size in the archive (for memory budgets).
    pub fn max_block_raw(&self) -> usize {
        self.index
            .records
            .iter()
            .filter_map(|r| r.data.as_ref().map(|d| d.raw_len as usize))
            .max()
            .unwrap_or(0)
            .min(crate::codec::MAX_BLOCK_RAW)
    }

    /// Decode a data block, verifying every chunk against its identifier.
    pub fn load_block(&self, seq: u64) -> Result<Block> {
        let info = self.record(seq)?;
        if info.rtype != RecordType::Data {
            return Err(Error::corrupt(format!("record {seq} is not a data block")));
        }
        let (_, body) = self.read_record(info)?;
        let db = DataBody::decode_owned(body)?;
        if let Some(d) = &info.data {
            if d.chunks != db.chunks {
                return Err(Error::corrupt(format!("block {seq}: chunk table differs from index")));
            }
        }
        let lens: Vec<u32> = db.chunks.iter().map(|c| c.1).collect();
        let raw = decode_block_owned(db.codec, db.filter, db.data, db.raw_len as usize, &lens)?;
        let mut offsets = Vec::with_capacity(lens.len() + 1);
        let mut off = 0usize;
        offsets.push(0);
        for (id, len) in &db.chunks {
            let end = off + *len as usize;
            if &self.keys.chunk_id(&raw[off..end]) != id {
                return Err(Error::corrupt(format!("block {seq}: chunk failed verification")));
            }
            off = end;
            offsets.push(off);
        }
        Ok(Block { raw, offsets })
    }

    /// Fetch a block through the cache.
    pub fn block(&self, seq: u64) -> Result<Arc<Block>> {
        if let Some(b) = self.cache.lock().expect("cache").get(seq) {
            return Ok(b);
        }
        let b = Arc::new(self.load_block(seq)?);
        self.cache.lock().expect("cache").put(seq, Arc::clone(&b));
        Ok(b)
    }

    /// Insert a block decoded elsewhere (prefetching) into the cache.
    pub fn cache_block(&self, seq: u64, b: Arc<Block>) {
        self.cache.lock().expect("cache").put(seq, b);
    }

    pub fn cached(&self, seq: u64) -> Option<Arc<Block>> {
        self.cache.lock().expect("cache").get(seq)
    }

    pub fn chunk(&self, r: &ChunkRef) -> Result<Vec<u8>> {
        Ok(self.block(r.block)?.chunk(r.idx, r.len)?.to_vec())
    }

    /// Write a file's contents to `out` (holes as zeros).
    pub fn copy_contents(&self, e: &Entry, out: &mut dyn Write) -> Result<()> {
        let zeros = [0u8; 64 * 1024];
        for s in &e.segments {
            match s {
                Segment::Chunk(r) => {
                    let b = self.block(r.block)?;
                    out.write_all(b.chunk(r.idx, r.len)?)?;
                }
                Segment::Hole(mut n) => {
                    while n > 0 {
                        let k = n.min(zeros.len() as u64) as usize;
                        out.write_all(&zeros[..k])?;
                        n -= k as u64;
                    }
                }
            }
        }
        Ok(())
    }

    /// Distinct data blocks in order of first use by `entries`.
    pub fn block_order(entries: &[Entry]) -> Vec<u64> {
        let mut seen = std::collections::HashSet::new();
        let mut order = Vec::new();
        for e in entries {
            for s in &e.segments {
                if let Segment::Chunk(r) = s {
                    if seen.insert(r.block) {
                        order.push(r.block);
                    }
                }
            }
        }
        order
    }

    /// Summary statistics computed from the index alone.
    pub fn stats(&self) -> ArchiveStats {
        let mut s = ArchiveStats::default();
        for r in &self.index.records {
            match r.rtype {
                RecordType::Data => {
                    s.data_records += 1;
                    s.stored_bytes += r.len;
                    if let Some(d) = &r.data {
                        s.unique_bytes += d.raw_len;
                        s.chunks += d.chunks.len() as u64;
                        let name = match d.codec {
                            0 => "store",
                            1 => "zstd",
                            2 => "lcm",
                            _ => "unknown",
                        };
                        let fname = match d.filter {
                            1 => "+x86",
                            2 => "+arm64",
                            3 => "+delta",
                            _ => "",
                        };
                        *s.codecs.entry(format!("{name}{fname}")).or_default() += r.len;
                    }
                }
                RecordType::Catalog => {
                    s.catalog_records += 1;
                    s.meta_bytes += r.len;
                }
                RecordType::Index => {}
            }
        }
        s.meta_bytes += self.trailer.index_len;
        s
    }
}

#[derive(Debug, Default, Clone)]
pub struct ArchiveStats {
    pub data_records: u64,
    pub catalog_records: u64,
    pub chunks: u64,
    /// Bytes of unique (deduplicated) content.
    pub unique_bytes: u64,
    /// Bytes of data records on disk.
    pub stored_bytes: u64,
    pub meta_bytes: u64,
    pub codecs: std::collections::BTreeMap<String, u64>,
}
