//! Built-in recovery data (Reed–Solomon erasure coding).
//!
//! The protected region (everything from the header to the first trailer) is
//! cut into fixed-size *shards*. Shards are grouped into *stripes* by
//! **interleaving**: stripe `s` holds shards `s, s+S, s+2S, …` where `S` is the
//! number of stripes. Each stripe gets parity shards computed with a
//! Reed–Solomon code over GF(2^16) ([`crate::rs`], O(n log n)).
//!
//! Interleaving matters: real damage is usually a contiguous run (bad sectors,
//! a torn write). A run of damage is spread across all stripes, so any
//! contiguous damage up to about the recovery percentage *of the whole
//! archive* can be rebuilt, and scattered damage is repairable as long as no
//! stripe loses more shards than it has parity.
//!
//! A BLAKE3 hash of every shard (data and parity) is stored in a table, so
//! damaged shards are located exactly and treated as erasures, which is what
//! lets Reed–Solomon repair as many shards as there are parity shards. The
//! header and table are stored twice; the table is split into groups that each
//! carry their own checksum, so the two copies can patch each other.
//!
//! Layout, starting at the end of the protected region:
//!
//! ```text
//! RecoveryHeader | Table | Parity shards | RecoveryHeader | Table | Trailer
//! ```

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::bytes::{ByteReader, ByteWriter};
use crate::error::{Error, Result};
use crate::format::{Trailer, RECOVERY_MAGIC, TRAILER_LEN};
use crate::reader::read_at;

const HEADER_LEN: u64 = 128;
const ENTRY: usize = 16;
const GROUP: usize = 256;
const GROUP_BYTES: u64 = (GROUP * ENTRY + 32) as u64;
const MAX_SHARDS_PER_STRIPE: u64 = 1024;
const STRIPE_MEMORY: u64 = 64 << 20;
const BATCH_MEMORY: u64 = 128 << 20;

type ShardHash = [u8; ENTRY];
/// Shards of one stripe, each with whether it was fully present on disk.
type StripeShards = Vec<(Vec<u8>, bool)>;
/// Per-stripe encoding result: stripe number, data shard hashes, parity shards.
type Encoded = (u64, Vec<ShardHash>, Vec<Vec<u8>>);

fn shard_hash(data: &[u8]) -> ShardHash {
    let mut h = [0u8; ENTRY];
    h.copy_from_slice(&crate::blake3::hash(data).as_bytes()[..ENTRY]);
    h
}

/// Geometry derived from the protected length and the recovery ratio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub shard: u64,
    pub protected_len: u64,
    pub ppm: u32,
    /// Data shards.
    pub n: u64,
    /// Stripes.
    pub s: u64,
    /// Total parity shards.
    pub p: u64,
    /// `starts[j]`: position of parity shard `j` of stripe 0.
    starts: Vec<u64>,
}

impl Layout {
    pub fn new(protected_len: u64, ppm: u32) -> Result<Self> {
        if protected_len == 0 || ppm == 0 || ppm > 500_000 {
            return Err(Error::InvalidArgument("bad recovery parameters".into()));
        }
        let want = protected_len.div_ceil(65536).max(1).next_power_of_two();
        let shard = want.clamp(4096, 1 << 20);
        let n = protected_len.div_ceil(shard);
        let kmax = MAX_SHARDS_PER_STRIPE.min(STRIPE_MEMORY / shard).max(1);
        let s = n.div_ceil(kmax);
        let mut l = Self { shard, protected_len, ppm, n, s, p: 0, starts: Vec::new() };
        let maxp = l.parity(0);
        // a[j] = number of stripes with more than j parity shards (a prefix,
        // because parity counts never increase with the stripe number).
        let mut starts = Vec::with_capacity(maxp as usize);
        let mut acc = 0u64;
        for j in 0..maxp {
            starts.push(acc);
            let (mut lo, mut hi) = (0u64, s); // first stripe with parity <= j
            while lo < hi {
                let mid = (lo + hi) / 2;
                if l.parity(mid) > j {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            acc += lo;
        }
        l.p = acc;
        l.starts = starts;
        Ok(l)
    }

    /// Data shards in stripe `st`.
    pub fn count(&self, st: u64) -> u64 {
        (self.n - st).div_ceil(self.s)
    }

    /// Parity shards of stripe `st`.
    pub fn parity(&self, st: u64) -> u64 {
        (self.count(st) * u64::from(self.ppm)).div_ceil(1_000_000).max(1)
    }

    fn parity_pos(&self, st: u64, j: u64) -> u64 {
        self.starts[j as usize] + st
    }

    fn entries(&self) -> u64 {
        self.n + self.p
    }

    pub fn table_bytes(&self) -> u64 {
        self.entries().div_ceil(GROUP as u64) * GROUP_BYTES
    }

    pub fn recovery_len(&self) -> u64 {
        2 * (HEADER_LEN + self.table_bytes()) + self.p * self.shard
    }

    fn parity_offset(&self) -> u64 {
        self.protected_len + HEADER_LEN + self.table_bytes()
    }

    fn second_copy_offset(&self) -> u64 {
        self.parity_offset() + self.p * self.shard
    }

    fn batch_stripes(&self) -> u64 {
        let per = self.count(0) * self.shard;
        (BATCH_MEMORY / per.max(1)).clamp(1, self.s)
    }

    fn encode_header(&self, archive_id: &[u8; 16]) -> Vec<u8> {
        let mut w = ByteWriter::with_capacity(HEADER_LEN as usize);
        w.raw(&RECOVERY_MAGIC);
        w.u16(1);
        w.u16(0);
        w.u32(self.shard as u32);
        w.u64(self.protected_len);
        w.u64(self.n);
        w.u64(self.s);
        w.u64(self.p);
        w.u32(self.ppm);
        w.u32(0);
        w.raw(archive_id);
        w.u64(self.table_bytes());
        w.zeros(16);
        let h = crate::blake3::hash(&w.buf);
        w.raw(h.as_bytes());
        w.into_inner()
    }

    fn decode_header(b: &[u8]) -> Result<(Self, [u8; 16])> {
        if b.len() < HEADER_LEN as usize || b[..8] != RECOVERY_MAGIC {
            return Err(Error::corrupt("recovery header not found"));
        }
        if crate::blake3::hash(&b[..96]).as_bytes() != &b[96..128] {
            return Err(Error::corrupt("recovery header checksum mismatch"));
        }
        let mut r = ByteReader::new(&b[8..96]);
        if r.u16()? != 1 {
            return Err(Error::corrupt("unknown recovery version"));
        }
        r.u16()?;
        let shard = u64::from(r.u32()?);
        let protected_len = r.u64()?;
        let (n, s, p) = (r.u64()?, r.u64()?, r.u64()?);
        let ppm = r.u32()?;
        r.u32()?;
        let id: [u8; 16] = r.array()?;
        let tb = r.u64()?;
        let l = Self::new(protected_len, ppm)?;
        if l.shard != shard || l.n != n || l.s != s || l.p != p || l.table_bytes() != tb {
            return Err(Error::corrupt("recovery header is inconsistent"));
        }
        Ok((l, id))
    }

    fn encode_table(&self, hashes: &[ShardHash]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.table_bytes() as usize);
        for group in hashes.chunks(GROUP) {
            let start = out.len();
            for h in group {
                out.extend_from_slice(h);
            }
            out.resize(start + GROUP * ENTRY, 0);
            let gh = crate::blake3::hash(&out[start..]);
            out.extend_from_slice(gh.as_bytes());
        }
        out
    }

    /// Decode table bytes; groups with a bad checksum yield `None` entries.
    fn decode_table(&self, b: &[u8]) -> Vec<Option<ShardHash>> {
        let entries = self.entries() as usize;
        let mut out = Vec::with_capacity(entries);
        for g in 0..entries.div_ceil(GROUP) {
            let start = g * GROUP_BYTES as usize;
            let end = start + GROUP_BYTES as usize;
            let in_group = (entries - g * GROUP).min(GROUP);
            let ok = end <= b.len()
                && crate::blake3::hash(&b[start..start + GROUP * ENTRY]).as_bytes() == &b[start + GROUP * ENTRY..end];
            for i in 0..in_group {
                out.push(ok.then(|| {
                    let mut h = [0u8; ENTRY];
                    h.copy_from_slice(&b[start + i * ENTRY..start + (i + 1) * ENTRY]);
                    h
                }));
            }
        }
        out
    }
}

/// Read up to `len` bytes at `off`, returning what exists (short at EOF).
fn read_partial(file: &File, off: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut got = 0usize;
    while got < len {
        match file.read_at(&mut buf[got..], off + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(got);
    Ok(buf)
}

/// Data shards of a batch of stripes, read with one contiguous read per row.
/// Returns, per stripe in the batch, its shards (zero padded) and whether each
/// was fully present in the file.
fn read_batch(file: &File, l: &Layout, s0: u64, s1: u64) -> io::Result<Vec<StripeShards>> {
    let shard = l.shard as usize;
    let mut stripes: Vec<StripeShards> = (s0..s1).map(|st| Vec::with_capacity(l.count(st) as usize)).collect();
    for k in 0..l.count(s0) {
        let first = k * l.s + s0;
        if first >= l.n {
            break;
        }
        let last = (k * l.s + s1).min(l.n);
        let start = first * l.shard;
        let want_end = (last * l.shard).min(l.protected_len);
        let buf = read_partial(file, start, (want_end - start) as usize)?;
        for idx in first..last {
            let off = ((idx - first) * l.shard) as usize;
            let real = ((l.protected_len - idx * l.shard).min(l.shard)) as usize;
            let mut sh = vec![0u8; shard];
            let avail = buf.len().saturating_sub(off).min(real);
            sh[..avail].copy_from_slice(&buf[off..off + avail]);
            stripes[(idx - first) as usize].push((sh, avail == real));
        }
    }
    Ok(stripes)
}

/// Whether the protected region checks out by the archive's own checksums,
/// without any key: the file header, then records, header copies and
/// trailers back to back up to the end, each with an intact checksum. Used
/// where the recovery data cannot vouch for some data by itself (both copies
/// of its shard hashes lost), before trusting that data to rebuild parity and
/// hashes.
pub fn protected_region_intact(file: &File, protected_len: u64) -> bool {
    use crate::format::{
        check_record, Header, RecordHeader, FILE_MAGIC, MAX_HEADER_LEN, RECORD_HEADER_LEN, RECORD_MAGIC, TRAILER_MAGIC,
    };
    // A file header (at the start, and its copy before each trailer): its length.
    let header_at = |pos: u64| -> Option<u64> {
        let b = read_partial(file, pos, MAX_HEADER_LEN.min((protected_len - pos) as usize)).ok()?;
        let len = Header::peek_len(&b).ok()?;
        Header::decode(b.get(..len)?).ok()?;
        Some(len as u64)
    };
    let Some(mut pos) = (protected_len > 0).then(|| header_at(0)).flatten() else { return false };
    while pos < protected_len {
        let Ok(head) = read_partial(file, pos, RECORD_HEADER_LEN.min((protected_len - pos) as usize)) else {
            return false;
        };
        if head.starts_with(&TRAILER_MAGIC) {
            let Ok(t) = read_partial(file, pos, TRAILER_LEN) else { return false };
            if t.len() < TRAILER_LEN || Trailer::decode(&t).is_err() {
                return false;
            }
            pos += TRAILER_LEN as u64;
            continue;
        }
        if head.starts_with(&FILE_MAGIC) {
            let Some(len) = header_at(pos) else { return false };
            pos += len;
            continue;
        }
        if !head.starts_with(&RECORD_MAGIC) {
            return false;
        }
        let Ok(rh) = RecordHeader::parse(&head) else { return false };
        let Some(end) = pos.checked_add(rh.total_len()).filter(|&e| e <= protected_len) else { return false };
        // Records are read one at a time; a data record is a few MiB at most.
        let Ok(buf) = read_partial(file, pos, (end - pos) as usize) else { return false };
        let complete = buf.len() as u64 == end - pos;
        if !complete || check_record(&buf[..RECORD_HEADER_LEN], &buf[RECORD_HEADER_LEN..]).is_err() {
            return false;
        }
        pos = end;
    }
    pos == protected_len
}

/// Append recovery data to an archive whose protected region ends with
/// `trailer`. Returns the final trailer that was written.
pub fn protect(file: &mut File, trailer: &Trailer, ppm: u32) -> Result<Trailer> {
    protect_with_progress(file, trailer, ppm, None)
}

/// [`protect`], storing in `done` how many bytes of the protected region
/// have been processed so far (of `trailer.protected_len`).
pub fn protect_with_progress(
    file: &mut File,
    trailer: &Trailer,
    ppm: u32,
    done: Option<&AtomicU64>,
) -> Result<Trailer> {
    let l = Layout::new(trailer.protected_len, ppm)?;
    file.set_len(l.protected_len)?;
    let mut data_hashes = vec![[0u8; ENTRY]; l.n as usize];
    let mut parity_hashes = vec![[0u8; ENTRY]; l.p as usize];
    let batch = l.batch_stripes();
    let parity_off = l.parity_offset();
    let mut s0 = 0;
    while s0 < l.s {
        let s1 = (s0 + batch).min(l.s);
        let stripes = read_batch(file, &l, s0, s1)?;
        let numbered: Vec<(usize, &_)> = stripes.iter().enumerate().collect();
        let results: Vec<Result<Encoded>> = crate::par::map(&numbered, |&(i, shards)| {
            let st = s0 + i as u64;
            if shards.iter().any(|(_, full)| !full) {
                return Err(Error::corrupt("protected region is shorter than expected"));
            }
            let hashes: Vec<ShardHash> = shards.iter().map(|(s, _)| shard_hash(s)).collect();
            let refs: Vec<&[u8]> = shards.iter().map(|(s, _)| s.as_slice()).collect();
            let parity = crate::rs::encode(shards.len(), l.parity(st) as usize, &refs)?;
            Ok((st, hashes, parity))
        });
        for r in results {
            let (st, hashes, parity) = r?;
            for (k, h) in hashes.into_iter().enumerate() {
                data_hashes[(k as u64 * l.s + st) as usize] = h;
            }
            for (j, sh) in parity.iter().enumerate() {
                let pos = l.parity_pos(st, j as u64);
                parity_hashes[pos as usize] = shard_hash(sh);
                file.write_all_at(sh, parity_off + pos * l.shard)?;
            }
        }
        if let Some(d) = done {
            // Data shards are spread evenly over the stripes.
            let bytes = (u128::from(l.protected_len) * u128::from(s1) / u128::from(l.s.max(1))) as u64;
            d.store(bytes, Ordering::Relaxed);
        }
        s0 = s1;
    }
    let mut all = data_hashes;
    all.extend_from_slice(&parity_hashes);
    let table = l.encode_table(&all);
    let header = l.encode_header(&trailer.archive_id);
    file.write_all_at(&header, l.protected_len)?;
    file.write_all_at(&table, l.protected_len + HEADER_LEN)?;
    let second = l.second_copy_offset();
    file.write_all_at(&header, second)?;
    file.write_all_at(&table, second + HEADER_LEN)?;
    file.sync_data()?;
    let mut fin = *trailer;
    fin.recovery_offset = l.protected_len;
    fin.recovery_len = l.recovery_len();
    file.write_all_at(&fin.encode(), l.protected_len + fin.recovery_len)?;
    file.set_len(l.protected_len + fin.recovery_len + TRAILER_LEN as u64)?;
    Ok(fin)
}

/// The redundancy setting (parts per million) of an archive's recovery data,
/// or `None` if it has none, so rewriting the archive can keep it.
pub fn ppm(file: &File) -> Result<Option<u32>> {
    let len = file.metadata()?.len();
    Ok(locate(file, len)?.map(|(l, _)| l.ppm))
}

/// Outcome of a physical integrity check or repair.
#[derive(Debug, Clone, Default)]
pub struct RepairReport {
    pub has_recovery: bool,
    pub shard_size: u64,
    pub data_shards: u64,
    pub parity_shards: u64,
    pub bad_data_shards: u64,
    pub bad_parity_shards: u64,
    pub repaired_shards: u64,
    pub unrecoverable_stripes: u64,
    pub metadata_damaged: bool,
    pub metadata_repaired: bool,
}

impl RepairReport {
    pub fn clean(&self) -> bool {
        self.bad_data_shards == 0 && self.bad_parity_shards == 0 && !self.metadata_damaged
    }

    pub fn fully_repairable(&self) -> bool {
        self.unrecoverable_stripes == 0
    }
}

/// Find the recovery header: via the final trailer, else by scanning. If
/// both header copies are damaged, rebuild the layout from the trailers.
fn locate(file: &File, len: u64) -> Result<Option<(Layout, [u8; 16])>> {
    // (protected length, recovery length, archive id) as the final trailer says.
    let mut expected = None;
    if len >= TRAILER_LEN as u64 {
        let tb = read_at(file, len - TRAILER_LEN as u64, TRAILER_LEN)?;
        if let Ok(t) = Trailer::decode(&tb) {
            if t.recovery_len > 0 && t.recovery_offset + HEADER_LEN <= len {
                if let Ok(h) = read_at(file, t.recovery_offset, HEADER_LEN as usize) {
                    if let Ok(r) = Layout::decode_header(&h) {
                        return Ok(Some(r));
                    }
                }
            }
            if t.recovery_len == 0 {
                return Ok(None);
            }
            expected = Some((t.recovery_offset, t.recovery_len, t.archive_id));
        }
    }
    if let Some(found) = scan_headers(file, len)? {
        return Ok(Some(found));
    }
    // Both header copies are damaged. Without the final trailer, the trailer
    // that ends the protected region still gives its length; the recovery
    // data then fills the file up to the final trailer.
    let expected = expected.or_else(|| {
        let t = crate::reader::find_trailer(file, len, None).ok()?;
        let rest = len.checked_sub(t.protected_len + TRAILER_LEN as u64)?;
        (rest > 0).then_some((t.protected_len, rest, t.archive_id))
    });
    let Some((protected_len, recovery_len, id)) = expected else {
        return Ok(None);
    };
    Ok(rebuild_layout(file, protected_len, recovery_len)?.map(|l| (l, id)))
}

/// The layout of recovery data of `recovery_len` bytes over `protected_len`
/// bytes, when both headers are unreadable. Every redundancy setting (ppm)
/// that gives this length gives the same shards and parity counts (each
/// stripe's parity count grows with ppm, so equal totals mean equal counts),
/// so any of them describes the data exactly; the one recorded in a damaged
/// header copy is preferred so the rebuilt header matches the original. The
/// result is used only if a group of its shard hash table checks out, which
/// a wrong guess would not.
fn rebuild_layout(file: &File, protected_len: u64, recovery_len: u64) -> Result<Option<Layout>> {
    let len_for = |ppm: u32| Layout::new(protected_len, ppm).map(|l| l.recovery_len()).unwrap_or(u64::MAX);
    // Smallest ppm whose recovery data is at least `recovery_len` bytes.
    let (mut lo, mut hi) = (1u32, 500_000u32);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if len_for(mid) < recovery_len {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if len_for(lo) != recovery_len {
        return Ok(None);
    }
    let mut layout = Layout::new(protected_len, lo)?;
    // The ppm field of either damaged header copy, if it fits.
    for at in [protected_len, layout.second_copy_offset()] {
        let h = read_partial(file, at, HEADER_LEN as usize)?;
        if let Some(b) = h.get(48..52) {
            let ppm = u32::from_le_bytes(b.try_into().unwrap());
            if let Ok(l) = Layout::new(protected_len, ppm) {
                if l.recovery_len() == recovery_len {
                    layout = l;
                    break;
                }
            }
        }
    }
    let tb = layout.table_bytes() as usize;
    for at in [protected_len + HEADER_LEN, layout.second_copy_offset() + HEADER_LEN] {
        if layout.decode_table(&read_partial(file, at, tb)?).iter().any(Option::is_some) {
            return Ok(Some(layout));
        }
    }
    Ok(None)
}

/// Scan backwards for either recovery header copy.
fn scan_headers(file: &File, len: u64) -> Result<Option<(Layout, [u8; 16])>> {
    const WIN: u64 = 1 << 20;
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(WIN);
        let read_end = (end + HEADER_LEN).min(len);
        let buf = read_at(file, start, (read_end - start) as usize)?;
        let mut i = (end - start) as usize;
        while i > 0 {
            i -= 1;
            if buf[i] == RECOVERY_MAGIC[0]
                && buf[i..].starts_with(&RECOVERY_MAGIC)
                && i + HEADER_LEN as usize <= buf.len()
            {
                if let Ok(r) = Layout::decode_header(&buf[i..i + HEADER_LEN as usize]) {
                    return Ok(Some(r));
                }
            }
        }
        end = start;
    }
    Ok(None)
}

/// Check every shard against the recovery table, and with `repair` rebuild
/// damaged shards in place.
pub fn check(file: &File, repair: bool) -> Result<RepairReport> {
    let len = file.metadata()?.len();
    let mut rep = RepairReport::default();
    let Some((l, archive_id)) = locate(file, len)? else {
        return Ok(rep);
    };
    rep.has_recovery = true;
    rep.shard_size = l.shard;
    rep.data_shards = l.n;
    rep.parity_shards = l.p;

    // Headers and tables: either copy may patch the other.
    let header = l.encode_header(&archive_id);
    let tb = l.table_bytes();
    let second = l.second_copy_offset();
    let h1 = read_partial(file, l.protected_len, HEADER_LEN as usize)?;
    let h2 = read_partial(file, second, HEADER_LEN as usize)?;
    let t1_raw = read_partial(file, l.protected_len + HEADER_LEN, tb as usize)?;
    let t2_raw = read_partial(file, second + HEADER_LEN, tb as usize)?;
    let t1 = l.decode_table(&t1_raw);
    let t2 = l.decode_table(&t2_raw);
    let table: Vec<Option<ShardHash>> = t1.iter().zip(&t2).map(|(a, b)| a.or(*b)).collect();
    let tables_damaged = t1.iter().any(Option::is_none) || t2.iter().any(Option::is_none);
    rep.metadata_damaged = h1 != header || h2 != header || tables_damaged;

    let parity_off = l.parity_offset();
    let batch = l.batch_stripes();
    let mut new_parity_hashes: Vec<(u64, ShardHash)> = Vec::new();
    // Stripes with data no shard hash vouches for (see below).
    let mut deferred: Vec<u64> = Vec::new();
    let mut s0 = 0;
    while s0 < l.s {
        let s1 = (s0 + batch).min(l.s);
        let stripes = read_batch(file, &l, s0, s1)?;
        for (i, shards) in stripes.into_iter().enumerate() {
            let st = s0 + i as u64;
            let count = shards.len();
            let pcount = l.parity(st) as usize;
            // Classify data shards: Some(true)=good, Some(false)=bad, None=unknown hash.
            let data_state: Vec<Option<bool>> = shards
                .iter()
                .enumerate()
                .map(|(k, (sh, full))| {
                    let idx = (k as u64 * l.s + st) as usize;
                    table[idx].map(|h| *full && shard_hash(sh) == h)
                })
                .collect();
            let mut parity: Vec<(Vec<u8>, Option<bool>)> = Vec::with_capacity(pcount);
            for j in 0..pcount {
                let pos = l.parity_pos(st, j as u64);
                let buf = read_partial(file, parity_off + pos * l.shard, l.shard as usize)?;
                let full = buf.len() as u64 == l.shard;
                let state = table[(l.n + pos) as usize].map(|h| full && shard_hash(&buf) == h);
                let mut b = buf;
                b.resize(l.shard as usize, 0);
                parity.push((b, state));
            }
            let bad_data = data_state.iter().filter(|s| **s == Some(false)).count();
            let unknown = data_state.iter().filter(|s| s.is_none()).count();
            let bad_par = parity.iter().filter(|p| p.1 != Some(true)).count();
            rep.bad_data_shards += bad_data as u64;
            rep.bad_parity_shards += parity.iter().filter(|p| p.1 == Some(false)).count() as u64;
            let good_par = pcount - bad_par;
            // Unknown shards are treated as erasures when the budget allows.
            let erase_unknown = bad_data + unknown <= good_par;
            let erased: Vec<bool> =
                data_state.iter().map(|s| *s == Some(false) || (s.is_none() && erase_unknown)).collect();
            let n_erased = erased.iter().filter(|&&e| e).count();
            if n_erased > good_par {
                rep.unrecoverable_stripes += 1;
                continue;
            }
            let mut restored: Vec<Vec<u8>> = shards.into_iter().map(|(s, _)| s).collect();
            if n_erased > 0 {
                let originals =
                    restored.iter().enumerate().filter(|(k, _)| !erased[*k]).map(|(k, s)| (k, s.as_slice()));
                let recovery =
                    parity.iter().enumerate().filter(|(_, p)| p.1 == Some(true)).map(|(j, p)| (j, p.0.as_slice()));
                let out = crate::rs::decode(count, pcount, originals, recovery)?;
                let mut all_ok = true;
                for (k, sh) in out {
                    let idx = (k as u64 * l.s + st) as usize;
                    if let Some(h) = table[idx] {
                        if shard_hash(&sh) != h {
                            all_ok = false;
                            continue;
                        }
                    }
                    if repair {
                        let off = idx as u64 * l.shard;
                        let real = (l.protected_len - off).min(l.shard) as usize;
                        file.write_all_at(&sh[..real], off)?;
                    }
                    if data_state[k] == Some(false) {
                        rep.repaired_shards += 1;
                    }
                    restored[k] = sh;
                }
                if !all_ok {
                    rep.unrecoverable_stripes += 1;
                    continue;
                }
            }
            // Data shards whose hash is unknown (both table copies damaged)
            // and that were not rebuilt from verified shards have not been
            // checked by anything yet. Before trusting them, to regenerate
            // parity or to recompute their hashes, check them against the
            // stored parity: if every readable parity shard equals parity
            // computed from this data, the stripe is intact. If not, nothing
            // can tell which shard is wrong, so the stripe is reported and
            // left alone. Rewriting parity and hashes from unchecked data
            // would make damage permanent and unrepairable.
            let unchecked = data_state.iter().zip(&erased).any(|(s, e)| s.is_none() && !e);
            if unchecked {
                let refs: Vec<&[u8]> = restored.iter().map(|s| s.as_slice()).collect();
                let fresh = crate::rs::encode(count, pcount, &refs)?;
                let usable: Vec<usize> = (0..pcount).filter(|&j| parity[j].1 != Some(false)).collect();
                if usable.is_empty() || usable.iter().any(|&j| fresh[j] != parity[j].0) {
                    rep.unrecoverable_stripes += 1;
                    continue;
                }
                // Parity agrees, but parity alone is a weak witness: with one
                // parity shard, the same change at the same place in two data
                // shards cancels out. Decide once everything else is repaired,
                // by the archive's own checksums.
                deferred.push(st);
                continue;
            }
            if bad_par > 0 {
                // Data is complete and checked now: regenerate parity.
                let refs: Vec<&[u8]> = restored.iter().map(|s| s.as_slice()).collect();
                let fresh = crate::rs::encode(count, pcount, &refs)?;
                for (j, sh) in fresh.iter().enumerate() {
                    if parity[j].1 != Some(true) {
                        let pos = l.parity_pos(st, j as u64);
                        new_parity_hashes.push((l.n + pos, shard_hash(sh)));
                        if repair {
                            file.write_all_at(sh, parity_off + pos * l.shard)?;
                            if parity[j].1 == Some(false) {
                                rep.repaired_shards += 1;
                            }
                        }
                    }
                }
            }
            // Unknown data hashes can be recomputed now the stripe is verified.
            for (k, s) in data_state.iter().enumerate() {
                if s.is_none() {
                    new_parity_hashes.push((k as u64 * l.s + st, shard_hash(&restored[k])));
                }
            }
        }
        s0 = s1;
    }

    // Stripes whose data only parity could check: trust them, and rebuild
    // their parity and hashes from them, only if the whole protected region
    // passes the archive's own checksums (with every verified repair above
    // already written). Otherwise nothing can tell which shard is wrong: they
    // are reported, and their stored parity and hashes are left as they are.
    if !deferred.is_empty() {
        if protected_region_intact(file, l.protected_len) {
            for &st in &deferred {
                let restored: Vec<Vec<u8>> =
                    read_batch(file, &l, st, st + 1)?.remove(0).into_iter().map(|(s, _)| s).collect();
                let count = restored.len();
                let pcount = l.parity(st) as usize;
                let refs: Vec<&[u8]> = restored.iter().map(|s| s.as_slice()).collect();
                let fresh = crate::rs::encode(count, pcount, &refs)?;
                for (j, sh) in fresh.iter().enumerate() {
                    let pos = l.parity_pos(st, j as u64);
                    let buf = read_partial(file, parity_off + pos * l.shard, l.shard as usize)?;
                    let full = buf.len() as u64 == l.shard;
                    let state = table[(l.n + pos) as usize].map(|h| full && shard_hash(&buf) == h);
                    if state != Some(true) {
                        new_parity_hashes.push((l.n + pos, shard_hash(sh)));
                        if repair {
                            file.write_all_at(sh, parity_off + pos * l.shard)?;
                            if state == Some(false) {
                                rep.repaired_shards += 1;
                            }
                        }
                    }
                }
                for (k, sh) in restored.iter().enumerate() {
                    let idx = (k as u64 * l.s + st) as usize;
                    if table[idx].is_none() {
                        new_parity_hashes.push((idx as u64, shard_hash(sh)));
                    }
                }
            }
        } else {
            rep.unrecoverable_stripes += deferred.len() as u64;
        }
    }

    if repair && rep.metadata_damaged && rep.unrecoverable_stripes == 0 {
        let mut full: Vec<ShardHash> = table.iter().map(|h| h.unwrap_or([0u8; ENTRY])).collect();
        for (i, h) in new_parity_hashes {
            full[i as usize] = h;
        }
        let tbytes = l.encode_table(&full);
        file.write_all_at(&header, l.protected_len)?;
        file.write_all_at(&tbytes, l.protected_len + HEADER_LEN)?;
        file.write_all_at(&header, second)?;
        file.write_all_at(&tbytes, second + HEADER_LEN)?;
        rep.metadata_repaired = true;
    }
    if repair && rep.unrecoverable_stripes == 0 {
        // Rewrite the final trailer from the (now intact) first trailer.
        let ta = read_at(file, l.protected_len - TRAILER_LEN as u64, TRAILER_LEN)?;
        let mut t = Trailer::decode(&ta)?;
        t.recovery_offset = l.protected_len;
        t.recovery_len = l.recovery_len();
        let end = l.protected_len + t.recovery_len;
        let enc = t.encode();
        let current = read_partial(file, end, TRAILER_LEN)?;
        if current != enc {
            file.write_all_at(&enc, end)?;
            rep.metadata_damaged = true;
            rep.metadata_repaired = true;
        }
        file.set_len(end + TRAILER_LEN as u64)?;
        file.sync_all()?;
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_consistent() {
        for &len in &[1u64, 100, 4096, 4097, 1 << 20, (1 << 20) + 17, 200 << 20, 3 << 30, 120 << 30] {
            for &ppm in &[1u32, 10_000, 30_000, 500_000] {
                let l = Layout::new(len, ppm).unwrap();
                assert_eq!((0..l.s).map(|s| l.count(s)).sum::<u64>(), l.n, "len={len}");
                assert_eq!((0..l.s).map(|s| l.parity(s)).sum::<u64>(), l.p);
                assert!(l.count(0) * l.shard <= STRIPE_MEMORY.max(l.shard));
                // Parity positions form a bijection onto 0..p.
                if l.p < 2_000_000 {
                    let mut seen = vec![false; l.p as usize];
                    for st in 0..l.s {
                        for j in 0..l.parity(st) {
                            let pos = l.parity_pos(st, j) as usize;
                            assert!(!seen[pos]);
                            seen[pos] = true;
                        }
                    }
                    assert!(seen.iter().all(|&b| b));
                }
                let h = l.encode_header(&[1; 16]);
                assert_eq!(Layout::decode_header(&h).unwrap().0, l);
            }
        }
    }
}
