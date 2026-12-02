//! Removing old generations: [`prune`] (logical) and [`compact`] (physical).
//!
//! Appending only ever grows an archive. [`prune`] removes generations from
//! the archive's index: it appends a new index without them, crash-safe like
//! [`writer::append`], so the archive no longer shows them. Their data is
//! still in the file until [`compact`] rewrites the archive with only the
//! data the remaining generations use.
//!
//! Neither changes the format: a pruned archive is an ordinary archive whose
//! index lists fewer generations, and a compacted one is an ordinary archive
//! written in one go. Both keep the archive id, the key slots and the data
//! key, so every password and key that opened the archive still opens it.
//!
//! [`writer::append`]: crate::writer::append

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

use crate::catalog::{ChunkRef, Entry, Generation, Index, RecordInfo, Segment};
use crate::classify::Class;
use crate::codec::Filter;
use crate::crypto::Credential;
use crate::error::{Error, IoContext, Result};
use crate::format::{RecordType, TRAILER_LEN};
use crate::reader::Archive;
use crate::writer::{lock_exclusive, stage, Engine, Stage, WriteOptions};

// ---------------------------------------------------------------------------
// Which generations to keep

/// Which generations [`prune`] keeps. A generation is kept if any rule keeps
/// it; the rules are independent of each other (as in restic). With `remove`
/// set, exactly those generations are removed and the rules are not used.
#[derive(Debug, Clone, Default)]
pub struct Retention {
    /// Keep the newest N generations.
    pub keep_last: usize,
    /// For each of the newest N days (local time) that have a generation,
    /// keep the newest generation of that day. Likewise for weeks (ISO
    /// weeks, starting on Monday), months and years.
    pub keep_daily: usize,
    pub keep_weekly: usize,
    pub keep_monthly: usize,
    pub keep_yearly: usize,
    /// Remove exactly these generation numbers.
    pub remove: Vec<u64>,
}

impl Retention {
    fn has_rules(&self) -> bool {
        self.keep_last + self.keep_daily + self.keep_weekly + self.keep_monthly + self.keep_yearly > 0
    }
}

/// The outcome of applying a [`Retention`] to an archive's generations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Kept generation numbers, oldest first.
    pub keep: Vec<u64>,
    /// Removed generation numbers, oldest first.
    pub remove: Vec<u64>,
}

/// Decide which generations to keep. Never removes every generation.
pub fn plan(generations: &[Generation], r: &Retention) -> Result<Plan> {
    let mut gens: Vec<&Generation> = generations.iter().collect();
    gens.sort_by_key(|g| g.number);
    if gens.is_empty() {
        return Err(Error::InvalidArgument("the archive has no generations".into()));
    }
    let keep: BTreeSet<u64> = if !r.remove.is_empty() {
        if r.has_rules() {
            return Err(Error::InvalidArgument("give either generations to remove or --keep rules, not both".into()));
        }
        for n in &r.remove {
            if !gens.iter().any(|g| g.number == *n) {
                return Err(Error::NotFound(format!("generation {n}")));
            }
        }
        gens.iter().map(|g| g.number).filter(|n| !r.remove.contains(n)).collect()
    } else {
        if !r.has_rules() {
            return Err(Error::InvalidArgument("nothing to do: give --keep rules or generations to remove".into()));
        }
        let mut keep = BTreeSet::new();
        // Newest first.
        let newest: Vec<&Generation> = gens.iter().rev().copied().collect();
        keep.extend(newest.iter().take(r.keep_last).map(|g| g.number));
        let periods: [(usize, PeriodOf); 4] = [
            (r.keep_daily, |t| days_from_civil(t.year, t.month, t.day)),
            (r.keep_weekly, |t| iso_week(t.year, t.month, t.day)),
            (r.keep_monthly, |t| i64::from(t.year) * 12 + i64::from(t.month)),
            (r.keep_yearly, |t| i64::from(t.year)),
        ];
        for (n, period_of) in periods {
            let mut seen = BTreeSet::new();
            for g in &newest {
                if seen.len() == n {
                    break;
                }
                let Some(t) = crate::sys::local_time(g.created) else { continue };
                // The first generation met in a period is its newest.
                if seen.insert(period_of(&t)) {
                    keep.insert(g.number);
                }
            }
        }
        keep
    };
    if keep.is_empty() {
        return Err(Error::InvalidArgument("refusing to remove every generation".into()));
    }
    let remove = gens.iter().map(|g| g.number).filter(|n| !keep.contains(n)).collect();
    Ok(Plan { keep: keep.into_iter().collect(), remove })
}

/// The period (day, week, month or year) a local time falls in, as a number.
type PeriodOf = fn(&crate::sys::LocalTime) -> i64;

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The ISO 8601 week of a date, as a number that is equal for days of the
/// same week and grows week by week: the day number of its Monday.
fn iso_week(y: i32, m: u32, d: u32) -> i64 {
    let days = days_from_civil(y, m, d);
    // 1970-01-01 was a Thursday; (days + 3) mod 7 is 0 on Mondays.
    days - (days + 3).rem_euclid(7)
}

// ---------------------------------------------------------------------------
// Prune

/// What [`prune`] did.
#[derive(Debug, Clone, Default)]
pub struct PruneSummary {
    pub kept: Vec<u64>,
    pub removed: Vec<u64>,
    /// Kept generations that depended on a removed one and were rewritten as
    /// complete snapshots (their view is unchanged).
    pub rewritten: Vec<u64>,
    /// Bytes of data records no remaining generation uses, which
    /// [`compact`] would free.
    pub reclaimable_bytes: u64,
}

/// Remove the generations `plan` does not keep, by appending a new index.
/// With `dry_run`, only report what would happen.
///
/// Every kept generation shows exactly what it showed before. A kept
/// generation that only listed changes against a removed one is rewritten
/// as a complete snapshot with a new catalog.
pub fn prune(
    path: &Path,
    creds: &[Credential],
    retention: &Retention,
    opts: &WriteOptions,
    dry_run: bool,
) -> Result<PruneSummary> {
    let archive = Archive::open(path, creds)?;
    let index = archive.index().clone();
    let p = plan(&index.generations, retention)?;
    let mut gens = index.generations.clone();
    gens.sort_by_key(|g| g.number);

    // Which kept generations relied on a removed one (FORMAT.md 3.4: the view
    // of g is built from the last snapshot at or before g up to g).
    let removed: BTreeSet<u64> = p.remove.iter().copied().collect();
    let mut rewrite = Vec::new();
    for (i, g) in gens.iter().enumerate() {
        if removed.contains(&g.number) {
            continue;
        }
        let start = gens[..=i].iter().rposition(|x| x.replace).unwrap_or(0);
        if gens[start..i].iter().any(|x| removed.contains(&x.number)) {
            rewrite.push(g.number);
        }
    }
    let mut summary = PruneSummary {
        kept: p.keep.clone(),
        removed: p.remove.clone(),
        rewritten: rewrite.clone(),
        ..Default::default()
    };
    let kept_gens: Vec<Generation> = gens.iter().filter(|g| !removed.contains(&g.number)).cloned().collect();
    summary.reclaimable_bytes = unused_data(&archive, &kept_gens, &rewrite)?;
    if dry_run || p.remove.is_empty() {
        return Ok(summary);
    }

    // The complete views of the generations to rewrite, before anything changes.
    let mut views = BTreeMap::new();
    for &n in &rewrite {
        views.insert(n, archive.view(Some(n))?);
    }
    let header_bytes = archive.header().encode();
    let archive_id = archive.header().archive_id;
    let keys = Arc::new(archive.keys().clone());
    let trailer = *archive.trailer();
    drop(archive);

    let mut file = OpenOptions::new().read(true).write(true).open(path).at(path)?;
    lock_exclusive(&file).at(path)?;
    let ppm = crate::recovery::ppm(&file)?;
    // As for append: drop the recovery data and final trailer; what remains
    // ends with the previous trailer, so a crash leaves the archive as it was.
    file.set_len(trailer.protected_len)?;
    file.seek(SeekFrom::Start(trailer.protected_len))?;
    let sink: Box<dyn Write + Send> = Box::new(BufWriter::with_capacity(1 << 20, file.try_clone()?));
    let latest = *p.keep.last().expect("plan keeps a generation");
    let mut engine = Engine::start(
        sink,
        trailer.protected_len,
        keys,
        archive_id,
        opts,
        0,
        index.next_seq,
        latest,
        HashMap::new(),
        HashMap::new(),
    );
    let mut new_gens = Vec::with_capacity(kept_gens.len());
    for mut g in kept_gens {
        if let Some(view) = views.get(&g.number) {
            g.catalogs = write_catalogs(&mut engine, g.number, view)?;
            g.replace = true;
        }
        new_gens.push(g);
    }
    let new_index = Index { generations: new_gens, records: index.records, next_seq: index.next_seq };
    let (sink, new_trailer, _) = engine.finish(new_index, None, &header_bytes)?;
    drop(sink);
    stage(opts, Stage::Saving, 0);
    file.sync_data()?;
    if let Some(ppm) = ppm {
        protect(&mut file, &new_trailer, ppm, opts)?;
    }
    file.sync_all()?;
    Ok(summary)
}

/// Bytes of the data records that no generation in `gens` uses (counting
/// generations in `rewrite` by their complete view, as they will be stored).
fn unused_data(archive: &Archive, gens: &[Generation], rewrite: &[u64]) -> Result<u64> {
    let mut used = BTreeSet::new();
    for g in gens {
        let entries: Vec<Entry> = if rewrite.contains(&g.number) {
            archive.view(Some(g.number))?
        } else {
            let mut v = Vec::new();
            for &c in &g.catalogs {
                v.extend(archive.catalog(c)?.1);
            }
            v
        };
        for e in &entries {
            for s in &e.segments {
                if let Segment::Chunk(c) = s {
                    used.insert(c.block);
                }
            }
        }
    }
    Ok(archive
        .index()
        .records
        .iter()
        .filter(|r| r.rtype == RecordType::Data && !used.contains(&r.seq))
        .map(|r| r.len)
        .sum())
}

/// Catalog records of at most about 4 MiB each.
fn write_catalogs(engine: &mut Engine, generation: u64, entries: &[Entry]) -> Result<Vec<u64>> {
    const LIMIT: usize = 4 << 20;
    let mut seqs = Vec::new();
    let mut start = 0;
    let mut size = 0;
    for (i, e) in entries.iter().enumerate() {
        size += 64 + e.path.len() + e.segments.len() * 12 + e.link_target.len();
        if size >= LIMIT {
            seqs.push(engine.write_catalog(generation, &entries[start..=i])?);
            start = i + 1;
            size = 0;
        }
    }
    if start < entries.len() || seqs.is_empty() {
        seqs.push(engine.write_catalog(generation, &entries[start..])?);
    }
    Ok(seqs)
}

fn protect(file: &mut File, trailer: &crate::format::Trailer, ppm: u32, opts: &WriteOptions) -> Result<u64> {
    stage(opts, Stage::Recovery, trailer.protected_len);
    let done = opts.progress.as_ref().map(|p| &p.stage_done);
    Ok(crate::recovery::protect_with_progress(file, trailer, ppm, done)?.recovery_len)
}

// ---------------------------------------------------------------------------
// Compact

/// What [`compact`] did.
#[derive(Debug, Clone, Default)]
pub struct CompactSummary {
    pub bytes_before: u64,
    pub bytes_after: u64,
    /// Data records copied unchanged (every chunk still used).
    pub records_copied: u64,
    /// Data records rebuilt from the chunks still used.
    pub records_rebuilt: u64,
    /// Data records no generation used.
    pub records_dropped: u64,
}

/// Rewrite the archive with only the data its generations use.
///
/// Data records whose chunks are all still used are copied unchanged; records
/// that are partly used are rebuilt from those chunks, so nothing of a
/// removed generation stays in the file; unused records, old catalogs and
/// superseded indexes are left out. Recovery data is rebuilt with the same
/// setting. The archive id, key slots and data key stay the same.
///
/// The new archive is written next to the old one, read back and verified
/// in full, and compared generation by generation with the old one before
/// it replaces it, so a failure at any point leaves the original untouched.
pub fn compact(path: &Path, creds: &[Credential], opts: &WriteOptions) -> Result<CompactSummary> {
    rewrite(path, creds, opts, None)
}

/// [`compact`], writing `header` (the same archive id and data key, other key
/// slots) instead of the current header. Used to change key slots.
pub(crate) fn rewrite(
    path: &Path,
    creds: &[Credential],
    opts: &WriteOptions,
    header: Option<crate::format::Header>,
) -> Result<CompactSummary> {
    let original = OpenOptions::new().read(true).write(true).open(path).at(path)?;
    // Hold the lock until the new file has replaced this one.
    lock_exclusive(&original).at(path)?;
    let archive = Archive::open(path, creds)?;
    let index = archive.index().clone();
    let mut gens = index.generations.clone();
    gens.sort_by_key(|g| g.number);
    let mut summary = CompactSummary { bytes_before: archive.file_len(), ..Default::default() };

    // Every catalog of every generation, and the chunks they use.
    let mut catalogs: Vec<(u64, Vec<Vec<Entry>>)> = Vec::new();
    let mut used: HashMap<u64, BTreeSet<u32>> = HashMap::new();
    for g in &gens {
        let mut cats = Vec::new();
        for &c in &g.catalogs {
            let (cg, entries) = archive.catalog(c)?;
            if cg != g.number {
                return Err(Error::corrupt("catalog generation mismatch"));
            }
            for e in &entries {
                for s in &e.segments {
                    if let Segment::Chunk(r) = s {
                        used.entry(r.block).or_default().insert(r.idx);
                    }
                }
            }
            cats.push(entries);
        }
        catalogs.push((g.number, cats));
    }

    let data: Vec<&RecordInfo> =
        index.records.iter().filter(|r| r.rtype == RecordType::Data && r.data.is_some()).collect();
    let whole = |r: &RecordInfo| {
        let n = r.data.as_ref().map_or(0, |d| d.chunks.len());
        used.get(&r.seq).is_some_and(|s| s.len() == n)
    };
    // Chunks of the records copied unchanged, so rebuilt blocks reuse them.
    let mut dedup = HashMap::new();
    for r in data.iter().filter(|r| whole(r)) {
        for (i, (id, len)) in r.data.as_ref().expect("data record").chunks.iter().enumerate() {
            dedup.insert(*id, ChunkRef { block: r.seq, idx: i as u32, len: *len });
        }
    }

    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let tmp = crate::tmp::NamedTempFile::new_in(&dir, ".lode-compact-").at(&dir)?;
    let mut file = tmp.as_file().try_clone()?;
    let header = header.unwrap_or_else(|| archive.header().clone());
    if header.archive_id != archive.header().archive_id || header.encrypted() != archive.header().encrypted() {
        return Err(Error::InvalidArgument("a rewrite keeps the archive id and its encryption".into()));
    }
    let header_bytes = header.encode();
    if header_bytes.len() > crate::format::MAX_HEADER_LEN {
        return Err(Error::InvalidArgument("too many key slots for the archive header".into()));
    }
    file.write_all(&header_bytes)?;
    let sink: Box<dyn Write + Send> = Box::new(BufWriter::with_capacity(8 << 20, file.try_clone()?));
    let latest = gens.last().map_or(1, |g| g.number);
    let total: u64 = data.iter().map(|r| r.data.as_ref().map_or(0, |d| d.raw_len)).sum();
    if let Some(p) = &opts.progress {
        p.total_bytes.store(total, std::sync::atomic::Ordering::Relaxed);
        p.set_stage(Stage::Files, 0);
    }
    let mut engine = Engine::start(
        sink,
        header_bytes.len() as u64,
        Arc::new(archive.keys().clone()),
        archive.header().archive_id,
        opts,
        total,
        index.next_seq,
        latest,
        dedup,
        HashMap::new(),
    );

    // Data: copy, rebuild or drop each record, in file order.
    let raw = File::open(path).at(path)?;
    let mut moved: HashMap<(u64, u32), ChunkRef> = HashMap::new();
    for r in &data {
        engine.check_cancel()?;
        let d = r.data.as_ref().expect("data record");
        if let Some(p) = &opts.progress {
            p.bytes_read.fetch_add(d.raw_len, std::sync::atomic::Ordering::Relaxed);
        }
        let Some(idxs) = used.get(&r.seq) else {
            summary.records_dropped += 1;
            continue;
        };
        if idxs.len() == d.chunks.len() {
            let mut bytes = vec![0u8; r.len as usize];
            raw.read_exact_at(&mut bytes, r.offset)?;
            let (head, payload) = bytes.split_at(crate::format::RECORD_HEADER_LEN);
            crate::format::check_record(head, payload)?;
            engine.copy_record(r, bytes)?;
            summary.records_copied += 1;
            continue;
        }
        // Partly used: rebuild from the used chunks (each verified against its
        // identifier while the block is decoded).
        let block = archive.load_block(r.seq)?;
        let class = class_of(d.codec, d.filter);
        for &i in idxs {
            let len = d.chunks.get(i as usize).ok_or_else(|| Error::corrupt("chunk index out of range"))?.1;
            let new = engine.emit_chunk(block.chunk(i, len)?, class)?;
            moved.insert((r.seq, i), new);
        }
        summary.records_rebuilt += 1;
    }
    engine.seal_all()?;

    // Catalogs, with chunk references moved to their new blocks.
    let mut new_gens = Vec::with_capacity(gens.len());
    for (g, (number, cats)) in gens.iter().zip(catalogs) {
        debug_assert_eq!(g.number, number);
        let mut seqs = Vec::with_capacity(cats.len());
        for mut entries in cats {
            for e in &mut entries {
                for s in &mut e.segments {
                    if let Segment::Chunk(c) = s {
                        if let Some(n) = moved.get(&(c.block, c.idx)) {
                            *c = *n;
                        }
                    }
                }
            }
            seqs.push(engine.write_catalog(number, &entries)?);
        }
        new_gens.push(Generation { catalogs: seqs, ..g.clone() });
    }
    let new_index = Index { generations: new_gens, records: Vec::new(), next_seq: index.next_seq };
    let (sink, trailer, _) = engine.finish(new_index, None, &header_bytes)?;
    drop(sink);
    let ppm = crate::recovery::ppm(&original)?;
    stage(opts, Stage::Saving, 0);
    file.sync_data()?;
    let mut end = trailer.protected_len;
    if let Some(ppm) = ppm {
        end += protect(&mut file, &trailer, ppm, opts)? + TRAILER_LEN as u64;
    }
    file.sync_all()?;
    summary.bytes_after = end;

    // Read the new archive back: every record must verify, and every
    // generation must show the same entries with the same contents.
    stage(opts, Stage::Checking, end);
    // Opened with the data key: the key slots may have changed.
    let fresh = Archive::open(tmp.path(), &archive.credentials())?;
    if fresh.header() != &header {
        return Err(Error::corrupt("the new header did not read back; the original is unchanged"));
    }
    let report = crate::verify::verify(&fresh, opts.progress.as_ref().map(|p| &p.stage_done))?;
    if !report.ok() {
        return Err(Error::corrupt("the compacted archive did not verify; the original is unchanged"));
    }
    let (ids_a, ids_b) = (chunk_ids(&archive), chunk_ids(&fresh));
    let same = |x: &Entry, y: &Entry| {
        let content = |e: &Entry,
                       ids: &HashMap<(u64, u32), crate::format::ChunkId>|
         -> Option<Vec<(u64, Option<crate::format::ChunkId>)>> {
            e.segments
                .iter()
                .map(|s| match s {
                    Segment::Chunk(c) => ids.get(&(c.block, c.idx)).map(|id| (u64::from(c.len), Some(*id))),
                    Segment::Hole(n) => Some((*n, None)),
                })
                .collect()
        };
        let (mut x2, mut y2) = (x.clone(), y.clone());
        x2.segments.clear();
        y2.segments.clear();
        x2 == y2 && content(x, &ids_a).is_some() && content(x, &ids_a) == content(y, &ids_b)
    };
    for g in &gens {
        // Same entries, same metadata, and the same chunks (by their content
        // identifiers) in the same order: identical contents.
        let (a, b) = (archive.view(Some(g.number))?, fresh.view(Some(g.number))?);
        if a.len() != b.len() || a.iter().zip(&b).any(|(x, y)| !same(x, y)) {
            return Err(Error::corrupt(format!(
                "generation {} differs after compaction; the original is unchanged",
                g.number
            )));
        }
    }
    drop(fresh);
    drop(archive);

    // Same permissions as before, then replace the original atomically.
    let perms = original.metadata()?.permissions();
    std::fs::set_permissions(tmp.path(), perms)?;
    tmp.persist(path).map_err(|e| Error::path(path, e))?;
    Ok(summary)
}

/// The content identifier of every chunk, by (record, index in the record).
fn chunk_ids(a: &Archive) -> HashMap<(u64, u32), crate::format::ChunkId> {
    let mut m = HashMap::new();
    for r in &a.index().records {
        if let Some(d) = &r.data {
            for (i, (id, _)) in d.chunks.iter().enumerate() {
                m.insert((r.seq, i as u32), *id);
            }
        }
    }
    m
}

/// The class a rebuilt block is compressed as, from how it was stored.
fn class_of(codec: u8, filter: u8) -> Class {
    match Filter::from_id(filter, 0) {
        Some(Filter::X86) => Class::ExecX86,
        Some(Filter::Arm64) => Class::ExecArm64,
        _ if codec == 0 => Class::Compressed,
        _ => Class::Binary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(number: u64, created: i64) -> Generation {
        Generation { number, created, ..Default::default() }
    }

    #[test]
    fn calendar() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2026, 12, 1), 20_788);
        // Monday 2026-11-30 starts the week of Thursday 2026-12-03.
        assert_eq!(iso_week(2026, 12, 3), days_from_civil(2026, 11, 30));
        assert_eq!(iso_week(2026, 12, 6), days_from_civil(2026, 11, 30));
        assert_ne!(iso_week(2026, 12, 7), days_from_civil(2026, 11, 30));
    }

    #[test]
    fn keep_last_and_remove() {
        let gens: Vec<_> = (1..=5).map(|n| g(n, n as i64 * 1000)).collect();
        let p = plan(&gens, &Retention { keep_last: 2, ..Default::default() }).unwrap();
        assert_eq!((p.keep, p.remove), (vec![4, 5], vec![1, 2, 3]));
        let p = plan(&gens, &Retention { remove: vec![2, 4], ..Default::default() }).unwrap();
        assert_eq!((p.keep, p.remove), (vec![1, 3, 5], vec![2, 4]));
        assert!(plan(&gens, &Retention { remove: (1..=5).collect(), ..Default::default() }).is_err());
        assert!(plan(&gens, &Retention { remove: vec![9], ..Default::default() }).is_err());
        assert!(plan(&gens, &Retention::default()).is_err());
        assert!(plan(&gens, &Retention { remove: vec![1], keep_last: 1, ..Default::default() }).is_err());
    }

    #[test]
    fn keep_daily_takes_the_newest_of_each_day() {
        // Noon UTC on consecutive days, two generations on the last day; the
        // daily rule keeps the newest of each of the newest 3 days.
        let day = 86_400;
        let base = days_from_civil(2026, 6, 1) * day + 12 * 3600;
        let gens =
            vec![g(1, base), g(2, base + day), g(3, base + 2 * day), g(4, base + 3 * day), g(5, base + 3 * day + 60)];
        let p = plan(&gens, &Retention { keep_daily: 3, ..Default::default() }).unwrap();
        // Newest first: 5 (day 4), 4 (day 4 again, skipped), 3 (day 3), 2 (day 2).
        assert_eq!((p.keep, p.remove), (vec![2, 3, 5], vec![1, 4]));
    }
}
