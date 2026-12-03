//! Logical verification and salvage of damaged archives.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::catalog::{decode_catalog, DataInfo, Generation, Index, Kind, RecordInfo, Segment};
use crate::crypto::{unlock, Credential, Keys};
use crate::error::{Error, IoContext, Result};
use crate::format::{
    check_record, decode_meta, open_record, DataBody, Header, RecordHeader, RecordType, FILE_MAGIC, MAX_HEADER_LEN,
    RECORD_HEADER_LEN, RECORD_MAGIC,
};
use crate::reader::{read_at, Archive};

/// Result of a full logical verification.
#[derive(Debug, Default, Clone)]
pub struct VerifyReport {
    pub records: u64,
    pub data_blocks: u64,
    pub bytes_verified: u64,
    pub entries: u64,
    /// Human-readable problems (empty = archive is intact).
    pub problems: Vec<String>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Decrypt, decompress and hash-check every record, and check that every file
/// in every generation references existing chunks.
/// `progress`, if given, is increased by the stored size of each record read.
pub fn verify(archive: &Archive, progress: Option<&AtomicU64>) -> Result<VerifyReport> {
    let idx = archive.index();
    let mut rep = VerifyReport { records: idx.records.len() as u64, ..Default::default() };
    // About two blocks per worker (stored and decoded) within the read budget.
    let workers = crate::par::workers_for(crate::par::READ_MEMORY, 2 * archive.max_block_raw());
    let results: Vec<(u64, std::result::Result<u64, String>)> = crate::par::map_with(&idx.records, workers, |r| {
        let res = match r.rtype {
            RecordType::Data => archive.load_block(r.seq).map(|b| b.raw.len() as u64),
            RecordType::Catalog => archive.catalog(r.seq).map(|_| 0),
            RecordType::Index => Ok(0),
        };
        if let Some(p) = progress {
            p.fetch_add(r.len, Ordering::Relaxed);
        }
        (r.seq, res.map_err(|e| e.to_string()))
    });
    let mut bad_blocks = std::collections::HashSet::new();
    for (seq, res) in results {
        match res {
            Ok(n) => {
                rep.bytes_verified += n;
                if n > 0 {
                    rep.data_blocks += 1;
                }
            }
            Err(e) => {
                bad_blocks.insert(seq);
                rep.problems.push(format!("record {seq}: {e}"));
            }
        }
    }
    // Every entry of every generation must reference valid chunks.
    let tables: HashMap<u64, &DataInfo> =
        idx.records.iter().filter_map(|r| r.data.as_ref().map(|d| (r.seq, d))).collect();
    for g in &idx.generations {
        for &c in &g.catalogs {
            let Ok((_, entries)) = archive.catalog(c) else {
                continue; // already reported
            };
            for e in entries {
                rep.entries += 1;
                for s in &e.segments {
                    if let Segment::Chunk(r) = s {
                        let ok = tables
                            .get(&r.block)
                            .and_then(|d| d.chunks.get(r.idx as usize))
                            .is_some_and(|c| c.1 == r.len);
                        if !ok {
                            rep.problems.push(format!(
                                "generation {}: {} references a missing chunk",
                                g.number,
                                e.path_lossy()
                            ));
                            break;
                        }
                        if bad_blocks.contains(&r.block) {
                            rep.problems.push(format!(
                                "generation {}: {} is damaged (block {})",
                                g.number,
                                e.path_lossy(),
                                r.block
                            ));
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(rep)
}

// ---------------------------------------------------------------------------
// Salvage

#[derive(Debug, Default, Clone)]
pub struct SalvageReport {
    pub records_found: u64,
    pub data_blocks: u64,
    pub catalogs: u64,
    pub used_index: bool,
    pub notes: Vec<String>,
}

fn find_all(hay: &[u8], needle: &[u8; 8], mut f: impl FnMut(usize)) {
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        match hay[i..].iter().position(|&b| b == needle[0]) {
            None => return,
            Some(p) => {
                i += p;
                if hay[i..].starts_with(needle) {
                    f(i);
                }
                i += 1;
            }
        }
    }
}

fn salvage_header(file: &File, len: u64) -> Result<Header> {
    if let Ok(b) = read_at(file, 0, (len.min(MAX_HEADER_LEN as u64)) as usize) {
        if let Ok(h) = Header::decode(&b) {
            return Ok(h);
        }
    }
    // Look for the header copy anywhere in the file.
    const WIN: u64 = 8 << 20;
    let mut start = 0u64;
    let mut found = None;
    while start < len && found.is_none() {
        let n = (len - start).min(WIN + MAX_HEADER_LEN as u64) as usize;
        let buf = read_at(file, start, n)?;
        find_all(&buf[..n.min(WIN as usize)], &FILE_MAGIC, |i| {
            if found.is_none() {
                if let Ok(h) = Header::decode(&buf[i..]) {
                    found = Some(h);
                }
            }
        });
        start += WIN;
    }
    found.ok_or_else(|| Error::corrupt("no intact archive header found"))
}

/// Scan a damaged archive for intact records and build an [`Archive`] from
/// whatever survived. Extract from it with `keep_going` enabled.
pub fn salvage(path: &Path, creds: &[Credential]) -> Result<(Archive, SalvageReport)> {
    let file = File::open(path).at(path)?;
    let len = file.metadata()?.len();
    let header = salvage_header(&file, len)?;
    let keys = if header.encrypted() {
        Keys::from_data_key(&unlock(&header.slots, creds, &header.archive_id)?)
    } else {
        Keys::plain()
    };
    let mut rep = SalvageReport::default();

    // Find candidate record headers.
    let mut found: Vec<(u64, RecordHeader)> = Vec::new();
    const WIN: u64 = 16 << 20;
    let mut start = 0u64;
    while start < len {
        let n = (len - start).min(WIN + RECORD_HEADER_LEN as u64) as usize;
        let buf = read_at(&file, start, n)?;
        let limit = n.min(WIN as usize);
        find_all(&buf[..limit.min(buf.len())], &RECORD_MAGIC, |i| {
            if i + RECORD_HEADER_LEN <= buf.len() {
                if let Ok(rh) = RecordHeader::parse(&buf[i..i + RECORD_HEADER_LEN]) {
                    let off = start + i as u64;
                    if off.checked_add(rh.total_len()).is_some_and(|e| e <= len) {
                        found.push((off, rh));
                    }
                }
            }
        });
        start += WIN;
    }

    // Validate candidates (keyless hash check), keeping one per sequence number.
    let valid: Vec<(u64, RecordHeader)> = crate::par::map(&found, |&(off, rh)| {
        let buf = read_at(&file, off, rh.total_len() as usize).ok()?;
        check_record(&buf[..RECORD_HEADER_LEN], &buf[RECORD_HEADER_LEN..]).ok()?;
        Some((off, rh))
    })
    .into_iter()
    .flatten()
    .collect();
    rep.records_found = valid.len() as u64;

    let mut records: BTreeMap<u64, RecordInfo> = BTreeMap::new();
    let mut best_index: Option<(u64, Index)> = None;
    let mut catalogs: Vec<(u64, u64)> = Vec::new(); // (generation, seq)
    for (off, rh) in valid {
        let buf = read_at(&file, off, rh.total_len() as usize)?;
        let Ok((_, body)) =
            open_record(&buf[..RECORD_HEADER_LEN], &buf[RECORD_HEADER_LEN..], &keys, &header.archive_id)
        else {
            continue; // belongs to another archive or was tampered with
        };
        let data = match rh.rtype {
            RecordType::Data => match DataBody::decode(&body) {
                Ok(db) => {
                    rep.data_blocks += 1;
                    Some(DataInfo {
                        raw_len: db.raw_len,
                        codec: db.codec.id().0,
                        filter: db.filter.id().0,
                        chunks: db.chunks,
                    })
                }
                Err(_) => continue,
            },
            RecordType::Catalog => {
                match decode_meta(&body).and_then(|raw| decode_catalog(&raw)) {
                    Ok((g, _)) => {
                        rep.catalogs += 1;
                        catalogs.push((g, rh.seq));
                    }
                    Err(_) => continue,
                }
                None
            }
            RecordType::Index => {
                if let Ok(ix) = decode_meta(&body).and_then(|raw| Index::decode(&raw)) {
                    if best_index.as_ref().is_none_or(|(s, _)| rh.seq > *s) {
                        best_index = Some((rh.seq, ix));
                    }
                }
                continue;
            }
        };
        records.entry(rh.seq).or_insert(RecordInfo {
            rtype: rh.rtype,
            seq: rh.seq,
            offset: off,
            len: rh.total_len(),
            hash: rh.hash,
            data,
        });
    }

    let generations = match &best_index {
        Some((_, ix)) => {
            rep.used_index = true;
            let mut gens = ix.generations.clone();
            for g in &mut gens {
                let before = g.catalogs.len();
                g.catalogs.retain(|c| records.contains_key(c));
                if g.catalogs.len() < before {
                    rep.notes.push(format!(
                        "generation {}: {} of {} catalogs lost",
                        g.number,
                        before - g.catalogs.len(),
                        before
                    ));
                }
            }
            // Catalogs newer than the index (interrupted append).
            let known: std::collections::HashSet<u64> = gens.iter().flat_map(|g| g.catalogs.iter().copied()).collect();
            let mut extra: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for &(g, s) in &catalogs {
                if !known.contains(&s) {
                    extra.entry(g).or_default().push(s);
                }
            }
            for (g, mut seqs) in extra {
                seqs.sort_unstable();
                rep.notes.push(format!("recovered {} catalog(s) of unfinished generation {g}", seqs.len()));
                match gens.iter_mut().find(|x| x.number == g) {
                    Some(x) => x.catalogs.extend(seqs),
                    None => gens.push(Generation {
                        number: g,
                        replace: false,
                        created: 0,
                        label: "salvaged".into(),
                        catalogs: seqs,
                    }),
                }
            }
            gens
        }
        None => {
            rep.notes.push("no index survived; rebuilt from catalogs".into());
            let mut by_gen: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for (g, s) in catalogs {
                by_gen.entry(g).or_default().push(s);
            }
            by_gen
                .into_iter()
                .map(|(number, mut catalogs)| {
                    catalogs.sort_unstable();
                    Generation { number, replace: false, created: 0, label: "salvaged".into(), catalogs }
                })
                .collect()
        }
    };
    let next_seq = records.keys().max().map_or(0, |m| m + 1);
    let index = Index { generations, records: records.into_values().collect(), next_seq };
    let archive = Archive::from_parts(file, path, len, header, keys, index)?;
    Ok((archive, rep))
}

/// Paths of entries whose content references blocks that are unavailable.
pub fn missing_content(archive: &Archive, entries: &[crate::catalog::Entry]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e.kind() == Kind::File)
        .filter(|e| {
            e.segments.iter().any(|s| match s {
                Segment::Chunk(r) => archive.record(r.block).is_err(),
                Segment::Hole(_) => false,
            })
        })
        .map(|e| e.path_lossy())
        .collect()
}
