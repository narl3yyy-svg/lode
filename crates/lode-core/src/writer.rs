//! Creating archives and appending to them.
//!
//! The pipeline:
//!
//! ```text
//!  producer thread                    N worker threads          writer thread
//!  scan → read → chunk → hash   ──►  classify-aware codec  ──►  append records,
//!  → dedup → pack per-class           selection, compress,       remember offsets
//!    blocks, emit catalogs            encrypt, hash
//! ```
//!
//! Channels are bounded, so memory use is bounded by roughly
//! `(2 × workers + classes) × block size` regardless of input size.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::zeroize::Zeroizing;

use crate::catalog::{encode_catalog, ChunkRef, DataInfo, Entry, Generation, Index, Kind, RecordInfo, Segment};
use crate::chunker::{ChunkParams, Chunker};
use crate::classify::{classify, Class};
use crate::codec::encode_block_owned;
use crate::crypto::{random_array, Credential, DataKey, KdfParams, KeySlot, Keys, PublicKey};
use crate::error::{Error, IoContext, Result};
use crate::format::{
    build_data_record, build_record, encode_meta, ChunkId, DataBody, Header, RecordType, Trailer, FLAG_ENCRYPTED,
    FORMAT_VERSION, TRAILER_LEN,
};
use crate::reader::Archive;
use crate::recovery;
use crate::scan::{scan, ScanItem, ScanOptions};
use crate::sys;

/// Live counters for progress display. All fields are updated atomically.
///
/// The byte and file counters describe the main work ([`Stage::Files`]).
/// Steps before or after it (unpacking another format, adding recovery
/// data, saving, checking) set [`Progress::stage`] and count through
/// `stage_done` of `stage_total` instead, so a display never sits at 100 %
/// while work is still going on.
#[derive(Debug, Default)]
pub struct Progress {
    pub total_files: AtomicU64,
    pub total_bytes: AtomicU64,
    pub files_done: AtomicU64,
    pub bytes_read: AtomicU64,
    pub bytes_written: AtomicU64,
    /// The current [`Stage`], as its `u8` value.
    pub stage: AtomicU8,
    pub stage_done: AtomicU64,
    /// 0 when the length of the stage is not known.
    pub stage_total: AtomicU64,
}

/// What a long operation is doing now; see [`Progress::stage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    /// Reading, compressing or writing files: the byte counters.
    Files = 0,
    /// Decompressing an archive in another format (counts its bytes read).
    Unpacking = 1,
    /// Computing recovery data (counts protected bytes processed).
    Recovery = 2,
    /// Waiting for the disk to confirm the data is stored (no count).
    Saving = 3,
    /// Reading a new archive back and checking it (counts its bytes).
    Checking = 4,
}

impl Stage {
    /// What the stage is doing, for a progress display.
    pub fn label(self) -> &'static str {
        match self {
            Stage::Files => "Working",
            Stage::Unpacking => "Unpacking",
            Stage::Recovery => "Adding recovery data",
            Stage::Saving => "Saving to disk",
            Stage::Checking => "Checking the new archive",
        }
    }
}

impl Progress {
    pub fn stage(&self) -> Stage {
        match self.stage.load(Ordering::Relaxed) {
            1 => Stage::Unpacking,
            2 => Stage::Recovery,
            3 => Stage::Saving,
            4 => Stage::Checking,
            _ => Stage::Files,
        }
    }

    /// Start `stage`, `total` long (0 if unknown), with its count at zero.
    pub fn set_stage(&self, stage: Stage, total: u64) {
        self.stage_done.store(0, Ordering::Relaxed);
        self.stage_total.store(total, Ordering::Relaxed);
        self.stage.store(stage as u8, Ordering::Release);
    }
}

/// Options for [`create`] and [`append`].
#[derive(Clone)]
pub struct WriteOptions {
    /// Worker threads (0 = number of CPUs).
    pub threads: usize,
    /// Approximate memory budget for in-flight blocks, in bytes.
    pub memory_limit: usize,
    pub chunk: ChunkParams,
    /// Target uncompressed size of a solid block (0 = the default, 16 MiB).
    pub block_size: usize,
    /// Recovery data as parts per million of the archive (0 disables).
    pub recovery_ppm: u32,
    pub passwords: Vec<Zeroizing<Vec<u8>>>,
    pub recipients: Vec<PublicKey>,
    pub kdf: KdfParams,
    pub scan: ScanOptions,
    pub label: String,
    /// Re-read files even if size, mtime, ctime and inode are unchanged
    /// (append only).
    pub rehash: bool,
    pub progress: Option<Arc<Progress>>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            threads: 0,
            memory_limit: 2 << 30,
            chunk: ChunkParams::default(),
            block_size: 0,
            recovery_ppm: 30_000,
            passwords: Vec::new(),
            recipients: Vec::new(),
            kdf: KdfParams::default(),
            scan: ScanOptions::default(),
            label: String::new(),
            rehash: false,
            progress: None,
            cancel: None,
        }
    }
}

impl WriteOptions {
    fn threads_wanted(&self) -> usize {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        if self.threads == 0 {
            cpus
        } else {
            self.threads
        }
    }

    /// Target block size for `input` bytes of file data. Each block is
    /// compressed by one thread, so smaller inputs get smaller blocks (down to
    /// 4 MiB) to keep every thread busy; from about 16 MiB per thread on,
    /// blocks are 16 MiB, where zstd gains next to nothing from larger ones.
    fn block_target(&self, input: u64) -> usize {
        if self.block_size > 0 {
            return self.block_size.clamp(1 << 20, 128 << 20);
        }
        let per_thread = input / self.threads_wanted() as u64;
        usize::try_from(per_thread).unwrap_or(usize::MAX).clamp(4 << 20, 16 << 20)
    }

    fn workers(&self, block: usize) -> usize {
        let per_worker = 3 * block + (64 << 20);
        self.threads_wanted().min((self.memory_limit / per_worker).max(1)).max(1)
    }
}

/// Where a new archive goes.
#[derive(Debug, Clone)]
pub enum Output {
    /// Written to a temporary file next to the target, renamed into place only
    /// once complete, so a failed or interrupted run never leaves a broken
    /// archive behind.
    Path { path: PathBuf, overwrite: bool },
    /// Streamed. Recovery data cannot be added to a stream (use
    /// `lode protect` on the saved file later).
    Writer,
}

/// What was done.
#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub generation: u64,
    pub files: u64,
    pub dirs: u64,
    pub others: u64,
    /// Logical bytes of all file contents (holes excluded).
    pub input_bytes: u64,
    /// Bytes that were new after deduplication.
    pub new_bytes: u64,
    /// Bytes that deduplicated against earlier data.
    pub dedup_bytes: u64,
    /// Bytes reused from the previous generation without reading.
    pub unchanged_bytes: u64,
    /// Compressed data payload written.
    pub stored_bytes: u64,
    pub archive_bytes: u64,
    pub recovery_bytes: u64,
    pub warnings: Vec<String>,
    /// The data key of a newly created encrypted archive, so the caller can
    /// read it back (for example to verify it) with
    /// [`Credential::DataKey`] even when only a public key was given. Never
    /// written anywhere; drop it when done.
    pub data_key: Option<DataKey>,
}

// ---------------------------------------------------------------------------

enum Job {
    Data {
        seq: u64,
        class: Class,
        raw: Vec<u8>,
        chunks: Vec<(ChunkId, u32)>,
    },
    Meta {
        seq: u64,
        rtype: RecordType,
        raw: Vec<u8>,
    },
    /// An existing record, written unchanged (compaction).
    Raw {
        seq: u64,
        rtype: RecordType,
        bytes: Vec<u8>,
        data: Option<(u64, u8, u8)>,
    },
}

struct WriteMsg {
    seq: u64,
    rtype: RecordType,
    bytes: Vec<u8>,
    data: Option<(u64, u8, u8)>,
}

struct OpenBlock {
    seq: u64,
    raw: Vec<u8>,
    chunks: Vec<(ChunkId, u32)>,
}

struct WriterOut {
    sink: Box<dyn Write + Send>,
    offset: u64,
    records: Vec<RecordInfo>,
}

pub(crate) struct Engine {
    keys: Arc<Keys>,
    archive_id: [u8; 16],
    chunker: Chunker,
    block_target: usize,
    dedup: HashMap<ChunkId, ChunkRef>,
    next_seq: u64,
    open: Vec<Option<OpenBlock>>,
    chunk_tables: HashMap<u64, Vec<(ChunkId, u32)>>,
    generation: u64,
    catalog: Vec<Entry>,
    catalog_bytes: usize,
    catalogs: Vec<u64>,
    job_tx: Option<SyncSender<Job>>,
    workers: Vec<JoinHandle<Result<()>>>,
    writer: Option<JoinHandle<Result<WriterOut>>>,
    failed: Arc<AtomicBool>,
    buf: Vec<u8>,
    prev: HashMap<Vec<u8>, Entry>,
    rehash: bool,
    summary: Summary,
    progress: Arc<Progress>,
    cancel: Option<Arc<AtomicBool>>,
}

const CATALOG_FLUSH_BYTES: usize = 4 << 20;

impl Engine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        sink: Box<dyn Write + Send>,
        offset: u64,
        keys: Arc<Keys>,
        archive_id: [u8; 16],
        opts: &WriteOptions,
        input_bytes: u64,
        next_seq: u64,
        generation: u64,
        dedup: HashMap<ChunkId, ChunkRef>,
        prev: HashMap<Vec<u8>, Entry>,
    ) -> Self {
        let block_target = opts.block_target(input_bytes);
        let nworkers = opts.workers(block_target);
        let (job_tx, job_rx) = sync_channel::<Job>(nworkers);
        let (wr_tx, wr_rx) = sync_channel::<WriteMsg>(nworkers);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let failed = Arc::new(AtomicBool::new(false));
        let progress = opts.progress.clone().unwrap_or_default();

        let mut workers = Vec::with_capacity(nworkers);
        for _ in 0..nworkers {
            let rx = Arc::clone(&job_rx);
            let tx = wr_tx.clone();
            let keys = Arc::clone(&keys);
            let failed = Arc::clone(&failed);
            workers.push(std::thread::spawn(move || {
                let r = worker(rx, tx, keys, archive_id);
                if r.is_err() {
                    failed.store(true, Ordering::SeqCst);
                }
                r
            }));
        }
        drop(wr_tx);
        let wprogress = Arc::clone(&progress);
        let wfailed = Arc::clone(&failed);
        let writer = std::thread::spawn(move || {
            let r = writer_thread(sink, offset, wr_rx, wprogress);
            if r.is_err() {
                wfailed.store(true, Ordering::SeqCst);
            }
            r
        });

        Self {
            keys: Arc::clone(&keys),
            archive_id,
            chunker: Chunker::new(keys.gear_seed(), opts.chunk),
            block_target,
            dedup,
            next_seq,
            open: (0..Class::ALL.len()).map(|_| None).collect(),
            chunk_tables: HashMap::new(),
            generation,
            catalog: Vec::new(),
            catalog_bytes: 0,
            catalogs: Vec::new(),
            job_tx: Some(job_tx),
            workers,
            writer: Some(writer),
            failed,
            buf: vec![0u8; (opts.chunk.max * 2).max(4 << 20)],
            prev,
            rehash: opts.rehash,
            summary: Summary { generation, ..Default::default() },
            progress,
            cancel: opts.cancel.clone(),
        }
    }

    fn seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq += 1;
        s
    }

    fn send(&mut self, job: Job) -> Result<()> {
        if self.failed.load(Ordering::SeqCst) {
            return self.abort();
        }
        let tx = self.job_tx.as_ref().expect("engine running");
        if tx.send(job).is_err() {
            return self.abort();
        }
        Ok(())
    }

    /// A worker or the writer failed: shut down and surface its error.
    fn abort(&mut self) -> Result<()> {
        self.job_tx = None;
        let mut first: Option<Error> = None;
        for w in self.workers.drain(..) {
            if let Ok(Err(e)) = w.join() {
                first.get_or_insert(e);
            }
        }
        if let Some(w) = self.writer.take() {
            if let Ok(Err(e)) = w.join() {
                first.get_or_insert(e);
            }
        }
        Err(first.unwrap_or_else(|| Error::Io(io::Error::other("archive pipeline stopped"))))
    }

    pub(crate) fn check_cancel(&self) -> Result<()> {
        if let Some(c) = &self.cancel {
            if c.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }

    /// Copy an existing record unchanged, keeping its sequence number. Its
    /// encryption binds the archive id and the record header (type, sequence
    /// number, length), not the offset, so it stays valid in a new file.
    pub(crate) fn copy_record(&mut self, info: &RecordInfo, bytes: Vec<u8>) -> Result<()> {
        let data = info.data.as_ref().map(|d| {
            self.chunk_tables.insert(info.seq, d.chunks.clone());
            (d.raw_len, d.codec, d.filter)
        });
        self.send(Job::Raw { seq: info.seq, rtype: info.rtype, bytes, data })
    }

    /// Write a catalog of generation `generation`; returns its sequence number.
    pub(crate) fn write_catalog(&mut self, generation: u64, entries: &[Entry]) -> Result<u64> {
        let raw = encode_catalog(generation, entries);
        let seq = self.seq();
        self.send(Job::Meta { seq, rtype: RecordType::Catalog, raw })?;
        Ok(seq)
    }

    /// Seal every open block.
    pub(crate) fn seal_all(&mut self) -> Result<()> {
        for c in Class::ALL {
            self.seal(c)?;
        }
        Ok(())
    }

    fn seal(&mut self, class: Class) -> Result<()> {
        if let Some(b) = self.open[class.index()].take() {
            self.chunk_tables.insert(b.seq, b.chunks.clone());
            self.send(Job::Data { seq: b.seq, class, raw: b.raw, chunks: b.chunks })?;
            // Write file metadata alongside the data it describes, so a
            // truncated archive keeps the names of everything that survived.
            self.flush_catalog()?;
        }
        Ok(())
    }

    pub(crate) fn emit_chunk(&mut self, data: &[u8], class: Class) -> Result<ChunkRef> {
        let len = data.len() as u32;
        let id = self.keys.chunk_id(data);
        if let Some(r) = self.dedup.get(&id) {
            if r.len == len {
                self.summary.dedup_bytes += u64::from(len);
                return Ok(*r);
            }
        }
        self.summary.new_bytes += u64::from(len);
        if self.open[class.index()].is_none() {
            let seq = self.seq();
            self.open[class.index()] = Some(OpenBlock {
                seq,
                raw: Vec::with_capacity(self.block_target + self.chunker.params().max),
                chunks: Vec::new(),
            });
        }
        let b = self.open[class.index()].as_mut().expect("just opened");
        let r = ChunkRef { block: b.seq, idx: b.chunks.len() as u32, len };
        b.raw.extend_from_slice(data);
        b.chunks.push((id, len));
        let full = b.raw.len() >= self.block_target;
        self.dedup.insert(id, r);
        if full {
            self.seal(class)?;
        }
        Ok(r)
    }

    /// Chunk everything `reader` yields, appending segments. Returns bytes read.
    fn chunk_stream(
        &mut self,
        reader: &mut dyn Read,
        class: &mut Option<Class>,
        segs: &mut Vec<Segment>,
    ) -> Result<u64> {
        let mut buf = std::mem::take(&mut self.buf);
        let r = self.chunk_stream_inner(reader, class, segs, &mut buf);
        self.buf = buf;
        r
    }

    fn chunk_stream_inner(
        &mut self,
        reader: &mut dyn Read,
        class: &mut Option<Class>,
        segs: &mut Vec<Segment>,
        buf: &mut [u8],
    ) -> Result<u64> {
        let max = self.chunker.params().max;
        let mut filled = 0usize;
        let mut eof = false;
        let mut total = 0u64;
        loop {
            while !eof && filled < buf.len() {
                match reader.read(&mut buf[filled..]) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        filled += n;
                        total += n as u64;
                        self.progress.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(Error::Io(e)),
                }
            }
            if class.is_none() && filled > 0 {
                *class = Some(classify(&buf[..filled.min(64 * 1024)]));
            }
            let c = class.unwrap_or(Class::Binary);
            let mut pos = 0usize;
            while filled - pos >= max || (eof && pos < filled) {
                let mut n = self.chunker.next_cut(&buf[pos..filled]);
                let last = eof && pos + n == filled;
                if c == Class::ExecArm64 && !last && n % 4 != 0 {
                    n -= n % 4; // keep instructions 4-byte aligned within chunks
                }
                let r = self.emit_chunk(&buf[pos..pos + n], c)?;
                segs.push(Segment::Chunk(r));
                pos += n;
            }
            buf.copy_within(pos..filled, 0);
            filled -= pos;
            if eof && filled == 0 {
                return Ok(total);
            }
            self.check_cancel()?;
        }
    }

    fn reusable(&self, e: &Entry) -> Option<Vec<Segment>> {
        if self.rehash {
            return None;
        }
        let p = self.prev.get(&e.path)?;
        let same = p.kind() == Kind::File
            && p.size == e.size
            && p.mtime == e.mtime
            && p.ctime == e.ctime
            && p.ino == e.ino
            && p.dev == e.dev;
        same.then(|| p.segments.clone())
    }

    fn add_file(&mut self, item: &ScanItem) -> Result<Option<Entry>> {
        let mut e = item.entry.clone();
        if let Some(segs) = self.reusable(&e) {
            self.summary.unchanged_bytes += e.size;
            self.progress.bytes_read.fetch_add(e.size, Ordering::Relaxed);
            e.segments = segs;
            return Ok(Some(e));
        }
        let open = |noatime: bool| {
            let mut flags = sys::c::O_NOFOLLOW;
            if noatime {
                flags |= sys::c::O_NOATIME;
            }
            OpenOptions::new().read(true).custom_flags(flags).open(&item.source)
        };
        let mut file = match open(true).or_else(|_| open(false)) {
            Ok(f) => f,
            Err(err) => {
                self.summary.warnings.push(format!("{}: cannot read: {err}", item.source.display()));
                return Ok(None);
            }
        };
        let md = file.metadata().at(&item.source)?;
        if !md.is_file() || md.ino() != e.ino || md.dev() != e.dev {
            self.summary.warnings.push(format!("{}: replaced while archiving, skipped", item.source.display()));
            return Ok(None);
        }
        let mut class = None;
        let mut segs = Vec::new();
        let extents = if item.sparse_hint { sys::data_extents(file.as_fd(), md.size()) } else { None };
        let mut logical = 0u64;
        match extents {
            Some(ext) => {
                for (off, len) in ext {
                    if off > logical {
                        segs.push(Segment::Hole(off - logical));
                        // Holes are not read, but count towards the file's size.
                        self.progress.bytes_read.fetch_add(off - logical, Ordering::Relaxed);
                    }
                    file.seek(SeekFrom::Start(off)).at(&item.source)?;
                    let mut r = (&mut file).take(len);
                    let got = self.chunk_stream(&mut r, &mut class, &mut segs)?;
                    logical = off + got;
                    if got < len {
                        break; // file shrank
                    }
                }
                if logical < md.size() {
                    segs.push(Segment::Hole(md.size() - logical));
                    self.progress.bytes_read.fetch_add(md.size() - logical, Ordering::Relaxed);
                    logical = md.size();
                }
            }
            None => {
                // Read at most the size seen by stat, like tar: a file that
                // keeps growing (a live log, or the archive itself) cannot make
                // us read forever. Growth is reported below.
                let mut limited = (&mut file).take(md.size());
                logical = self.chunk_stream(&mut limited, &mut class, &mut segs)?;
                let mut probe = [0u8; 1];
                if logical == md.size() && matches!(file.read(&mut probe), Ok(1)) {
                    self.summary.warnings.push(format!(
                        "{}: file grew while being archived; stored the first {logical} bytes",
                        item.source.display()
                    ));
                }
            }
        }
        if logical != e.size {
            self.summary.warnings.push(format!(
                "{}: size changed while reading ({} → {logical} bytes)",
                item.source.display(),
                e.size
            ));
        }
        e.size = logical;
        e.segments = segs;
        Ok(Some(e))
    }

    fn push_entry(&mut self, e: Entry) -> Result<()> {
        match e.kind() {
            Kind::File | Kind::Hardlink => self.summary.files += 1,
            Kind::Dir => self.summary.dirs += 1,
            _ => self.summary.others += 1,
        }
        if e.kind() == Kind::File {
            self.summary.input_bytes +=
                e.segments.iter().filter(|s| matches!(s, Segment::Chunk(_))).map(|s| s.len()).sum::<u64>();
        }
        self.catalog_bytes += 64
            + e.path.len()
            + e.segments.len() * 12
            + e.link_target.len()
            + e.xattrs.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
        self.catalog.push(e);
        self.progress.files_done.fetch_add(1, Ordering::Relaxed);
        if self.catalog_bytes >= CATALOG_FLUSH_BYTES {
            self.flush_catalog()?;
        }
        Ok(())
    }

    fn flush_catalog(&mut self) -> Result<()> {
        if self.catalog.is_empty() {
            return Ok(());
        }
        let raw = encode_catalog(self.generation, &self.catalog);
        self.catalog.clear();
        self.catalog_bytes = 0;
        let seq = self.seq();
        self.catalogs.push(seq);
        self.send(Job::Meta { seq, rtype: RecordType::Catalog, raw })
    }

    fn add_items(&mut self, items: &[ScanItem]) -> Result<()> {
        for item in items {
            self.check_cancel()?;
            if item.entry.kind() == Kind::File {
                if let Some(e) = self.add_file(item)? {
                    self.push_entry(e)?;
                }
            } else {
                self.push_entry(item.entry.clone())?;
            }
        }
        Ok(())
    }

    /// Seal everything, wait for the pipeline, then write index, header copy
    /// and trailer.
    /// `new_generation` is `Some((snapshot, label))` to record this run as a
    /// generation; prune and compact write the generations themselves.
    pub(crate) fn finish(
        mut self,
        mut index: Index,
        new_generation: Option<(bool, &str)>,
        header_bytes: &[u8],
    ) -> Result<(Box<dyn Write + Send>, Trailer, Summary)> {
        for c in Class::ALL {
            self.seal(c)?;
        }
        self.flush_catalog()?;
        self.job_tx = None;
        let mut err = None;
        for w in self.workers.drain(..) {
            match w.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    err.get_or_insert(e);
                }
                Err(_) => {
                    err.get_or_insert(Error::Io(io::Error::other("worker thread panicked")));
                }
            }
        }
        let out = match self.writer.take().expect("writer").join() {
            Ok(r) => r,
            Err(_) => Err(Error::Io(io::Error::other("writer thread panicked"))),
        };
        if let Some(e) = err {
            return Err(e);
        }
        let WriterOut { mut sink, mut offset, records } = out?;

        for mut r in records {
            if r.rtype == RecordType::Data {
                let chunks = self
                    .chunk_tables
                    .remove(&r.seq)
                    .ok_or_else(|| Error::Io(io::Error::other("missing chunk table")))?;
                if let Some(d) = r.data.as_mut() {
                    d.chunks = chunks;
                }
                self.summary.stored_bytes += r.len;
            }
            index.records.push(r);
        }
        index.records.sort_by_key(|r| r.offset);
        let created =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        if let Some((replace, label)) = new_generation {
            index.generations.push(Generation {
                number: self.generation,
                replace,
                created,
                label: label.to_string(),
                catalogs: std::mem::take(&mut self.catalogs),
            });
        }
        let index_seq = self.seq();
        index.next_seq = self.next_seq;

        let body = encode_meta(&index.encode())?;
        let rec = build_record(RecordType::Index, index_seq, &body, &self.keys, &self.archive_id)?;
        let index_offset = offset;
        sink.write_all(&rec)?;
        offset += rec.len() as u64;
        let header_copy_offset = offset;
        sink.write_all(header_bytes)?;
        offset += header_bytes.len() as u64;
        let trailer = Trailer {
            archive_id: self.archive_id,
            index_offset,
            index_len: rec.len() as u64,
            header_copy_offset,
            protected_len: offset + TRAILER_LEN as u64,
            recovery_offset: 0,
            recovery_len: 0,
            generation: self.generation,
        };
        sink.write_all(&trailer.encode())?;
        sink.flush()?;
        self.summary.archive_bytes = trailer.protected_len;
        Ok((sink, trailer, std::mem::take(&mut self.summary)))
    }
}

fn worker(
    rx: Arc<Mutex<Receiver<Job>>>,
    tx: SyncSender<WriteMsg>,
    keys: Arc<Keys>,
    archive_id: [u8; 16],
) -> Result<()> {
    loop {
        let job = {
            let guard = rx.lock().map_err(|_| Error::Io(io::Error::other("job queue poisoned")))?;
            guard.recv()
        };
        let Ok(job) = job else { return Ok(()) };
        let msg = match job {
            Job::Data { seq, class, raw, chunks } => {
                let lens: Vec<u32> = chunks.iter().map(|c| c.1).collect();
                let raw_len = raw.len() as u64;
                // A block stored as is becomes the record's data itself.
                let enc = encode_block_owned(raw, &lens, class)?;
                let body = DataBody { codec: enc.codec, filter: enc.filter, raw_len, chunks, data: Vec::new() };
                let bytes = build_data_record(seq, &body, enc.data, &keys, &archive_id)?;
                WriteMsg {
                    seq,
                    rtype: RecordType::Data,
                    bytes,
                    data: Some((raw_len, enc.codec.id().0, enc.filter.id().0)),
                }
            }
            Job::Meta { seq, rtype, raw } => {
                let body = encode_meta(&raw)?;
                let bytes = build_record(rtype, seq, &body, &keys, &archive_id)?;
                WriteMsg { seq, rtype, bytes, data: None }
            }
            Job::Raw { seq, rtype, bytes, data } => WriteMsg { seq, rtype, bytes, data },
        };
        if tx.send(msg).is_err() {
            return Ok(()); // writer stopped; it reports the error
        }
    }
}

fn writer_thread(
    mut sink: Box<dyn Write + Send>,
    mut offset: u64,
    rx: Receiver<WriteMsg>,
    progress: Arc<Progress>,
) -> Result<WriterOut> {
    let mut records = Vec::new();
    for msg in rx {
        sink.write_all(&msg.bytes)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&msg.bytes[32..64]);
        let len = msg.bytes.len() as u64;
        records.push(RecordInfo {
            rtype: msg.rtype,
            seq: msg.seq,
            offset,
            len,
            hash,
            data: msg.data.map(|(raw_len, codec, filter)| DataInfo { raw_len, codec, filter, chunks: Vec::new() }),
        });
        offset += len;
        progress.bytes_written.fetch_add(len, Ordering::Relaxed);
    }
    Ok(WriterOut { sink, offset, records })
}

/// Order items for archiving: metadata-only entries in walk order, then files
/// grouped by extension so similar data lands in the same solid blocks.
fn archive_order(mut items: Vec<ScanItem>) -> Vec<ScanItem> {
    fn key(p: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let name = p.rsplit(|&b| b == b'/').next().unwrap_or(p);
        let ext = match name.iter().rposition(|&b| b == b'.') {
            Some(i) if i > 0 => name[i + 1..].to_ascii_lowercase(),
            _ => Vec::new(),
        };
        (ext, name.to_vec())
    }
    let (mut files, mut rest): (Vec<_>, Vec<_>) = items.drain(..).partition(|i| i.entry.kind() == Kind::File);
    files.sort_by_cached_key(|i| {
        let (ext, name) = key(&i.entry.path);
        (ext, name, i.entry.path.clone())
    });
    rest.append(&mut files);
    rest
}

fn validate(opts: &WriteOptions) -> Result<()> {
    if opts.recovery_ppm > 500_000 {
        return Err(Error::InvalidArgument("recovery data cannot exceed 50%".into()));
    }
    if !opts.passwords.is_empty() {
        opts.kdf.validate()?;
    }
    if opts.passwords.iter().any(|p| p.is_empty()) {
        return Err(Error::InvalidArgument("empty password".into()));
    }
    Ok(())
}

pub(crate) fn stage(opts: &WriteOptions, s: Stage, total: u64) {
    if let Some(p) = &opts.progress {
        p.set_stage(s, total);
    }
}

/// Add recovery data, reporting it as [`Stage::Recovery`].
fn protect(file: &mut File, trailer: &Trailer, opts: &WriteOptions) -> Result<Trailer> {
    stage(opts, Stage::Recovery, trailer.protected_len);
    let done = opts.progress.as_ref().map(|p| &p.stage_done);
    recovery::protect_with_progress(file, trailer, opts.recovery_ppm, done)
}

fn file_bytes(items: &[ScanItem]) -> u64 {
    items.iter().filter(|i| i.entry.kind() == Kind::File).map(|i| i.entry.size).sum()
}

fn set_totals(progress: &Option<Arc<Progress>>, items: &[ScanItem]) {
    if let Some(p) = progress {
        p.total_files.store(items.len() as u64, Ordering::Relaxed);
        p.total_bytes.store(file_bytes(items), Ordering::Relaxed);
        p.set_stage(Stage::Files, 0);
    }
}

/// Create a new archive from `inputs`. With [`Output::Writer`], `sink` must
/// be provided and receives the archive bytes.
pub fn create(
    output: Output,
    sink: Option<Box<dyn Write + Send>>,
    inputs: &[PathBuf],
    opts: &WriteOptions,
) -> Result<Summary> {
    validate(opts)?;
    if inputs.is_empty() {
        return Err(Error::InvalidArgument("nothing to archive".into()));
    }
    let archive_id: [u8; 16] = random_array()?;
    let encrypted = !opts.passwords.is_empty() || !opts.recipients.is_empty();
    let mut data_key = None;
    let (keys, slots) = if encrypted {
        let dk = DataKey::generate()?;
        let mut slots = Vec::new();
        for pw in &opts.passwords {
            slots.push(KeySlot::new_password(&dk, pw, opts.kdf, &archive_id)?);
        }
        for r in &opts.recipients {
            slots.push(KeySlot::new_recipient(&dk, r, &archive_id)?);
        }
        let keys = Keys::from_data_key(&dk);
        data_key = Some(dk);
        (keys, slots)
    } else {
        (Keys::plain(), Vec::new())
    };
    let header =
        Header { version: FORMAT_VERSION, flags: if encrypted { FLAG_ENCRYPTED } else { 0 }, archive_id, slots };
    let header_bytes = header.encode();

    let (items, warnings) = scan(inputs, &opts.scan)?;
    let items = archive_order(items);
    set_totals(&opts.progress, &items);

    match output {
        Output::Writer => {
            let mut sink = sink.ok_or_else(|| Error::InvalidArgument("no output stream".into()))?;
            sink.write_all(&header_bytes)?;
            let sink: Box<dyn Write + Send> = Box::new(BufWriter::with_capacity(8 << 20, sink));
            let mut engine = Engine::start(
                sink,
                header_bytes.len() as u64,
                Arc::new(keys),
                archive_id,
                opts,
                file_bytes(&items),
                0,
                1,
                HashMap::new(),
                HashMap::new(),
            );
            engine.summary.warnings = warnings;
            engine.add_items(&items)?;
            let (mut sink, _trailer, mut summary) =
                engine.finish(Index::default(), Some((false, &opts.label)), &header_bytes)?;
            sink.flush()?;
            summary.data_key = data_key;
            Ok(summary)
        }
        Output::Path { path, overwrite } => {
            if !overwrite && path.symlink_metadata().is_ok() {
                return Err(Error::AlreadyExists(path));
            }
            let dir = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            let tmp = crate::tmp::NamedTempFile::new_in(&dir, ".lode-partial-").at(&dir)?;
            let mut file = tmp.as_file().try_clone()?;
            file.write_all(&header_bytes)?;
            let sink: Box<dyn Write + Send> = Box::new(BufWriter::with_capacity(8 << 20, file.try_clone()?));
            let mut engine = Engine::start(
                sink,
                header_bytes.len() as u64,
                Arc::new(keys),
                archive_id,
                opts,
                file_bytes(&items),
                0,
                1,
                HashMap::new(),
                HashMap::new(),
            );
            engine.summary.warnings = warnings;
            engine.add_items(&items)?;
            let (sink, trailer, mut summary) =
                engine.finish(Index::default(), Some((false, &opts.label)), &header_bytes)?;
            drop(sink);
            if opts.recovery_ppm > 0 {
                let t = protect(&mut file, &trailer, opts)?;
                summary.recovery_bytes = t.recovery_len;
                summary.archive_bytes = t.protected_len + t.recovery_len + TRAILER_LEN as u64;
            }
            stage(opts, Stage::Saving, 0);
            file.sync_all()?;
            // Default permissions like any new file (tempfile uses 0600).
            let mode = 0o666 & !sys::umask();
            std::fs::set_permissions(tmp.path(), std::os::unix::fs::PermissionsExt::from_mode(mode))?;
            if overwrite {
                tmp.persist(&path).map_err(|e| Error::path(&path, e))?;
            } else {
                tmp.persist_noclobber(&path).map_err(|e| Error::path(&path, e))?;
            }
            summary.data_key = data_key;
            Ok(summary)
        }
    }
}

/// Add `inputs` to an existing archive as a new generation.
///
/// With `snapshot`, the generation replaces the archive's view (backup
/// semantics: files deleted since are gone from the latest view but remain in
/// older generations). Otherwise entries are added, replacing same paths.
/// Unchanged files are deduplicated against everything already stored.
pub fn append(
    path: &Path,
    inputs: &[PathBuf],
    opts: &WriteOptions,
    creds: &[Credential],
    snapshot: bool,
) -> Result<Summary> {
    validate(opts)?;
    if inputs.is_empty() {
        return Err(Error::InvalidArgument("nothing to add".into()));
    }
    let archive = Archive::open(path, creds)?;
    let header_bytes = archive.header().encode();
    let archive_id = archive.header().archive_id;
    let keys = archive.keys().clone();
    let trailer = *archive.trailer();
    let index = archive.index().clone();
    let prev: HashMap<Vec<u8>, Entry> =
        archive.view(None)?.into_iter().filter(|e| e.kind() == Kind::File).map(|e| (e.path.clone(), e)).collect();
    let mut dedup = HashMap::new();
    for r in &index.records {
        if let Some(d) = &r.data {
            for (i, (id, len)) in d.chunks.iter().enumerate() {
                dedup.insert(*id, ChunkRef { block: r.seq, idx: i as u32, len: *len });
            }
        }
    }
    let generation = index.generations.iter().map(|g| g.number).max().unwrap_or(0) + 1;
    drop(archive);

    let (items, warnings) = scan(inputs, &opts.scan)?;
    // Never archive the archive into itself.
    let self_id = std::fs::metadata(path).map(|m| (m.dev(), m.ino())).ok();
    let items: Vec<ScanItem> = items.into_iter().filter(|i| Some((i.entry.dev, i.entry.ino)) != self_id).collect();
    let items = archive_order(items);
    set_totals(&opts.progress, &items);

    let mut file = OpenOptions::new().read(true).write(true).open(path).at(path)?;
    lock_exclusive(&file).at(path)?;
    // Drop recovery data and final trailer; what remains ends with a valid
    // trailer, so a crash from here on leaves the previous version readable.
    file.set_len(trailer.protected_len)?;
    file.seek(SeekFrom::Start(trailer.protected_len))?;
    let sink: Box<dyn Write + Send> = Box::new(BufWriter::with_capacity(8 << 20, file.try_clone()?));
    let mut engine = Engine::start(
        sink,
        trailer.protected_len,
        Arc::new(keys),
        archive_id,
        opts,
        file_bytes(&items),
        index.next_seq,
        generation,
        dedup,
        prev,
    );
    engine.summary.warnings = warnings;
    engine.add_items(&items)?;
    let (sink, new_trailer, mut summary) = engine.finish(index, Some((snapshot, &opts.label)), &header_bytes)?;
    drop(sink);
    stage(opts, Stage::Saving, 0);
    file.sync_data()?;
    if opts.recovery_ppm > 0 {
        let t = protect(&mut file, &new_trailer, opts)?;
        summary.recovery_bytes = t.recovery_len;
        summary.archive_bytes = t.protected_len + t.recovery_len + TRAILER_LEN as u64;
        stage(opts, Stage::Saving, 0);
    }
    file.sync_all()?;
    Ok(summary)
}

pub(crate) fn lock_exclusive(f: &File) -> io::Result<()> {
    use std::os::fd::AsFd;
    if !sys::try_lock_exclusive(f.as_fd())? {
        return Err(io::Error::other("archive is being modified by another process"));
    }
    Ok(())
}
