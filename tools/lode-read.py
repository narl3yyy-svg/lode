#!/usr/bin/env python3
"""lode-read.py: an independent, pure-Python reader for unencrypted Lode
archives (format version 1), written only from docs/FORMAT.md, without
looking at Lode's own code. It exists to prove that the specification is
complete: tools/test-lode-read.py checks that it reads every unencrypted
archive of the golden corpus, and archives the current `lode` writes,
exactly as `lode` itself does. Where writing it showed FORMAT.md to be
unclear or wrong, FORMAT.md was fixed.

  python3 lode-read.py list ARCHIVE [-g N]
  python3 lode-read.py extract ARCHIVE -C DIR [-g N]
  python3 lode-read.py check ARCHIVE

Dependencies: the Python standard library and the `zstandard` module.
"""

import argparse
import os
import stat
import struct
import sys

import zstandard


class LodeError(Exception):
    pass


# ---------------------------------------------------------------------------
# BLAKE3 (hash mode only, 32-byte output), from the BLAKE3 specification.
# ---------------------------------------------------------------------------

_B3_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
          0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8
_M32 = 0xFFFFFFFF


def _b3_schedules():
    s = [list(range(16))]
    for _ in range(6):
        s.append([s[-1][p] for p in _B3_PERM])
    return s


_B3_SCHED = _b3_schedules()


def _b3_compress(cv, block_words, counter, block_len, flags):
    """Returns the first 8 words of the output (all we need)."""
    v = list(cv) + list(_B3_IV[:4]) + [
        counter & _M32, (counter >> 32) & _M32, block_len, flags]
    for s in _B3_SCHED:
        m = [block_words[i] for i in s]
        # G function inlined over columns and diagonals
        for (a, b, c, d), (x, y) in (
                ((0, 4, 8, 12), (m[0], m[1])), ((1, 5, 9, 13), (m[2], m[3])),
                ((2, 6, 10, 14), (m[4], m[5])), ((3, 7, 11, 15), (m[6], m[7])),
                ((0, 5, 10, 15), (m[8], m[9])), ((1, 6, 11, 12), (m[10], m[11])),
                ((2, 7, 8, 13), (m[12], m[13])), ((3, 4, 9, 14), (m[14], m[15]))):
            va = (v[a] + v[b] + x) & _M32
            vd = v[d] ^ va
            vd = ((vd >> 16) | (vd << 16)) & _M32
            vc = (v[c] + vd) & _M32
            vb = v[b] ^ vc
            vb = ((vb >> 12) | (vb << 20)) & _M32
            va = (va + vb + y) & _M32
            vd = vd ^ va
            vd = ((vd >> 8) | (vd << 24)) & _M32
            vc = (vc + vd) & _M32
            vb = vb ^ vc
            vb = ((vb >> 7) | (vb << 25)) & _M32
            v[a], v[b], v[c], v[d] = va, vb, vc, vd
    return [v[i] ^ v[i + 8] for i in range(8)]


def _b3_chunk_cv(chunk, counter, root):
    """Chaining value of one <=1024-byte chunk; `root` if it is the only one."""
    cv = _B3_IV
    nblocks = max(1, (len(chunk) + 63) // 64)
    for b in range(nblocks):
        block = chunk[b * 64:(b + 1) * 64]
        blen = len(block)
        words = struct.unpack('<16I', block + bytes(64 - blen))
        flags = 0
        if b == 0:
            flags |= _CHUNK_START
        if b == nblocks - 1:
            flags |= _CHUNK_END
            if root:
                flags |= _ROOT
        cv = _b3_compress(cv, words, counter, blen, flags)
    return cv


def blake3(data):
    data = bytes(data)
    n = len(data)
    if n <= 1024:
        return struct.pack('<8I', *_b3_chunk_cv(data, 0, True))
    nchunks = (n + 1023) // 1024
    stack = []  # stack of chaining values (lazy merging per the spec)
    for i in range(nchunks):
        cv = _b3_chunk_cv(data[i * 1024:(i + 1) * 1024], i, False)
        if i == nchunks - 1:
            break
        total = i + 1
        while total & 1 == 0:
            cv = _b3_compress(_B3_IV, tuple(stack.pop()) + tuple(cv), 0, 64, _PARENT)
            total >>= 1
        stack.append(cv)
    # merge the final chunk with the stack, the last merge being the root
    while stack:
        left = stack.pop()
        flags = _PARENT | (_ROOT if not stack else 0)
        cv = _b3_compress(_B3_IV, tuple(left) + tuple(cv), 0, 64, flags)
    return struct.pack('<8I', *cv)


# ---------------------------------------------------------------------------
# Primitive decoding
# ---------------------------------------------------------------------------

class Reader:
    def __init__(self, data, what='data'):
        self.d = data
        self.p = 0
        self.what = what

    def need(self, n):
        if self.p + n > len(self.d):
            raise LodeError('truncated %s' % self.what)

    def u8(self):
        self.need(1)
        v = self.d[self.p]
        self.p += 1
        return v

    def raw(self, n):
        self.need(n)
        v = bytes(self.d[self.p:self.p + n])
        self.p += n
        return v

    def varint(self):
        v = 0
        for i in range(10):
            b = self.u8()
            v |= (b & 0x7F) << (7 * i)
            if not b & 0x80:
                if v >> 64:
                    raise LodeError('varint overflow in %s' % self.what)
                return v
        raise LodeError('varint too long in %s' % self.what)

    def svarint(self):
        v = self.varint()
        return (v >> 1) ^ -(v & 1)

    def bytes_(self):
        return self.raw(self.varint())

    def done(self):
        return self.p >= len(self.d)


# ---------------------------------------------------------------------------
# Archive structure: header, trailer, records, index
# ---------------------------------------------------------------------------

HEADER_MAGIC = b'\x89LODE\r\n\x1a'
RECORD_MAGIC = b'\xf0LREC\r\n\x00'
TRAILER_MAGIC = b'\xf0LTRL\r\n\x00'
REC_DATA, REC_CATALOG, REC_INDEX = 1, 2, 3
MAX_META_RAW = 16 << 30
MAX_DATA_RAW = 256 << 20


def parse_header(buf, off=0):
    if buf[off:off + 8] != HEADER_MAGIC:
        raise LodeError('not a Lode archive (bad header magic)')
    version, min_reader, hlen, flags = struct.unpack_from('<HHIQ', buf, off + 8)
    if min_reader > 1:
        raise LodeError('archive needs reader version %d' % min_reader)
    if hlen < 74 or hlen > 65536 or off + hlen > len(buf):
        raise LodeError('bad header length')
    h = bytes(buf[off:off + hlen])
    if blake3(h[:-32]) != h[-32:]:
        raise LodeError('header checksum mismatch')
    archive_id = h[24:40]
    nslots = struct.unpack_from('<H', h, 40)[0]
    if flags & 1 or nslots:
        raise LodeError('archive is encrypted; this reader only handles '
                        'unencrypted archives')
    if flags & ~1:
        raise LodeError('unknown header flags')
    return {'version': version, 'len': hlen, 'id': archive_id, 'bytes': h}


def parse_trailer(buf, off):
    t = bytes(buf[off:off + 128])
    if len(t) != 128 or t[:8] != TRAILER_MAGIC:
        return None
    if blake3(t[:96]) != t[96:]:
        return None
    f = struct.unpack_from('<H6x16sQQQQQQQ', t, 8)
    return {'offset': off, 'version': f[0], 'id': f[1], 'index_off': f[2],
            'index_len': f[3], 'hcopy_off': f[4], 'protected_len': f[5],
            'rec_off': f[6], 'rec_len': f[7], 'latest_gen': f[8]}


def read_record(buf, off, expect_type=None, expect_seq=None):
    """Returns (type, seq, payload, hash, total_len); verifies the hash."""
    if off + 64 > len(buf) or buf[off:off + 8] != RECORD_MAGIC:
        raise LodeError('no record at offset %d' % off)
    rtype, rflags = buf[off + 8], buf[off + 9]
    seq, plen = struct.unpack_from('<QQ', buf, off + 16)
    if off + 64 + plen > len(buf):
        raise LodeError('record at %d is truncated' % off)
    payload = bytes(buf[off + 64:off + 64 + plen])
    h = bytes(buf[off + 32:off + 64])
    if blake3(bytes(buf[off:off + 32]) + payload) != h:
        raise LodeError('record hash mismatch at offset %d (seq %d)' % (off, seq))
    if rflags & 1:
        raise LodeError('record payload is encrypted')
    if rflags & ~1 or any(buf[off + 10:off + 16]):
        raise LodeError('record at %d has unknown flags/reserved bits' % off)
    if expect_type is not None and rtype != expect_type:
        raise LodeError('record at %d has type %d, expected %d' % (off, rtype, expect_type))
    if expect_seq is not None and seq != expect_seq:
        raise LodeError('record at %d has seq %d, expected %d' % (off, seq, expect_seq))
    return rtype, seq, payload, h, 64 + plen


def zstd_decompress(data, raw_len):
    try:
        out = zstandard.ZstdDecompressor().decompress(data, max_output_size=raw_len)
    except zstandard.ZstdError as e:
        raise LodeError('zstd: %s' % e)
    if len(out) != raw_len:
        raise LodeError('zstd: wrong decompressed length')
    return out


def decode_meta_body(body):
    if len(body) < 10 or body[0] != 1:
        raise LodeError('bad metadata body')
    method = body[1]
    raw_len = struct.unpack_from('<Q', body, 2)[0]
    if raw_len > MAX_META_RAW:
        raise LodeError('metadata raw length too large')
    data = body[10:]
    if method == 0:
        if len(data) != raw_len:
            raise LodeError('stored metadata length mismatch')
        return data
    if method == 1:
        if raw_len > (1 << 20) and raw_len > 1000 * len(data):
            raise LodeError('metadata expansion ratio too high')
        return zstd_decompress(data, raw_len)
    raise LodeError('unknown metadata compression %d' % method)


def parse_index(raw):
    r = Reader(raw, 'index')
    if r.u8() != 1:
        raise LodeError('unknown index version')
    idx = {'next_seq': r.varint(), 'gens': [], 'records': {}}
    for _ in range(r.varint()):
        g = {'number': r.varint(), 'flags': r.u8(), 'ctime': r.svarint(),
             'label': r.bytes_().decode('utf-8', 'replace')}
        g['catalogs'] = [r.varint() for _ in range(r.varint())]
        idx['gens'].append(g)
    for _ in range(r.varint()):
        rec = {'type': r.u8(), 'seq': r.varint(), 'offset': r.varint(),
               'length': r.varint(), 'hash': r.raw(32)}
        if rec['type'] == REC_DATA:
            rec['raw_len'] = r.varint()
            rec['codec'] = r.u8()
            rec['filter'] = r.u8()
            rec['chunks'] = [(r.raw(32), r.varint()) for _ in range(r.varint())]
        if rec['seq'] in idx['records']:
            raise LodeError('duplicate sequence number %d in index' % rec['seq'])
        idx['records'][rec['seq']] = rec
    if not r.done():
        raise LodeError('trailing bytes after index')
    return idx


class Archive:
    def __init__(self, path):
        with open(path, 'rb') as f:
            self.buf = memoryview(f.read())
        self.header = parse_header(self.buf, 0)
        self.trailer, self.index_rec = self._locate()
        _, self.index_seq, payload, self.root_hash, _ = self.index_rec
        self.index = parse_index(decode_meta_body(payload))
        self._data_cache = {}

    def _try_trailer(self, off):
        t = parse_trailer(self.buf, off)
        if t is None or t['id'] != self.header['id']:
            return None
        try:
            rec = read_record(self.buf, t['index_off'], REC_INDEX)
        except LodeError:
            return None
        if rec[4] != t['index_len']:
            return None
        return t, rec

    def _locate(self):
        n = len(self.buf)
        if n >= 128 + 74:
            found = self._try_trailer(n - 128)
            if found:
                return found
        # backward scan for the trailer magic
        data = self.buf.tobytes()
        pos = n
        while True:
            pos = data.rfind(TRAILER_MAGIC, 0, pos)
            if pos < 0:
                raise LodeError('no valid trailer found')
            found = self._try_trailer(pos)
            if found:
                return found

    # -- catalogs ----------------------------------------------------------

    def record_info(self, seq):
        rec = self.index['records'].get(seq)
        if rec is None:
            raise LodeError('sequence number %d not in index' % seq)
        return rec

    def load_catalog(self, seq):
        info = self.record_info(seq)
        _, _, payload, h, total = read_record(self.buf, info['offset'], REC_CATALOG, seq)
        if h != info['hash'] or total != info['length']:
            raise LodeError('catalog %d does not match the index' % seq)
        return parse_catalog(decode_meta_body(payload))

    def generation(self, number=None):
        gens = self.index['gens']
        if not gens:
            raise LodeError('archive has no generations')
        if number is None:
            return max(gens, key=lambda g: g['number'])
        for g in gens:
            if g['number'] == number:
                return g
        raise LodeError('no generation %d (have: %s)' % (
            number, ', '.join(str(g['number']) for g in gens)))

    def view(self, number=None):
        """Ordered dict path -> entry, the view of generation `number`."""
        target = self.generation(number)
        upto = sorted((g for g in self.index['gens'] if g['number'] <= target['number']),
                      key=lambda g: g['number'])
        start = 0
        for i, g in enumerate(upto):
            if g['flags'] & 1:
                start = i
        view = {}
        for g in upto[start:]:
            for cseq in g['catalogs']:
                cat = self.load_catalog(cseq)
                for e in cat['entries']:
                    if e['kind'] == K_WHITEOUT:
                        view.pop(e['path'], None)
                    else:
                        view.pop(e['path'], None)  # re-insert at the new position
                        view[e['path']] = e
        return view

    # -- data --------------------------------------------------------------

    def data_record(self, seq):
        """Decoded raw chunks (list of bytes) of data record `seq`."""
        if seq in self._data_cache:
            return self._data_cache[seq]
        info = self.record_info(seq)
        if info['type'] != REC_DATA:
            raise LodeError('record %d is not a data record' % seq)
        _, _, payload, h, total = read_record(self.buf, info['offset'], REC_DATA, seq)
        if h != info['hash'] or total != info['length']:
            raise LodeError('data record %d does not match the index' % seq)
        chunks = decode_data_body(payload)
        if len(self._data_cache) > 8:
            self._data_cache.clear()
        self._data_cache[seq] = chunks
        return chunks


def decode_data_body(body):
    r = Reader(body, 'data body')
    if r.u8() != 1:
        raise LodeError('unknown data body version')
    codec, filt, fparam = r.u8(), r.u8(), r.u8()
    cparam = struct.unpack('<I', r.raw(4))[0]
    raw_len = struct.unpack('<Q', r.raw(8))[0]
    if raw_len > MAX_DATA_RAW:
        raise LodeError('data raw length too large')
    n = struct.unpack('<I', r.raw(4))[0]
    table = []
    for _ in range(n):
        cid = r.raw(32)
        table.append((cid, struct.unpack('<I', r.raw(4))[0]))
    if sum(l for _, l in table) != raw_len:
        raise LodeError('chunk lengths do not add up to raw length')
    comp = body[r.p:]
    if codec == 0:
        raw = comp
        if len(raw) != raw_len:
            raise LodeError('stored data length mismatch')
    elif codec == 1:
        raw = zstd_decompress(comp, raw_len)
    elif codec == 2:
        if not 12 <= cparam <= 22:
            raise LodeError('bad LCM table bits %d' % cparam)
        raw = lcm_decode(comp, raw_len, cparam)
    else:
        raise LodeError('unknown codec %d' % codec)
    chunks = []
    pos = 0
    for cid, length in table:
        c = bytearray(raw[pos:pos + length])
        pos += length
        unfilter(c, filt, fparam)
        c = bytes(c)
        if blake3(c) != cid:
            raise LodeError('chunk id mismatch')
        chunks.append(c)
    return chunks


# ---------------------------------------------------------------------------
# Filters (appendix B), decoding direction, in place on one chunk
# ---------------------------------------------------------------------------

def unfilter(c, filt, param):
    n = len(c)
    if filt == 0:
        return
    if filt == 1:  # x86 E8/E9
        i = 0
        while i + 5 <= n:
            if c[i] == 0xE8 or c[i] == 0xE9:
                x = c[i + 1] | c[i + 2] << 8 | c[i + 3] << 16 | c[i + 4] << 24
                if (x >> 24) in (0, 0xFF):
                    y = (x - (i + 5)) & _M32
                    y &= 0x01FFFFFF
                    if y & 0x01000000:
                        y |= 0xFE000000
                    c[i + 1:i + 5] = y.to_bytes(4, 'little')
                i += 5
            else:
                i += 1
        return
    if filt == 2:  # arm64 BL
        for i in range(0, n - n % 4, 4):
            w = c[i] | c[i + 1] << 8 | c[i + 2] << 16 | c[i + 3] << 24
            if w >> 26 == 0b100101:
                imm = ((w & 0x03FFFFFF) - i // 4) & 0x03FFFFFF
                w = (w & 0xFC000000) | imm
                c[i:i + 4] = w.to_bytes(4, 'little')
        return
    if filt == 3:  # delta
        if not 1 <= param <= 16:
            raise LodeError('bad delta stride %d' % param)
        for i in range(param, n):
            c[i] = (c[i] + c[i - param]) & 0xFF
        return
    raise LodeError('unknown filter %d' % filt)


# ---------------------------------------------------------------------------
# LCM (appendix A), decoder
# ---------------------------------------------------------------------------

def _h32(a, b):
    x = ((a * 0x9E3779B1) ^ (((b + 0x7F4A7C15) & _M32) * 0x85EBCA77)) & _M32
    x = ((x ^ (x >> 15)) * 0xC2B2AE3D) & _M32
    return x ^ (x >> 13)


_SQ = [1, 2, 3, 6, 10, 16, 27, 45, 73, 120, 194, 310, 488, 747, 1101, 1546, 2047,
       2549, 2994, 3348, 3607, 3785, 3901, 3975, 4024, 4050, 4068, 4079, 4085, 4089,
       4092, 4093, 4094]


def _squash(d):
    if d > 2047:
        return 4095
    if d < -2047:
        return 0
    w = d & 127
    i = (d >> 7) + 16
    return (_SQ[i] * (128 - w) + _SQ[i + 1] * w + 64) >> 7


def _make_stretch():
    st = []
    d = -2047
    for p in range(4096):
        while d <= 2047 and _squash(d) < p:
            d += 1
        st.append(d if d <= 2047 else 2047)
    return st


_LCM_TABLES = None


def _lcm_tables():
    global _LCM_TABLES
    if _LCM_TABLES is None:
        sq = [_squash(d) for d in range(-2047, 2048)]  # index d + 2047
        _LCM_TABLES = (_make_stretch(), [131072 // (2 * n + 3) for n in range(1024)], sq)
    return _LCM_TABLES


_LCM_CAP = (17, 22, 22, 22, 22, 22, 22, 22, 12, 20)


def lcm_decode(comp, raw_len, tb):
    stretch, dt, sqt = _lcm_tables()
    h32 = _h32
    comp = bytes(comp)
    clen = len(comp)

    sizes = [1 << min(c, tb) for c in _LCM_CAP]
    masks = [s - 1 for s in sizes]
    DUAL_INIT = (2048 << 20) | (16384 << 5)
    T = [[DUAL_INIT] * s for s in sizes]
    mtab = [0] * (1 << tb)
    tbmask = (1 << tb) - 1
    W1 = [8192] * (4 * 256 * 22)
    W2 = [8192] * (256 * 8 * 22)
    M = [1 << 31] * 64
    a1_init = [_squash((j - 16) * 128) * 16 for j in range(33)]
    A1 = [list(a1_init) for _ in range(256)]
    A2 = [None] * 65536  # lazily created contexts (all start equal)

    hist = bytearray()
    c0, bpos, c4, c8 = 1, 0, 0, 0
    word = word_prev = 0
    line_start = prev_line_start = 0
    mlen = mptr = mbyte = 0
    m_ok = False

    # arithmetic decoder
    x1, x2 = 0, _M32
    inpos = 4
    x = int.from_bytes((comp[:4] + b'\0\0\0\0')[:4], 'big')

    def hashes():
        col = min(len(hist) - line_start, 255)
        above = hist[prev_line_start + col] if prev_line_start + col < line_start else 0
        return [h32(1, c4 & 0xFF), h32(2, c4 & 0xFFFF), h32(3, c4 & 0xFFFFFF), h32(4, c4),
                h32(h32(6, c4), c8 & 0xFFFF), h32(7, word), h32(h32(8, word), word_prev),
                h32(9, (above << 8) | col), 0, h32(10, c4 & 0xFFFF0000)]

    rng10 = range(10)
    hsh = hashes()
    base = [(h32(hsh[i], 0) << 4) & masks[i] for i in rng10]
    out = bytearray()
    s = [0] * 22
    s[21] = 256
    idx = [0] * 10

    while len(out) < raw_len:
        # --- A.4 predict ---
        if bpos < 4:
            j = c0
        else:
            j = (1 << (bpos - 4)) | (c0 & ((1 << (bpos - 4)) - 1))
        for i in rng10:
            k = base[i] | j
            idx[i] = k
            e = T[i][k]
            s[2 * i] = stretch[(e >> 8) & 0xFFF]
            s[2 * i + 1] = stretch[e >> 20]
        mc = -1
        if mlen > 0 and m_ok:
            expected = (mbyte >> (7 - bpos)) & 1
            mc = min(mlen, 15) * 2 + expected
            s[20] = stretch[M[mc] >> 20]
        else:
            s[20] = 0
        if not m_ok or mlen == 0:
            mlb = 0
        elif mlen < 16:
            mlb = 1
        elif mlen < 32:
            mlb = 2
        else:
            mlb = 3
        o1 = (mlb * 256 + c0) * 22
        o2 = ((c4 & 0xFF) * 8 + bpos) * 22
        dot1 = 0
        dot2 = 0
        for k in range(22):
            sk = s[k]
            dot1 += sk * W1[o1 + k]
            dot2 += sk * W2[o2 + k]
        d1 = dot1 >> 16
        d1 = -2047 if d1 < -2047 else (2047 if d1 > 2047 else d1)
        d2 = dot2 >> 16
        d2 = -2047 if d2 < -2047 else (2047 if d2 > 2047 else d2)
        pm1 = sqt[d1 + 2047]
        pm1 = 1 if pm1 < 1 else (4095 if pm1 > 4095 else pm1)
        pm2 = sqt[d2 + 2047]
        pm2 = 1 if pm2 < 1 else (4095 if pm2 > 4095 else pm2)
        pm = sqt[((d1 + d2) >> 1) + 2047]
        pm = 1 if pm < 1 else (4095 if pm > 4095 else pm)
        v = stretch[pm] + 2048
        lo = v >> 7
        w = v & 127
        t1 = A1[c0]
        p1 = (t1[lo] * (128 - w) + t1[lo + 1] * w) >> 11
        ctx2 = c0 | (c4 & 0xFF) << 8
        t2 = A2[ctx2]
        if t2 is None:
            t2 = A2[ctx2] = list(a1_init)
        p2 = (t2[lo] * (128 - w) + t2[lo + 1] * w) >> 11
        ai = lo + (w >> 6)
        P = (3 * p1 + 5 * p2 + 4) >> 3
        P = 1 if P < 1 else (4095 if P > 4095 else P)

        # --- A.5 decode ---
        xmid = x1 + (((x2 - x1) * P) >> 12)
        if x <= xmid:
            y = 1
            x2 = xmid
        else:
            y = 0
            x1 = xmid + 1
        while ((x1 ^ x2) & 0xFF000000) == 0:
            x1 = (x1 << 8) & _M32
            x2 = ((x2 << 8) & _M32) | 255
            nb = comp[inpos] if inpos < clen else 0
            inpos += 1
            x = ((x << 8) & _M32) | nb

        # --- A.6 update ---
        for i in rng10:
            Ti = T[i]
            k = idx[i]
            e = Ti[k]
            n = e & 31
            ps = (e >> 5) & 0x7FFF
            pf = e >> 20
            if y:
                ps += ((32767 - ps) * dt[n]) >> 16
                pf += (4095 - pf) >> 2
            else:
                ps += (-ps * dt[n]) >> 16
                pf += (-pf) >> 2
            if n < 31:
                n += 1
            Ti[k] = (pf << 20) | (ps << 5) | n
        if mc >= 0:
            e = M[mc]
            n = e & 1023
            p = e >> 10
            p += (((4194303 if y else 0) - p) * dt[n]) >> 16
            if n < 1023:
                n += 1
            M[mc] = (p << 10) | n
        e1 = (y << 12) - pm1
        e2 = (y << 12) - pm2
        for k in range(22):
            sk = s[k]
            if sk:
                ww = W1[o1 + k] + ((sk * e1) >> 13)
                W1[o1 + k] = -4194304 if ww < -4194304 else (4194304 if ww > 4194304 else ww)
                ww = W2[o2 + k] + ((sk * e2) >> 13)
                W2[o2 + k] = -4194304 if ww < -4194304 else (4194304 if ww > 4194304 else ww)
        target = 65535 if y else 0
        t1[ai] += (target - t1[ai]) >> 7
        t2[ai] += (target - t2[ai]) >> 7

        c0 = (c0 << 1) | y
        bpos += 1
        if m_ok and mlen > 0 and (mbyte >> (8 - bpos)) != c0:
            m_ok = False
        if bpos == 8:
            b = c0 & 0xFF
            out.append(b)
            # --- A.7 ---
            hist.append(b)
            p = len(hist)
            c8 = ((c8 << 8) & _M32) | (c4 >> 24)
            c4 = ((c4 << 8) & _M32) | b
            if (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A) or b >= 0x80:
                lb = b + 32 if 0x41 <= b <= 0x5A else b
                word = h32(word ^ lb, 0x5BD1E995)
            elif word != 0:
                word_prev = word
                word = 0
            if b == 0x0A:
                prev_line_start = line_start
                line_start = p
            if mlen > 0 and mptr < p - 1 and hist[mptr] == b:
                mlen = min(mlen + 1, 65535)
                mptr += 1
            else:
                mlen = 0
            if p >= 6:
                h = 0
                for q in range(p - 6, p):
                    h = h32(h, hist[q])
                slot = h & tbmask
                if mlen == 0:
                    c = mtab[slot]
                    if 0 < c < p:
                        l = 0
                        while l < 64 and l < c and hist[c - 1 - l] == hist[p - 1 - l]:
                            l += 1
                        if l >= 6:
                            mlen = l
                            mptr = c
                mtab[slot] = p
            if mlen > 0 and mptr < p:
                mbyte = hist[mptr] | 256
                m_ok = True
            else:
                mlen = 0
                m_ok = False
            c0 = 1
            bpos = 0
            hsh = hashes()
            base = [(h32(hsh[i], 0) << 4) & masks[i] for i in rng10]
        elif bpos == 4:
            base = [(h32(hsh[i], c0) << 4) & masks[i] for i in rng10]
    return bytes(out)


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------

K_FILE, K_DIR, K_SYMLINK, K_HARDLINK, K_CHR, K_BLK, K_FIFO, K_WHITEOUT = range(8)
KIND_NAMES = ['file', 'dir', 'symlink', 'hardlink', 'chardev', 'blockdev', 'fifo', 'whiteout']


def parse_catalog(raw):
    r = Reader(raw, 'catalog')
    if r.u8() != 1:
        raise LodeError('unknown catalog version')
    cat = {'generation': r.varint(), 'entries': []}
    for _ in range(r.varint()):
        e = {'kind': r.u8(), 'path': r.bytes_(), 'mode': r.varint(),
             'uid': r.varint(), 'gid': r.varint(),
             'user': r.bytes_(), 'group': r.bytes_()}
        times = []
        for _ in range(3):
            s = r.svarint()
            ns = r.varint()
            if ns >= 10 ** 9:
                raise LodeError('bad nanoseconds')
            times.append((s, ns))
        e['mtime'], e['atime'], e['ctime'] = times
        e['dev'] = r.varint()
        e['ino'] = r.varint()
        k = e['kind']
        if k == K_FILE:
            e['size'] = r.varint()
            segs = []
            for _ in range(r.varint()):
                t = r.u8()
                if t == 0:
                    segs.append(('chunk', r.varint(), r.varint(), r.varint()))
                elif t == 1:
                    segs.append(('hole', r.varint()))
                else:
                    raise LodeError('unknown segment type %d' % t)
            if sum(s[-1] for s in segs) != e['size']:
                raise LodeError('segment lengths do not add up for %r' % e['path'])
            e['segments'] = segs
        elif k == K_SYMLINK:
            e['target'] = r.bytes_()
        elif k == K_HARDLINK:
            e['target'] = r.bytes_()
        elif k in (K_CHR, K_BLK):
            e['rdev'] = r.varint()
        elif k not in (K_DIR, K_FIFO, K_WHITEOUT):
            raise LodeError('unknown entry kind %d' % k)
        e['xattrs'] = [(r.bytes_(), r.bytes_()) for _ in range(r.varint())]
        cat['entries'].append(e)
    if not r.done():
        raise LodeError('trailing bytes after catalog')
    return cat


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def safe_path(p):
    if not p or p.startswith(b'/') or b'\0' in p:
        return False
    return all(c not in (b'', b'.', b'..') for c in p.split(b'/'))


def iter_file_data(ar, e):
    for seg in e['segments']:
        if seg[0] == 'hole':
            yield None, seg[1]
        else:
            _, seq, ci, length = seg
            chunks = ar.data_record(seq)
            if ci >= len(chunks) or len(chunks[ci]) != length:
                raise LodeError('bad chunk reference %d/%d' % (seq, ci))
            yield chunks[ci], length


def cmd_list(ar, gen):
    out = sys.stdout.buffer
    for p in ar.view(gen):
        out.write(p + b'\n')


def set_times(path, e, follow=True):
    s, ns = e['mtime']
    a_s, a_ns = e['atime']
    os.utime(path, ns=(a_s * 10 ** 9 + a_ns, s * 10 ** 9 + ns),
             follow_symlinks=follow)


def set_xattrs(path, e, follow=True):
    for name, value in e['xattrs']:
        try:
            os.setxattr(path, name, value, follow_symlinks=follow)
        except (OSError, AttributeError):
            pass


def cmd_extract(ar, gen, dest):
    view = ar.view(gen)
    dest = os.fsencode(dest)
    os.makedirs(dest, exist_ok=True)
    realdest = os.path.join(os.path.realpath(dest), b'')  # ends with '/'
    dirs = []
    links = []
    for p, e in view.items():
        if not safe_path(p):
            print('refusing unsafe path %r' % p, file=sys.stderr)
            continue
        full = os.path.join(dest, p)
        parent = os.path.dirname(full)
        os.makedirs(parent, exist_ok=True)
        if not os.path.join(os.path.realpath(parent), b'').startswith(realdest):
            print('refusing %r: a parent is a symlink leaving the target' % p, file=sys.stderr)
            continue
        k = e['kind']
        if k != K_DIR and (os.path.lexists(full)):
            if os.path.isdir(full) and not os.path.islink(full):
                raise LodeError('cannot replace directory %r' % p)
            os.unlink(full)
        if k == K_DIR:
            os.makedirs(full, exist_ok=True)
            dirs.append((full, e))
            continue
        if k == K_FILE:
            with open(full, 'wb') as f:
                for data, length in iter_file_data(ar, e):
                    if data is None:
                        f.seek(length, os.SEEK_CUR)
                    else:
                        f.write(data)
                f.truncate()
            set_xattrs(full, e)
            os.chmod(full, e['mode'] & 0o7777)
            set_times(full, e)
        elif k == K_SYMLINK:
            os.symlink(e['target'], full)
            try:
                set_times(full, e, follow=False)
            except (OSError, NotImplementedError):
                pass
        elif k == K_HARDLINK:
            links.append((p, full, e))  # after all files exist (the target may come later)
        elif k in (K_CHR, K_BLK, K_FIFO):
            try:
                if k == K_FIFO:
                    os.mkfifo(full, e['mode'] & 0o7777)
                else:
                    fmt = stat.S_IFCHR if k == K_CHR else stat.S_IFBLK
                    os.mknod(full, fmt | (e['mode'] & 0o7777), e['rdev'])
            except OSError as ex:
                print('cannot create %r: %s' % (p, ex), file=sys.stderr)
                continue
            set_xattrs(full, e)
            os.chmod(full, e['mode'] & 0o7777)
            set_times(full, e)
    # hard links: the target is a file entry of the same view
    for p, full, e in links:
        tgt = view.get(e['target'])
        if tgt is None or tgt['kind'] != K_FILE or not safe_path(e['target']):
            print('hard link %r: target %r is not a file of this view' % (p, e['target']),
                  file=sys.stderr)
            continue
        os.link(os.path.join(dest, e['target']), full)
    # directories last, deepest first, so their times stick
    for full, e in sorted(dirs, key=lambda d: d[0], reverse=True):
        set_xattrs(full, e)
        os.chmod(full, e['mode'] & 0o7777)
        set_times(full, e)


def cmd_check(ar):
    buf = ar.buf
    seen = 0
    for seq, info in sorted(ar.index['records'].items(), key=lambda kv: kv[1]['offset']):
        rtype, rseq, payload, h, total = read_record(buf, info['offset'], info['type'], seq)
        if h != info['hash'] or total != info['length']:
            raise LodeError('record %d does not match the index' % seq)
        if rtype == REC_DATA:
            ar._data_cache.clear()
            ar.data_record(seq)  # decodes and verifies every chunk id
        elif rtype == REC_CATALOG:
            parse_catalog(decode_meta_body(payload))
        seen += 1
    # every catalog referenced by a generation must exist
    for g in ar.index['gens']:
        for c in g['catalogs']:
            ar.record_info(c)
    # the header copy must be byte-identical
    t = ar.trailer
    hc = bytes(buf[t['hcopy_off']:t['hcopy_off'] + ar.header['len']])
    if hc != ar.header['bytes']:
        raise LodeError('header copy differs from the header')
    # walk the whole protected region: records, plus the header copies and
    # trailers that earlier appends left behind (their indexes are superseded)
    pos, end = ar.header['len'], t['protected_len']
    if end > len(buf):
        raise LodeError('file shorter than its protected length')
    listed = {info['offset'] for info in ar.index['records'].values()}
    walked = unlisted = 0
    while pos < end:
        m = bytes(buf[pos:pos + 8])
        if m == RECORD_MAGIC:
            rtype, rseq, payload, h, total = read_record(buf, pos)
            walked += 1
            if pos not in listed and pos != t['index_off']:
                unlisted += 1
            pos += total
        elif m == HEADER_MAGIC:
            if bytes(buf[pos:pos + ar.header['len']]) != ar.header['bytes']:
                raise LodeError('header copy at %d differs from the header' % pos)
            pos += ar.header['len']
        elif m == TRAILER_MAGIC:
            if parse_trailer(buf, pos) is None:
                raise LodeError('bad trailer at %d' % pos)
            pos += 128
        else:
            raise LodeError('unexpected bytes at offset %d' % pos)
    if pos != end:
        raise LodeError('protected region does not end at a trailer boundary')
    print('%d records OK (+ index, seq %d); %d record hashes verified in a full walk, '
          '%d of them superseded/unlisted' % (seen, ar.index_seq, walked, unlisted))
    print('Root hash: %s' % ar.root_hash.hex())


def main():
    ap = argparse.ArgumentParser(description='Read unencrypted Lode archives.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('list')
    p.add_argument('archive')
    p.add_argument('-g', type=int, default=None)
    p = sub.add_parser('extract')
    p.add_argument('archive')
    p.add_argument('-C', required=True, dest='dir')
    p.add_argument('-g', type=int, default=None)
    p = sub.add_parser('check')
    p.add_argument('archive')
    p = sub.add_parser('dump')
    p.add_argument('archive')
    a = ap.parse_args()
    try:
        ar = Archive(a.archive)
        if a.cmd == 'list':
            cmd_list(ar, a.g)
        elif a.cmd == 'extract':
            cmd_extract(ar, a.g, a.dir)
        elif a.cmd == 'check':
            cmd_check(ar)
        elif a.cmd == 'dump':
            print('trailer', {k: v for k, v in ar.trailer.items() if k != 'id'})
            print('next_seq', ar.index['next_seq'])
            for g in ar.index['gens']:
                print('gen', g)
            for seq, r in sorted(ar.index['records'].items()):
                body = ar.buf[r['offset'] + 64:r['offset'] + r['length']]
                extra = ''
                if r['type'] == 1:
                    extra = 'codec=%d filter=%d fparam=%d cparam=%d raw=%d chunks=%d' % (
                        body[1], body[2], body[3], struct.unpack_from('<I', body, 4)[0],
                        r['raw_len'], len(r['chunks']))
                print('rec seq=%d type=%d off=%d len=%d %s' % (
                    seq, r['type'], r['offset'], r['length'], extra))
            for g in ar.index['gens']:
                for c in g['catalogs']:
                    cat = ar.load_catalog(c)
                    print('catalog', c, 'gen', cat['generation'])
                    for e in cat['entries']:
                        d = {k: v for k, v in e.items() if k not in ('path',)}
                        print('  ', e['path'], KIND_NAMES[e['kind']], d)
    except LodeError as ex:
        print('lode-read: error: %s' % ex, file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
