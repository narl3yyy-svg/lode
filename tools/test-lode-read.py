#!/usr/bin/env python3
"""Check tools/lode-read.py, the independent reader written from FORMAT.md.

1. Every unencrypted archive of the golden corpus: `check` passes, the root
   hash equals the one `lode` prints, and every generation extracts to
   exactly what its NAME.gN.manifest records.
2. Archives the current `lode` writes, with features the corpus lacks
   (incremental generations, hard links, holes, empty files, symlinks,
   extended attributes, pruned and compacted archives): every generation
   extracts to exactly what `lode extract` produces.

Usage: tools/test-lode-read.py PATH_TO_LODE_BINARY
Needs Python 3 and the `zstandard` module.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
READER = os.path.join(HERE, 'lode-read.py')
CORPUS = os.path.join(ROOT, 'crates', 'lode-core', 'tests', 'corpus')
PLAIN = ['balanced', 'fast', 'generations', 'long', 'smallest', 'stream']


def fnv(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return '%016x' % h


def manifest(root):
    """The listing format of the corpus *.manifest files."""
    root = os.fsencode(root)
    lines = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            m = st.st_mode
            if stat.S_ISDIR(m):
                kind, mtime, detail = 'dir', '-', ''
            elif stat.S_ISLNK(m):
                kind, mtime, detail = 'symlink', '-', os.readlink(full).hex()
            else:
                kind = 'file' if stat.S_ISREG(m) else 'other'
                mtime = '%d.%09d' % (st.st_mtime_ns // 10**9, st.st_mtime_ns % 10**9)
                if kind == 'file':
                    with open(full, 'rb') as f:
                        data = f.read()
                    detail = '%d:%s' % (len(data), fnv(data))
                else:
                    detail = ''
            mode = '0' if kind == 'symlink' else '%o' % (m & 0o7777)
            xa = []
            if kind != 'symlink':
                try:
                    for n in sorted(os.listxattr(full)):
                        xa.append('%s=%s' % (os.fsencode(n).hex(), os.getxattr(full, n).hex()))
                except OSError:
                    pass
            lines.append((rel, '\t'.join([rel.hex(), kind, mode, mtime, detail, ','.join(xa)])))
    return [l for _, l in sorted(lines)]


def run(*args, **kw):
    return subprocess.run(list(args), capture_output=True, text=True, **kw)


def reader(*args):
    return run(sys.executable, '-I', READER, *args)


def compare(label, want, got):
    if want == got:
        print('  %-40s OK' % label)
        return True
    print('  %-40s MISMATCH' % label)
    for l in sorted(set(want) - set(got))[:20]:
        print('     - want', l)
    for l in sorted(set(got) - set(want))[:20]:
        print('     + got ', l)
    return False


def generations(lode, arc):
    out = run(lode, 'info', arc).stdout
    return [int(l.split()[0][1:]) for l in out.splitlines() if l.startswith('  #')]


def check_against_lode(lode, arc, label, tmp):
    ok = True
    r = reader('check', arc)
    want_root = run(lode, 'info', '--root-hash', arc).stdout.strip()
    if r.returncode != 0 or ('Root hash: ' + want_root) not in r.stdout:
        print('  %-40s check FAILED: %s' % (label, (r.stdout + r.stderr).strip()))
        ok = False
    for g in generations(lode, arc):
        a = tempfile.mkdtemp(dir=tmp)
        b = tempfile.mkdtemp(dir=tmp)
        r = reader('extract', arc, '-C', a, '-g', str(g))
        x = run(lode, 'extract', '-q', arc, '-g', str(g), '-C', b)
        if r.returncode != 0 or x.returncode != 0:
            print('  %-40s extract failed: %s %s' % ('%s g%d' % (label, g), r.stderr, x.stderr))
            ok = False
            continue
        ok &= compare('%s g%d vs lode extract' % (label, g), manifest(b), manifest(a))
    return ok


def build_history(lode, tmp):
    """A history with what the corpus lacks; returns the archive paths."""
    src = os.path.join(tmp, 'src')
    os.makedirs(os.path.join(src, 'dir', 'deep'))
    def write(rel, data, mode=0o644):
        p = os.path.join(src, rel)
        with open(p, 'wb') as f:
            f.write(data)
        os.chmod(p, mode)
    write('dir/a.txt', b'alpha\n' * 1000)
    write('dir/deep/empty', b'')
    write('exec.sh', b'#!/bin/sh\necho hi\n', 0o755)
    write('noise.bin', os.urandom(300_000))
    with open(os.path.join(src, 'sparse.img'), 'wb') as f:
        f.seek(3 << 20)
        f.write(b'middle')
        f.truncate(8 << 20)  # a hole at the end too
    os.link(os.path.join(src, 'dir', 'a.txt'), os.path.join(src, 'zz-hardlink.txt'))
    os.symlink('dir/a.txt', os.path.join(src, 'link'))
    os.symlink('/nonexistent/target', os.path.join(src, 'dangling'))
    try:
        os.setxattr(os.path.join(src, 'dir', 'a.txt'), 'user.note', b'value\0with nul')
    except OSError:
        pass
    arc = os.path.join(tmp, 'history.lode')
    steps = [
        ['create', '-q', arc, src],
        None,  # change files, then an incremental generation
        ['append', '-q', arc, src],
        None,
        ['append', '-q', '--snapshot', arc, src],
        None,
        ['append', '-q', arc, src],
    ]
    changes = iter([
        lambda: write('dir/a.txt', b'beta\n' * 2000),
        lambda: os.remove(os.path.join(src, 'noise.bin')),
        lambda: write('new.txt', b'added later\n'),
    ])
    for s in steps:
        if s is None:
            next(changes)()
            continue
        r = run(lode, *s)
        if r.returncode != 0:
            sys.exit('lode %s failed: %s' % (s[0], r.stderr))
    pruned = os.path.join(tmp, 'pruned.lode')
    shutil.copy(arc, pruned)
    # Keep the last two: generation 3 (a snapshot) and 4 (changes on top).
    if run(lode, 'prune', '-q', pruned, '--keep-last', '2').returncode != 0:
        sys.exit('lode prune failed')
    compacted = os.path.join(tmp, 'compacted.lode')
    shutil.copy(pruned, compacted)
    if run(lode, 'compact', '-q', compacted).returncode != 0:
        sys.exit('lode compact failed')
    rewritten = os.path.join(tmp, 'rewritten.lode')
    shutil.copy(arc, rewritten)
    # Remove 3 (the snapshot): 4 is rewritten as a snapshot of its own.
    if run(lode, 'prune', '-q', rewritten, '-g', '3', '--compact').returncode != 0:
        sys.exit('lode prune --compact failed')
    return [('history', arc), ('pruned', pruned), ('compacted', compacted), ('rewritten', rewritten)]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    lode = os.path.abspath(sys.argv[1])
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        print('Golden corpus:')
        for name in PLAIN:
            arc = os.path.join(CORPUS, name + '.lode')
            g = 1
            while os.path.exists(os.path.join(CORPUS, '%s.g%d.manifest' % (name, g))):
                d = tempfile.mkdtemp(dir=tmp)
                r = reader('extract', arc, '-C', d, '-g', str(g))
                with open(os.path.join(CORPUS, '%s.g%d.manifest' % (name, g))) as f:
                    want = f.read().splitlines()
                ok &= r.returncode == 0 and compare('%s g%d' % (name, g), want, manifest(d))
                g += 1
            r = reader('check', arc)
            want_root = run(lode, 'info', '--root-hash', arc).stdout.strip()
            good = r.returncode == 0 and ('Root hash: ' + want_root) in r.stdout
            print('  %-40s %s' % (name + ' check and root hash', 'OK' if good else 'FAILED'))
            ok &= good
        print('Archives written by this lode:')
        for label, arc in build_history(lode, tmp):
            ok &= check_against_lode(lode, arc, label, tmp)
    print('all checks passed' if ok else 'FAILED')
    sys.exit(0 if ok else 1)


main()
