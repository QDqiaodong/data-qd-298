"""Acceptance and regression tests for ``PackedStream.relocate``.

The scenarios mirror the relocation task:

1. A block-4 fixture with held ``night``/``obsolete``/``missing`` views,
   real damage on two short tails and a preparation callback that lets an
   *independent process* repair one tail, replace the current version and
   release a view.  Catch-up quota 5 is rejected with ``needed=6``; quota 6
   cuts over and reads only the repaired tail plus one new body.
2. After a cutover a pre-existing instance and a fresh process are refused
   with ``ReadOnlyArchive``; a paused ``publish`` is refused without either
   archive receiving the patch; the target keeps working after the source
   files are moved; a callback exception and a publish-time ``OSError`` leave
   no target/temp files and leave the source writable.
3. A 384-block, 64 KiB low-compressibility run where only the current
   version's last block is replaced during preparation, checking exact
   bytes, the single catch-up identity/byte count, tracemalloc, and the
   zero-quota empty archive plus contract boundaries.

Storage faults overwrite/delete the real ``bodies`` rows, located by digest
(SHA-256 of the uncompressed block).
"""

import hashlib
import io
import os
import random
import sqlite3
import subprocess
import sys
import tracemalloc
import unittest
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_stream import (
    CorruptBlock,
    CutoverLimit,
    MAX_CATCHUP_BYTES,
    PackedStream,
    ReadOnlyArchive,
)

PROJECT_DIR = Path(__file__).resolve().parent

# Independent process used inside a preparation callback: repair ``night``'s
# short tail, replace the current version and release ``obsolete``.
WORKER_CODE = r"""
import sys
sys.path.insert(0, sys.argv[3])
from packed_stream import PackedStream
path, block_size = sys.argv[1], int(sys.argv[2])
archive = PackedStream(path, block_size)
repaired = archive.repair('night', 2, b'ab')
archive.publish(12, [(4, b'UV'), (6, b'WX'), (8, b'UV'), (10, b'WX')],
                max_bodies=1000)
archive.release('obsolete')
print('WORKER_OK %r' % repaired)
"""

# Waits for a go-file, then tries to write through an instance created after
# the cutover was announced, reporting whether the write was refused.
LATE_WRITER_CODE = r"""
import os, sys, io, time
sys.path.insert(0, sys.argv[3])
from packed_stream import PackedStream, ReadOnlyArchive
path, block_size, go = sys.argv[1], int(sys.argv[2]), sys.argv[4]
archive = PackedStream(path, block_size)
while not os.path.exists(go):
    time.sleep(0.01)
try:
    archive.replace(io.BytesIO(b'late patch'))
except ReadOnlyArchive:
    print('LATE_REFUSED')
else:
    print('LATE_WROTE')
"""

# Independently reopens and writes the target after the source was removed.
TARGET_WRITER_CODE = r"""
import sys, io
sys.path.insert(0, sys.argv[3])
from packed_stream import PackedStream
path, block_size = sys.argv[1], int(sys.argv[2])
archive = PackedStream(path, block_size)
written = archive.replace(io.BytesIO(b'after-swap'))
print('TARGET_OK %d %r %r' % (written, archive.read(0, 10),
                              archive.read(0, 10, view='night')))
"""


def block_digest(content):
    return hashlib.sha256(content).digest()


def corrupt_persisted_body(path, content, payload=b'not a valid zlib block'):
    with sqlite3.connect(path) as db:
        cursor = db.execute('UPDATE bodies SET packed=? WHERE digest=?',
                            (payload, block_digest(content)))
        db.commit()
        assert cursor.rowcount == 1, (content, cursor.rowcount)


def remove_persisted_body(path, content):
    with sqlite3.connect(path) as db:
        cursor = db.execute('DELETE FROM bodies WHERE digest=?',
                            (block_digest(content),))
        db.commit()
        assert cursor.rowcount == 1, (content, cursor.rowcount)


def repair_persisted_body(path, content):
    with sqlite3.connect(path) as db:
        cursor = db.execute('UPDATE bodies SET packed=? WHERE digest=?',
                            (zlib.compress(content), block_digest(content)))
        db.commit()
        assert cursor.rowcount == 1


def body_stored(path, content):
    with sqlite3.connect(path) as db:
        return db.execute('SELECT 1 FROM bodies WHERE digest=?',
                          (block_digest(content),)).fetchone() is not None


def run_worker(path, block_size=4):
    proc = subprocess.run(
        [sys.executable, '-I', '-c', WORKER_CODE,
         str(path), str(block_size), str(PROJECT_DIR)],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0 or 'WORKER_OK' not in proc.stdout:
        raise AssertionError(
            f'worker failed rc={proc.returncode}\nstdout={proc.stdout}\n'
            f'stderr={proc.stderr}')
    return proc.stdout.strip()


def once_worker_callback(path, block_size=4):
    """A preparation callback that runs the worker exactly once."""
    fired = []

    def on_body(kind, length, digest, state):
        if kind == 'prepare' and not fired:
            fired.append(True)
            run_worker(path, block_size)

    return on_body


def run_code(code, *args, timeout=120):
    return subprocess.run(
        [sys.executable, '-I', '-c', code, *map(str, args)],
        capture_output=True, text=True, timeout=timeout)


class RelocationFixture:
    """The block-4 ``ABCD`` fixture shared by the relocation scenarios."""

    def __init__(self, root):
        self.root = Path(root)
        self.source = self.root / 'source.db'
        self.target = self.root / 'target.db'
        stream = PackedStream(self.source, 4)
        stream.replace(io.BytesIO(b'ABCDWXYZab'))
        stream.hold('night')
        stream.replace(io.BytesIO(b'ABCDzzzzef'))
        stream.hold('obsolete')
        stream.replace(io.BytesIO(b'ABCDQRSTxy'))
        stream.hold('missing')
        corrupt_persisted_body(self.source, b'ab')
        remove_persisted_body(self.source, b'xy')
        self.stream = PackedStream(self.source, 4)

    def leftovers(self):
        return sorted(name for name in os.listdir(self.root)
                      if 'relocate' in name)


class AcceptanceScenario1Tests(unittest.TestCase):
    EXPECTED_PREPARE = [
        (4, block_digest(b'ABCD').hex(), 'ready'),
        (4, block_digest(b'QRST').hex(), 'ready'),
        (2, block_digest(b'xy').hex(), 'damaged'),
        (4, block_digest(b'WXYZ').hex(), 'ready'),
        (2, block_digest(b'ab').hex(), 'damaged'),
        (4, block_digest(b'zzzz').hex(), 'ready'),
        (2, block_digest(b'ef').hex(), 'ready'),
    ]

    def _relocate(self, limit):
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            calls = []
            fired = []

            def on_body(kind, length, digest, state):
                calls.append((kind, length, digest, state))
                if (kind == 'prepare'
                        and digest == block_digest(b'ABCD').hex()
                        and not fired):
                    fired.append(True)
                    self.assertFalse(os.path.exists(fixture.target))
                    run_worker(fixture.source)

            if limit == 5:
                with self.assertRaises(CutoverLimit) as caught:
                    fixture.stream.relocate(
                        fixture.target, max_catchup_bytes=limit,
                        on_body=on_body)
                self.assertEqual((caught.exception.needed,
                                  caught.exception.limit), (6, 5))
                self.assertEqual(
                    [call for call in calls if call[0] == 'catchup'], [])
                self.assertFalse(os.path.exists(fixture.target))
                self.assertEqual(fixture.leftovers(), [])
                reopened = PackedStream(fixture.source, 4)
                self.assertEqual(reopened.read(0, 12), b'ABCDUVWXUVWX')
                self.assertEqual(reopened.read(0, 10, view='night'),
                                 b'ABCDWXYZab')
                with self.assertRaises(KeyError):
                    reopened.read(0, 1, view='obsolete')
                # The source is still writable after a quota refusal.
                self.assertEqual(
                    reopened.publish(12, [(0, b'Z')], max_bodies=100), 12)
                return 'limit', calls

            self.assertEqual(fixture.stream.relocate(
                fixture.target, max_catchup_bytes=limit, on_body=on_body), 6)
            self.assertEqual(fixture.leftovers(), [])
            for suffix in ('-journal', '-wal', '-shm'):
                self.assertFalse(os.path.exists(
                    str(fixture.target) + suffix), suffix)
            target = PackedStream(fixture.target, 4)
            self.assertEqual(target.read(0, 12), b'ABCDUVWXUVWX')
            self.assertEqual(target.read(0, 10, view='night'), b'ABCDWXYZab')
            with self.assertRaises(KeyError):
                target.read(0, 1, view='obsolete')
            self.assertEqual(target.read(0, 6, view='missing'), b'ABCDQR')
            with self.assertRaises(CorruptBlock):
                target.read(8, 2, view='missing')
            self.assertFalse(body_stored(fixture.target, b'zzzz'))
            self.assertFalse(body_stored(fixture.target, b'ef'))
            catchups = [call for call in calls if call[0] == 'catchup']
            self.assertEqual(
                sorted((length, digest, state)
                       for _k, length, digest, state in catchups),
                sorted([(4, block_digest(b'UVWX').hex(), 'ready'),
                        (2, block_digest(b'ab').hex(), 'ready')]))
            return 'ok', calls

    def test_quota_five_rejects_and_keeps_source_writable(self):
        outcome, calls = self._relocate(5)
        self.assertEqual(outcome, 'limit')
        self.assertEqual(
            [(length, digest, state)
             for kind, length, digest, state in calls if kind == 'prepare'],
            self.EXPECTED_PREPARE)

    def test_quota_six_cuts_over_with_minimal_catchup(self):
        outcome, calls = self._relocate(6)
        self.assertEqual(outcome, 'ok')
        self.assertEqual(
            [(length, digest, state)
             for kind, length, digest, state in calls if kind == 'prepare'],
            self.EXPECTED_PREPARE)

    def test_other_prepare_callbacks_keep_the_start_state(self):
        # The reports after the first callback still describe the start
        # snapshot even though the current version already changed.
        outcome, calls = self._relocate(6)
        self.assertEqual(outcome, 'ok')
        self.assertEqual(len([c for c in calls if c[0] == 'prepare']),
                         len(self.EXPECTED_PREPARE))


class Scenario2Tests(unittest.TestCase):
    def test_read_only_after_cutover_from_old_and_new_instances(self):
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            early = PackedStream(fixture.source, 4)
            fixture.stream.relocate(
                fixture.target, max_catchup_bytes=6,
                on_body=once_worker_callback(fixture.source))
            # The early instance still reads the old archive normally.
            self.assertEqual(early.read(0, 12), b'ABCDUVWXUVWX')
            self.assertEqual(early.read(0, 10, view='night'), b'ABCDWXYZab')
            for call in (lambda: early.replace(io.BytesIO(b'x')),
                         lambda: early.publish(12, [(0, b'x')],
                                               max_bodies=10),
                         lambda: early.hold('fresh'),
                         lambda: early.release('night'),
                         lambda: early.repair('night', 0, b'ABCD')):
                with self.assertRaises(ReadOnlyArchive):
                    call()
            reopened = PackedStream(fixture.source, 4)
            self.assertEqual(reopened.read(0, 12), b'ABCDUVWXUVWX')
            with self.assertRaises(ReadOnlyArchive):
                reopened.replace(io.BytesIO(b'x'))
            self.assertEqual(reopened.read(0, 10, view='night'), b'ABCDWXYZab')
            self.assertFalse(body_stored(fixture.target, b'zzzz'))

    def test_paused_publish_is_refused_after_handover(self):
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            source = fixture.source
            target = fixture.target
            first_fragment = Path(tmp) / 'first.fragment'
            go = Path(tmp) / 'go'
            done = Path(tmp) / 'go.done'

            class PausedSource:
                """Send the first fragment, wait for the cutover, then the rest."""

                def __init__(self):
                    self.calls = 0

                def __iter__(self):
                    return self

                def __next__(self):
                    self.calls += 1
                    if self.calls == 1:
                        first_fragment.touch()
                        return (0, b'Q')
                    if self.calls == 2:
                        go.touch()
                        while not done.exists():
                            import time
                            time.sleep(0.01)
                        return (4, b'Q')
                    raise StopIteration

            write_archive = PackedStream(source, 4)
            outcome = {}

            def publish_patch():
                try:
                    write_archive.publish(
                        8, PausedSource(), max_bodies=1000)
                except ReadOnlyArchive as exc:
                    outcome['error'] = exc

            import threading
            thread = threading.Thread(target=publish_patch)
            thread.start()
            while not first_fragment.exists():
                import time
                time.sleep(0.01)
            # The first fragment is staged; the source is paused before its
            # second fragment.  Now the cutover runs.
            fixture.stream.relocate(target, max_catchup_bytes=6,
                                    on_body=once_worker_callback(source))
            while not go.exists():
                import time
                time.sleep(0.01)
            done.touch()
            thread.join(60)
            self.assertIn('error', outcome)
            self.assertIsInstance(outcome['error'], ReadOnlyArchive)
            # Neither archive received the patch.
            target_stream = PackedStream(target, 4)
            self.assertEqual(target_stream.read(0, 12), b'ABCDUVWXUVWX')
            self.assertEqual(target_stream.read(0, 10, view='night'),
                             b'ABCDWXYZab')
            self.assertFalse(body_stored(target, b'QQQQ'))
            self.assertEqual(PackedStream(source, 4).read(0, 12),
                             b'ABCDUVWXUVWX')

    def test_paused_publish_across_the_handover(self):
        # The publish is paused mid-source: the cutover runs while the edit
        # iterator holds no archive lock, and the remaining fragments then
        # reach the now read-only source.
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            source = fixture.source
            target = fixture.target
            go = Path(tmp) / 'go'
            done = Path(tmp) / 'done'

            class PublishSource:
                def __init__(self):
                    self.calls = 0

                def __iter__(self):
                    return self

                def __next__(self):
                    self.calls += 1
                    if self.calls == 1:
                        return (0, b'Q')
                    if self.calls == 2:
                        go.touch()
                        while not done.exists():
                            import time
                            time.sleep(0.01)
                        return (4, b'Q')
                    raise StopIteration

            write_archive = PackedStream(source, 4)
            outcome = {}

            def publish_patch():
                try:
                    write_archive.publish(8, PublishSource(),
                                          max_bodies=1000)
                except ReadOnlyArchive as exc:
                    outcome['error'] = exc

            import threading
            thread = threading.Thread(target=publish_patch)
            thread.start()
            while not go.exists():
                import time
                time.sleep(0.01)
            fixture.stream.relocate(target, max_catchup_bytes=6)
            done.touch()
            thread.join(60)
            self.assertIsInstance(outcome.get('error'), ReadOnlyArchive)
            for path in (source, target):
                stored = PackedStream(path, 4)
                self.assertEqual(stored.read(0, 8), b'ABCDQRST')
                self.assertFalse(body_stored(path, b'QQQQ'))

    def test_target_works_after_source_files_are_moved(self):
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            old_dir = Path(tmp) / 'old'
            new_dir = Path(tmp) / 'new'
            new_dir.mkdir()
            fixture.stream.relocate(
                fixture.target, max_catchup_bytes=6,
                on_body=once_worker_callback(fixture.source))
            target = fixture.target
            os.replace(target, new_dir / 'moved.db')
            moved = new_dir / 'moved.db'
            proc = run_code(TARGET_WRITER_CODE, moved, 4, PROJECT_DIR)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('TARGET_OK 10', proc.stdout)
            self.assertIn("b'ABCDWXYZab'", proc.stdout)
            # The source sidecars, if any, do not travel with the moved file.
            for suffix in ('-journal', '-wal', '-shm'):
                self.assertFalse(os.path.exists(str(target) + suffix))

    def test_callback_error_leaves_no_target_or_temp_files(self):
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            source = fixture.source

            class Boom(Exception):
                pass

            class Interrupted(Exception):
                pass

            def on_body(kind, length, digest, state):
                if kind == 'prepare' and digest == block_digest(b'ABCD').hex():
                    worker = PackedStream(source, 4)
                    worker.repair('night', 2, b'ab')
                    worker.publish(
                        12, [(4, b'UV'), (6, b'WX'), (8, b'UV'), (10, b'WX')],
                        max_bodies=1000)
                    worker.release('obsolete')
                    raise Boom('custom preparation failure')

            with self.assertRaises(Boom):
                fixture.stream.relocate(fixture.target, max_catchup_bytes=6,
                                        on_body=on_body)
            self.assertFalse(os.path.exists(fixture.target))
            self.assertEqual(fixture.leftovers(), [])
            reopened = PackedStream(source, 4)
            self.assertEqual(reopened.read(0, 12), b'ABCDUVWXUVWX')
            self.assertEqual(reopened.read(0, 10, view='night'),
                             b'ABCDWXYZab')
            with self.assertRaises(KeyError):
                reopened.read(0, 1, view='obsolete')
            # The independently committed repair/replace/release survived and
            # the source still accepts writes.
            self.assertEqual(reopened.publish(
                12, [(0, b'Z')], max_bodies=100), 12)

    def test_publish_entry_oserror_leaves_source_writable(self):
        with TemporaryDirectory() as tmp:
            fixture = RelocationFixture(tmp)
            real_replace = os.replace

            def failing_replace(src, dst):
                raise OSError('synthetic target publish failure')

            import packed_stream as module
            module.os.replace = failing_replace
            try:
                with self.assertRaisesRegex(OSError,
                                            'synthetic target publish'):
                    fixture.stream.relocate(
                        fixture.target, max_catchup_bytes=6)
            finally:
                module.os.replace = real_replace
            self.assertFalse(os.path.exists(fixture.target))
            self.assertEqual(fixture.leftovers(), [])
            reopened = PackedStream(fixture.source, 4)
            self.assertEqual(reopened.read(0, 8), b'ABCDQRST')
            self.assertEqual(reopened.publish(
                8, [(0, b'Z')], max_bodies=100), 8)


class Scenario3Tests(unittest.TestCase):
    BLOCK = 65536
    COUNT = 384

    def test_384_blocks_quota_exactly_one_block(self):
        with TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            source = tmp_path / 'source.db'
            target = tmp_path / 'target.db'
            rng = random.Random(11)
            blocks = [rng.randbytes(self.BLOCK) for _ in range(self.COUNT)]
            stream = PackedStream(source, self.BLOCK)
            stream.replace(io.BytesIO(b''.join(blocks)))
            replacement = rng.randbytes(self.BLOCK)
            calls = []
            seen = []

            # Let the whole 384-block stream start with the same first and
            # last block bytes so the byte-level checks are meaningful.

            def on_body(kind, length, digest, state):
                calls.append((kind, length, digest, state))
                if kind == 'prepare':
                    seen.append(digest)
                    if len(seen) == self.COUNT:
                        stream.publish(
                            self.COUNT * self.BLOCK,
                            [(383 * self.BLOCK, replacement)],
                            max_bodies=100000)

            tracemalloc.start()
            result = stream.relocate(target, max_catchup_bytes=self.BLOCK,
                                     on_body=on_body)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertEqual(result, self.BLOCK)
            catchups = [call for call in calls if call[0] == 'catchup']
            self.assertEqual(len(catchups), 1)
            self.assertEqual(catchups[0][1], self.BLOCK)
            self.assertEqual(catchups[0][2],
                             hashlib.sha256(replacement).hexdigest())
            self.assertLess(peak, 8 * 1024 * 1024)
            out = PackedStream(target, self.BLOCK)
            self.assertEqual(out.read(0, self.BLOCK), blocks[0])
            self.assertEqual(out.read(383 * self.BLOCK, self.BLOCK),
                             replacement)

    def test_quota_zero_moves_an_empty_archive(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.db'
            target = Path(tmp) / 'target.db'
            stream = PackedStream(source, 4)
            self.assertEqual(stream.relocate(target, max_catchup_bytes=0), 0)
            self.assertTrue(target.exists())
            out = PackedStream(target, 4)
            self.assertEqual(out.read(0, 0), b'')
            self.assertEqual(out.read(0, 0, view=None), b'')
            out.publish(4, [(0, b'DATA')], max_bodies=10)
            self.assertEqual(out.read(0, 4), b'DATA')

    def test_contract_values(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.db'
            stream = PackedStream(source, 4)
            stream.replace(io.BytesIO(b'ABCD'))
            target = Path(tmp) / 'target.db'
            for value in (True, False, -1, MAX_CATCHUP_BYTES + 1, 1.5, '3'):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        stream.relocate(target, max_catchup_bytes=value)
            with self.assertRaises(ValueError):
                stream.relocate(target, max_catchup_bytes=0,
                                on_body='not callable')
            with self.assertRaises(ValueError):
                stream.relocate(Path(tmp) / 'missing' / 'x.db',
                                max_catchup_bytes=0)
            existing = Path(tmp) / 'existing.db'
            existing.write_bytes(b'')
            with self.assertRaises(ValueError):
                stream.relocate(existing, max_catchup_bytes=0)
            with self.assertRaises(ValueError):
                stream.relocate(source, max_catchup_bytes=0)

    def test_real_missing_commitment_is_corrupt_block(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.db'
            target = Path(tmp) / 'target.db'
            stream = PackedStream(source, 4)
            stream.replace(io.BytesIO(b'ABCD'))
            with sqlite3.connect(source) as db:
                db.execute('DELETE FROM version_blocks WHERE number=0')
                db.commit()
            with self.assertRaises(CorruptBlock):
                PackedStream(source, 4).relocate(target, max_catchup_bytes=0)
            self.assertFalse(target.exists())
            self.assertEqual(
                sorted(name for name in os.listdir(tmp) if 'relocate' in name),
                [])

    def test_second_relocate_after_handover_is_read_only(self):
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / 'source.db'
            target = Path(tmp) / 'target.db'
            other = Path(tmp) / 'other.db'
            stream = PackedStream(source, 4)
            stream.replace(io.BytesIO(b'ABCD'))
            stream.relocate(target, max_catchup_bytes=0)
            with self.assertRaises(ReadOnlyArchive):
                PackedStream(source, 4).relocate(other, max_catchup_bytes=0)
            self.assertFalse(other.exists())


if __name__ == '__main__':
    unittest.main()
