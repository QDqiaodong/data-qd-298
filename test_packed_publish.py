"""Acceptance and regression tests for fixed views, patch publish and repair.

The scenarios in ``AcceptanceScenario*`` mirror the task's acceptance list:
quota sharing across held views, content-addressed body corruption and
cross-process interleaved repair, plus streaming memory and boundary checks.
Storage faults really overwrite/delete the persisted ``bodies`` rows, located
through the public storage layout (digest = SHA-256 of the uncompressed
block).
"""

import hashlib
import io
import sqlite3
import subprocess
import sys
import tracemalloc
import unittest
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_stream import (
    CapacityExceeded,
    CorruptBlock,
    MAX_HOLDS,
    PackedStream,
)

PROJECT_DIR = Path(__file__).resolve().parent

# Runs in a *separate* process while a publish iterator is paused between
# fragments.  It reads a healthy block of the held view and then repairs the
# corrupted short tail of export0, exactly as the acceptance interleaving
# requires.
WORKER_CODE = r"""
import sys
sys.path.insert(0, sys.argv[3])
from packed_stream import PackedStream
path, block_size = sys.argv[1], int(sys.argv[2])
archive = PackedStream(path, block_size)
wxyz = archive.read(4, 4, view='export0')
assert wxyz == b'WXYZ', wxyz
repaired = archive.repair('export0', 2, b'ab')
print('WORKER_OK read=%r repair=%r' % (wxyz, repaired))
"""


def block_digest(content):
    return hashlib.sha256(content).digest()


def corrupt_persisted_body(path, content, payload=b'not a valid zlib block'):
    """Overwrite the real compressed body of the block whose plaintext is *content*."""
    with sqlite3.connect(path) as db:
        cursor = db.execute('UPDATE bodies SET packed=? WHERE digest=?',
                            (payload, block_digest(content)))
        db.commit()
        assert cursor.rowcount == 1, (content, cursor.rowcount)


def remove_persisted_body(path, content):
    """Delete the real persisted body row for the block whose plaintext is *content*."""
    with sqlite3.connect(path) as db:
        cursor = db.execute('DELETE FROM bodies WHERE digest=?',
                            (block_digest(content),))
        db.commit()
        assert cursor.rowcount == 1, (content, cursor.rowcount)


def run_repair_worker(path, block_size=4):
    proc = subprocess.run(
        [sys.executable, '-I', '-c', WORKER_CODE,
         str(path), str(block_size), str(PROJECT_DIR)],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise AssertionError(
            f'helper process failed rc={proc.returncode}\n'
            f'stdout={proc.stdout}\nstderr={proc.stderr}')
    if 'WORKER_OK' not in proc.stdout:
        raise AssertionError(f'helper produced no success marker: {proc.stdout!r}')
    return proc.stdout.strip()


class InterleaveSource:
    """Yield ``cd``@10 and ``ef``@12, then let another process act before ending.

    The third ``__next__`` call is the "fetching the next fragment" pause: the
    publish loop is suspended inside this call and holds no write transaction.
    """

    def __init__(self, path, block_size=4, fail_after_repair=False):
        self.path = path
        self.block_size = block_size
        self.fail_after_repair = fail_after_repair
        self.calls = 0
        self.worker_output = None

    def __iter__(self):
        return self

    def __next__(self):
        self.calls += 1
        if self.calls == 1:
            return (10, b'cd')
        if self.calls == 2:
            return (12, b'ef')
        self.worker_output = run_repair_worker(self.path, self.block_size)
        if self.fail_after_repair:
            raise OSError('remote patch source stalled after repair')
        raise StopIteration


class FixedViewTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'stream.db'
        self.stream = PackedStream(self.path, 4)
        self.assertEqual(self.stream.replace(io.BytesIO(b'ABCDWXYZab')), 10)

    def test_hold_read_release_and_cross_instance_persistence(self):
        self.stream.hold('export0')
        self.assertEqual(self.stream.read(0, 4, view='export0'), b'ABCD')
        self.assertEqual(self.stream.read(4, 6, view='export0'), b'WXYZab')
        # A brand-new instance (as a reopened process would use) sees the hold.
        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(0, 10, view='export0'),
                         b'ABCDWXYZab')
        self.assertEqual(reopened.read(8, 0, view='export0'), b'')
        # Release through the new instance; the name can then be re-held.
        reopened.release('export0')
        with self.assertRaises(KeyError):
            self.stream.read(0, 1, view='export0')
        with self.assertRaises(KeyError):
            self.stream.release('export0')
        self.stream.hold('export0')
        self.assertEqual(self.stream.read(8, 2, view='export0'), b'ab')

    def test_name_grammar_and_eight_hold_limit(self):
        valid = ['a', 'A', '0', '-', '_', '.', 'a.b_c-d', 'Z9._-',
                 '...', 'a' * 64, 'A' * 64]
        for name in valid:
            self.stream.hold(name)
            self.stream.release(name)
        invalid = ['', 'a b', 'a/b', 'a:b', 'a+b', 'a@b', 'a' * 65,
                   'café', 'na me', 'view#1', 'a\x00b']
        for name in invalid:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.stream.hold(name)
        names = [f'v{i}' for i in range(MAX_HOLDS)]
        for name in names:
            self.stream.hold(name)
        with self.assertRaises(ValueError):
            self.stream.hold('ninth')
        with self.assertRaises(ValueError):
            self.stream.hold('v0')
        # Releasing one frees a slot and the name becomes reusable.
        self.stream.release('v0')
        self.stream.hold('v0')

    def test_illegal_name_on_read_is_value_error_unknown_legal_is_keyerror(self):
        with self.assertRaises(ValueError):
            self.stream.read(0, 1, view='bad name')
        with self.assertRaises(ValueError):
            self.stream.release('bad/name')
        with self.assertRaises(KeyError):
            self.stream.read(0, 1, view='missing')
        with self.assertRaises(KeyError):
            self.stream.release('missing')

    def test_hold_pins_current_against_successful_and_failed_replace(self):
        self.stream.hold('export0')
        self.assertEqual(self.stream.replace(io.BytesIO(b'NEWCONTENT')), 10)
        self.assertEqual(self.stream.read(0, 10), b'NEWCONTENT')
        self.assertEqual(self.stream.read(0, 10, view='export0'),
                         b'ABCDWXYZab')

        class InterruptedInput(io.BytesIO):
            def read(self, size):
                if self.tell() == 4:
                    raise OSError('synthetic source disconnected')
                return super().read(size)

        with self.assertRaisesRegex(OSError, 'disconnected'):
            self.stream.replace(InterruptedInput(b'replacement'))
        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(0, 10), b'NEWCONTENT')
        self.assertEqual(reopened.read(0, 10, view='export0'),
                         b'ABCDWXYZab')

    def test_view_uses_its_own_length_after_current_grows(self):
        self.stream.hold('export0')
        self.assertEqual(
            self.stream.publish(12, [(10, b'cd')], max_bodies=4), 12)
        self.assertEqual(self.stream.read(0, 12), b'ABCDWXYZabcd')
        self.assertEqual(self.stream.read(0, 10, view='export0'),
                         b'ABCDWXYZab')
        with self.assertRaises(ValueError):
            self.stream.read(10, 1, view='export0')
        self.assertEqual(self.stream.read(10, 0, view='export0'), b'')


class AcceptanceScenario1Tests(unittest.TestCase):
    """Acceptance item 1: quota 3 rejection, quota 4 success, export1 pin."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'stream.db'
        self.ps = PackedStream(self.path, 4)
        self.assertEqual(self.ps.replace(io.BytesIO(b'ABCDWXYZab')), 10)
        self.ps.hold('export0')
        self.assertEqual(self.ps.read(0, 4), b'ABCD')
        self.edits = [(4, b'AB'), (6, b'CD'), (10, b'cd')]

    def test_quota_reject_then_success_then_export1_and_source_failure(self):
        # Quota 3: final union needs ABCD, WXYZ, ab (export0) plus abcd (new).
        with self.assertRaises(CapacityExceeded) as caught:
            self.ps.publish(12, iter(self.edits), max_bodies=3)
        self.assertEqual(caught.exception.limit, 3)
        self.assertEqual(caught.exception.needed, 4)

        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(0, 10), b'ABCDWXYZab')
        self.assertEqual(reopened.read(4, 6, view='export0'), b'WXYZab')

        # Quota 4 accepts the identical patch.
        self.assertEqual(self.ps.publish(12, iter(self.edits), max_bodies=4),
                         12)
        self.assertEqual(self.ps.read(0, 12), b'ABCDABCDabcd')
        self.assertEqual(self.ps.read(4, 6, view='export0'), b'WXYZab')

        # Pin the new current as export1 and change the middle block to QRST.
        self.ps.hold('export1')
        with self.assertRaises(CapacityExceeded) as caught:
            self.ps.publish(12, [(4, b'QRST')], max_bodies=3)
        # V2 {ABCD,QRST,abcd} + export1 {ABCD,abcd} + export0 {ABCD,WXYZ,ab}
        self.assertEqual(caught.exception.needed, 5)

        # Releasing export0 leaves exactly three shared identities.
        self.ps.release('export0')
        self.assertEqual(
            self.ps.publish(12, [(4, b'QRST')], max_bodies=3), 12)
        self.assertEqual(self.ps.read(0, 12), b'ABCDQRSTabcd')
        self.assertEqual(self.ps.read(4, 4, view='export1'), b'ABCD')
        self.assertEqual(self.ps.read(0, 12, view='export1'),
                         b'ABCDABCDabcd')

        # A source that yields a valid fragment and then fails must not change
        # the published result.
        class FailingSource:
            def __iter__(self):
                yield (0, b'ZZZZ')
                raise OSError('synthetic patch source failure')

        with self.assertRaisesRegex(OSError, 'synthetic patch source failure'):
            self.ps.publish(12, FailingSource(), max_bodies=3)
        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(0, 12), b'ABCDQRSTabcd')
        self.assertEqual(reopened.read(0, 12, view='export1'),
                         b'ABCDABCDabcd')
        with self.assertRaises(KeyError):
            reopened.read(0, 1, view='export0')


class AcceptanceScenario2Tests(unittest.TestCase):
    """Acceptance item 2: one shared ABCD body corruption hits all refs."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'stream.db'
        self.ps = PackedStream(self.path, 4)
        self.ps.replace(io.BytesIO(b'ABCDWXYZab'))
        self.ps.hold('export0')
        # V1 = ABCD|ABCD|abcd
        self.ps.publish(12, [(4, b'AB'), (6, b'CD'), (10, b'cd')],
                        max_bodies=4)
        self.ps.hold('export1')
        self.assertEqual(self.ps.read(0, 12), b'ABCDABCDabcd')
        self.assertEqual(self.ps.read(0, 12, view='export1'),
                         b'ABCDABCDabcd')

    def test_shared_corruption_publish_repair_and_tail_removal(self):
        corrupt_persisted_body(self.path, b'ABCD')

        for view, offset, length, label in [
                ('export0', 0, 4, 'export0 block 0'),
                ('export1', 0, 4, 'export1 block 0'),
                ('export1', 4, 4, 'export1 block 1')]:
            with self.subTest(label=label):
                with self.assertRaises(CorruptBlock):
                    self.ps.read(offset, length, view=view)
        # Healthy tails stay readable.
        self.assertEqual(self.ps.read(8, 2, view='export0'), b'ab')
        self.assertEqual(self.ps.read(8, 4, view='export1'), b'abcd')

        # Repair with the wrong candidate is rejected and changes nothing.
        with self.assertRaises(ValueError):
            self.ps.repair('export0', 0, b'XXXX')
        with self.assertRaises(CorruptBlock):
            self.ps.read(0, 4, view='export0')

        # Fully overwrite current block 0 with QRST via two fragments; the
        # corrupted ABCD body is inherited (retained) by the new middle block.
        self.assertEqual(
            self.ps.publish(12, [(0, b'QR'), (2, b'ST')], max_bodies=5), 12)
        self.assertEqual(self.ps.read(0, 4), b'QRST')
        with self.assertRaises(CorruptBlock):
            self.ps.read(0, 4, view='export0')
        with self.assertRaises(CorruptBlock):
            self.ps.read(4, 4)

        # Repairing the shared ABCD body through export0 restores every ref.
        self.assertTrue(self.ps.repair('export0', 0, b'ABCD'))
        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(0, 4, view='export0'), b'ABCD')
        self.assertEqual(reopened.read(0, 4, view='export1'), b'ABCD')
        self.assertEqual(reopened.read(4, 4, view='export1'), b'ABCD')
        self.assertEqual(reopened.read(4, 4), b'ABCD')
        # The new current block 0 remains QRST (different content identity).
        self.assertEqual(reopened.read(0, 4), b'QRST')

        # Remove the persisted short-tail body ab: export0 tail fails while
        # the current abcd tail stays readable.
        remove_persisted_body(self.path, b'ab')
        with self.assertRaises(CorruptBlock):
            self.ps.read(8, 2, view='export0')
        self.assertEqual(self.ps.read(8, 4), b'abcd')
        self.assertTrue(self.ps.repair('export0', 2, b'ab'))
        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(8, 2, view='export0'), b'ab')
        self.assertEqual(reopened.read(8, 4), b'abcd')

    def test_repair_healthy_candidate_returns_false(self):
        self.assertFalse(self.ps.repair('export0', 0, b'ABCD'))
        self.assertFalse(self.ps.repair(None, 2, b'abcd'))


class AcceptanceScenario3Tests(unittest.TestCase):
    """Acceptance item 3: interleaved cross-process repair during fetch."""

    def _fresh_corrupted_library(self, name='stream.db'):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        ps = PackedStream(path, 4)
        ps.replace(io.BytesIO(b'ABCDWXYZab'))
        ps.hold('export0')
        corrupt_persisted_body(path, b'ab')
        return tmp, path, ps

    def test_unrepaired_inheritance_fails_and_length_is_unchanged(self):
        _tmp, path, ps = self._fresh_corrupted_library()
        with self.assertRaises(CorruptBlock):
            ps.publish(14, [(10, b'cd'), (12, b'ef')], max_bodies=5)
        reopened = PackedStream(path, 4)
        self.assertEqual(reopened.read(0, 8), b'ABCDWXYZ')
        with self.assertRaises(ValueError):
            reopened.read(10, 1)
        with self.assertRaises(CorruptBlock):
            reopened.read(8, 2, view='export0')

    def test_interleaved_process_repair_makes_publish_succeed(self):
        _tmp, path, ps = self._fresh_corrupted_library()
        source = InterleaveSource(path)
        self.assertEqual(ps.publish(14, source, max_bodies=5), 14)
        self.assertEqual(source.calls, 3)
        self.assertIn('WORKER_OK', source.worker_output)
        # New current tail is abcdef; export0 keeps its own short ab.
        self.assertEqual(ps.read(8, 6), b'abcdef')
        self.assertEqual(ps.read(0, 14), b'ABCDWXYZabcdef')
        self.assertEqual(ps.read(8, 2, view='export0'), b'ab')
        self.assertEqual(ps.read(0, 10, view='export0'), b'ABCDWXYZab')
        reopened = PackedStream(path, 4)
        self.assertEqual(reopened.read(8, 6), b'abcdef')
        self.assertEqual(reopened.read(8, 2, view='export0'), b'ab')

    def test_interleaved_repair_survives_source_failure(self):
        _tmp, path, ps = self._fresh_corrupted_library('stream-fail.db')
        source = InterleaveSource(path, fail_after_repair=True)
        with self.assertRaisesRegex(OSError, 'stalled after repair'):
            ps.publish(14, source, max_bodies=5)
        # The failed publish did not expand the current stream.
        reopened = PackedStream(path, 4)
        self.assertEqual(reopened.read(0, 10), b'ABCDWXYZab')
        with self.assertRaises(ValueError):
            reopened.read(10, 1)
        # The helper process's independent repair is committed and durable.
        self.assertEqual(reopened.read(8, 2, view='export0'), b'ab')
        self.assertEqual(reopened.read(0, 10, view='export0'),
                         b'ABCDWXYZab')


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'boundary.db'
        self.ps = PackedStream(self.path, 4)

    def test_cross_block_fragment(self):
        self.ps.replace(io.BytesIO(b'ABCDEFGH'))  # ABCD|EFGH
        # (2, b'XYZW') spans the boundary at offset 4.
        self.assertEqual(self.ps.publish(8, [(2, b'XYZW')], max_bodies=10), 8)
        self.assertEqual(self.ps.read(0, 8), b'ABXYZWGH')

    def test_shorten_into_middle_block_needs_verifiable_source(self):
        self.ps.replace(io.BytesIO(b'ABCDWXYZab'))  # ABCD|WXYZ|ab
        corrupt_persisted_body(self.path, b'WXYZ')
        # Shortening to 6 keeps the prefix WX of the old middle block.
        with self.assertRaises(CorruptBlock):
            self.ps.publish(6, [], max_bodies=10)
        self.assertTrue(self.ps.repair(None, 1, b'WXYZ'))
        self.assertEqual(self.ps.publish(6, [], max_bodies=10), 6)
        self.assertEqual(self.ps.read(0, 6), b'ABCDWX')
        with self.assertRaises(ValueError):
            self.ps.read(6, 1)
        # A cut block whose new bytes are fully supplied needs no old check.
        corrupt_persisted_body(self.path, b'WX')
        self.assertEqual(self.ps.publish(5, [(4, b'Q')], max_bodies=10), 5)
        self.assertEqual(self.ps.read(0, 5), b'ABCDQ')

    def test_expansion_leaving_a_gap_is_rejected_and_rolled_back(self):
        self.ps.replace(io.BytesIO(b'ABCD'))
        # [6, 8) is supplied but offsets 4..5 beyond the old length are a gap.
        with self.assertRaises(ValueError):
            self.ps.publish(8, [(6, b'GH')], max_bodies=10)
        reopened = PackedStream(self.path, 4)
        self.assertEqual(reopened.read(0, 4), b'ABCD')
        with self.assertRaises(ValueError):
            reopened.read(4, 1)
        # Complete coverage of the new block succeeds.
        self.assertEqual(
            self.ps.publish(8, [(4, b'EFGH')], max_bodies=10), 8)
        self.assertEqual(self.ps.read(0, 8), b'ABCDEFGH')

    def test_read_only_checks_blocks_intersected_by_range(self):
        self.ps.replace(io.BytesIO(b'ABCDEFGHIJ'))  # ABCD|EFGH|IJ
        corrupt_persisted_body(self.path, b'IJ')
        self.assertEqual(self.ps.read(0, 8), b'ABCDEFGH')
        self.assertEqual(self.ps.read(4, 4), b'EFGH')
        with self.assertRaises(CorruptBlock):
            self.ps.read(8, 2)


class PublishContractTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'contract.db'
        self.ps = PackedStream(self.path, 65536)

    def test_scalar_contracts(self):
        for bad_size in [-1, 1.0, '12', True, None]:
            with self.subTest(bad_size=bad_size):
                with self.assertRaises(ValueError):
                    self.ps.publish(bad_size, [], max_bodies=1)
        for bad_quota in [0, -1, 1.5, True, '4', None]:
            with self.subTest(bad_quota=bad_quota):
                with self.assertRaises(ValueError):
                    self.ps.publish(0, [], max_bodies=bad_quota)
        with self.assertRaises(ValueError):
            self.ps.publish(4, 123, max_bodies=1)  # edits not iterable
        with self.assertRaises(ValueError):
            self.ps.publish(4, [b'ABCD'], max_bodies=1)  # item not a pair
        with self.assertRaises(ValueError):
            self.ps.publish(4, [(0,)], max_bodies=1)

    def test_logical_block_cap(self):
        small = PackedStream(Path(self._tmp.name) / 'small.db', 1)
        with self.assertRaises(ValueError):
            small.publish(8193, [], max_bodies=1)

    def test_edit_item_cap(self):
        def many_edits():
            for i in range(16_385):
                yield (i, b'x')
        with self.assertRaises(ValueError):
            self.ps.publish(20_000, many_edits(), max_bodies=10_000)

    def test_fragment_shape_and_interval_rules(self):
        tiny = PackedStream(Path(self._tmp.name) / 'tiny.db', 4)
        with self.assertRaises(ValueError):
            tiny.publish(8, [(0, b'12345')], max_bodies=10)  # > block length
        with self.assertRaises(ValueError):
            tiny.publish(3, [(0, b'ABCD')], max_bodies=10)  # outside size
        with self.assertRaises(ValueError):
            tiny.publish(8, [(0, b'ABC'), (2, b'D')], max_bodies=10)  # overlap
        with self.assertRaises(ValueError):
            tiny.publish(8, [(4, b'AB'), (2, b'CD')], max_bodies=10)  # order
        # Adjacent fragments are fine and fully provide the new stream.
        self.assertEqual(
            tiny.publish(8, [(0, b'ABCD'), (4, b'EFGH')], max_bodies=4), 8)
        self.assertEqual(tiny.read(0, 8), b'ABCDEFGH')

    def test_source_errors_propagate_unchanged(self):
        class SourceBoom(RuntimeError):
            pass

        def source():
            yield (0, b'ABCD')
            raise SourceBoom('from the patch source')

        with self.assertRaises(SourceBoom) as caught:
            self.ps.publish(4, source(), max_bodies=1)
        self.assertEqual(str(caught.exception), 'from the patch source')
        # Nothing was published.
        reopened = PackedStream(self.path, 65536)
        self.assertEqual(reopened.read(0, 0), b'')

    def test_empty_publish_keeps_references_and_quota_exact(self):
        small = PackedStream(Path(self._tmp.name) / 'empty.db', 4)
        small.replace(io.BytesIO(b'ABCDWXYZab'))
        self.assertEqual(small.publish(10, [], max_bodies=3), 10)
        self.assertEqual(small.read(0, 10), b'ABCDWXYZab')
        with self.assertRaises(CapacityExceeded):
            small.publish(10, [], max_bodies=2)

    def test_repair_contracts(self):
        small = PackedStream(Path(self._tmp.name) / 'repair.db', 4)
        small.replace(io.BytesIO(b'ABCDWXYZab'))
        small.hold('export0')
        with self.assertRaises(KeyError):
            small.repair('ghost', 0, b'ABCD')
        with self.assertRaises(ValueError):
            small.repair(None, -1, b'ABCD')
        with self.assertRaises(ValueError):
            small.repair(None, 3, b'x')  # only blocks 0..2
        with self.assertRaises(ValueError):
            small.repair(None, 0, b'ABC')  # wrong committed length
        with self.assertRaises(ValueError):
            small.repair(None, 0, b'XXXX')  # wrong SHA-256
        self.assertFalse(small.repair(None, 0, b'ABCD'))
        self.assertFalse(small.repair('export0', 0, b'ABCD'))
        corrupt_persisted_body(Path(small.path), b'ABCD')
        self.assertTrue(small.repair(None, 0, b'ABCD'))
        self.assertEqual(small.read(0, 4, view='export0'), b'ABCD')
        remove_persisted_body(Path(small.path), b'WXYZ')
        self.assertTrue(small.repair('export0', 1, b'WXYZ'))
        self.assertEqual(small.read(4, 4), b'WXYZ')
        self.assertEqual(small.read(4, 4, view='export0'), b'WXYZ')

    def test_legacy_schema_is_migrated_and_usable(self):
        path = Path(self._tmp.name) / 'legacy.db'
        block_size = 4
        payload = b'ABCDEFGHIJ'  # ABCD|EFGH|IJ
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE layout (id INTEGER PRIMARY KEY CHECK(id=1), '
                       'block_size INTEGER NOT NULL, size INTEGER NOT NULL)')
            db.execute('INSERT INTO layout VALUES (1, ?, ?)',
                       (block_size, len(payload)))
            db.execute('CREATE TABLE blocks (number INTEGER PRIMARY KEY, '
                       'digest BLOB NOT NULL, packed BLOB NOT NULL)')
            for number in range(3):
                chunk = payload[number * block_size:(number + 1) * block_size]
                db.execute('INSERT INTO blocks VALUES (?, ?, ?)',
                           (number, block_digest(chunk), zlib.compress(chunk)))
            db.commit()
        legacy = PackedStream(path, block_size)
        self.assertEqual(legacy.read(0, 10), payload)
        legacy.hold('oldview')
        self.assertEqual(legacy.read(2, 6, view='oldview'), b'CDEFGH')
        self.assertEqual(
            legacy.publish(10, [(8, b'XY')], max_bodies=10), 10)
        self.assertEqual(legacy.read(0, 10), b'ABCDEFGHXY')
        self.assertEqual(legacy.read(0, 10, view='oldview'), payload)
        # The legacy tables are gone and the new layout is in place.
        with sqlite3.connect(path) as db:
            tables = {r[0] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn('blocks', tables)
        self.assertIn('bodies', tables)

    def test_block_size_mismatch_still_rejected(self):
        path = Path(self._tmp.name) / 'bs.db'
        PackedStream(path, 4)
        with self.assertRaises(ValueError):
            PackedStream(path, 8)


class StreamingMemoryTests(unittest.TestCase):
    def test_512_sequential_64k_fragments_peak_below_8_mib(self):
        block = 65536
        count = 512
        total = block * count  # 32 MiB

        def fragments():
            for i in range(count):
                yield (i * block, bytes([i & 0xFF]) * block)

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'big.db'
            stream = PackedStream(path, block)
            tracemalloc.start()
            try:
                returned = stream.publish(
                    total, fragments(), max_bodies=1024)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(returned, total)
            self.assertLess(peak, 8 * 1024 * 1024,
                            f'Python allocation peak {peak} exceeds 8 MiB')
            # First and last fragments have different content (0x00 vs 0xff).
            self.assertEqual(stream.read(0, 4), b'\x00\x00\x00\x00')
            self.assertEqual(stream.read(total - 4, 4),
                             b'\xff\xff\xff\xff')
            reopened = PackedStream(path, block)
            self.assertEqual(reopened.read(0, 1), b'\x00')
            self.assertEqual(reopened.read(total - 1, 1), b'\xff')


if __name__ == '__main__':
    unittest.main(verbosity=2)
