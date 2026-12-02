"""Acceptance and regression tests for ``PackedStream.export_ranges``.

The scenarios mirror the export task:

* block-validated selection with the priority/bytes/input-order tie-break;
* real persisted corruption (missing or invalid bodies) reported as the first
  bad logical block, with healthy ranges still selectable;
* a receiver pause during which a *separate process* replaces the archive:
  the export keeps delivering the frozen current version while normal reads
  afterwards observe the new one, even with all eight held views occupied;
* receiver errors propagated unchanged with an emptied scratch directory;
* the 384-block / 72 MiB streaming run with tracemalloc and scratch accounting.
"""

import hashlib
import io
import os
import sqlite3
import subprocess
import sys
import tracemalloc
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_stream import MAX_HOLDS, CorruptBlock, PackedStream

PROJECT_DIR = Path(__file__).resolve().parent

# Replaces the archive with a fixed lowercase payload from another process.
REPLACE_WORKER = r"""
import sys
sys.path.insert(0, sys.argv[3])
import io
from packed_stream import PackedStream
path, block_size, payload = sys.argv[1], int(sys.argv[2]), sys.argv[4]
archive = PackedStream(path, block_size)
written = archive.replace(io.BytesIO(payload.encode('ascii')))
print('REPLACE_OK %d' % written)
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


def run_replace_worker(path, block_size, payload):
    proc = subprocess.run(
        [sys.executable, '-I', '-c', REPLACE_WORKER,
         str(path), str(block_size), str(PROJECT_DIR), payload],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise AssertionError(
            f'replace worker failed rc={proc.returncode}\n'
            f'stdout={proc.stdout}\nstderr={proc.stderr}')
    if 'REPLACE_OK' not in proc.stdout:
        raise AssertionError(f'worker produced no marker: {proc.stdout!r}')
    return proc.stdout.strip()


def make_uppercase_library(path, block_size=4):
    ps = PackedStream(path, block_size)
    payload = b'ABCDEFGHIJKLMNOPQRSTUVWX'
    assert ps.replace(io.BytesIO(payload)) == len(payload)
    return ps, payload


def scratch_total_bytes(scratch):
    total = 0
    for root, _dirs, files in os.walk(scratch):
        for name in files:
            total += os.path.getsize(os.path.join(root, name))
    return total


class AcceptanceScenario1Tests(unittest.TestCase):
    """The block-4 quota-12 selection, corruption and live replacement story."""

    def _requests(self):
        return [
            ('r0', 0, 8, 19),
            ('r1', 8, 7, 12),
            ('r2', 15, 5, 11),
            ('r3', 8, 12, 22),
            ('r4', 20, 4, 10),
        ]

    def test_healthy_library_sends_r0_and_r4(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            ps, _payload = make_uppercase_library(path)
            scratch = Path(tmp) / 'scratch'
            scratch.mkdir()
            emits = []

            def emit(rid, data, final):
                emits.append((rid, data, final))

            results = ps.export_ranges(
                self._requests(), emit, max_output_bytes=12,
                scratch_dir=scratch)
            self.assertEqual(results, [
                ('r0', 'sent', 8),
                ('r1', 'unselected', None),
                ('r2', 'unselected', None),
                ('r3', 'unselected', None),
                ('r4', 'sent', 4),
            ])
            # Segments never exceed the archive block length; the final flag
            # is set exactly on the last fragment of each request.
            self.assertEqual(emits, [
                ('r0', b'ABCD', False),
                ('r0', b'EFGH', True),
                ('r4', b'UVWX', True),
            ])
            for _rid, data, _final in emits:
                self.assertLessEqual(len(data), 4)
                self.assertIsInstance(data, bytes)
            self.assertEqual(os.listdir(scratch), [])

    def test_corrupt_block_reselection_and_replace_during_pause(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            ps, payload = make_uppercase_library(path)

            # Occupy every legal held-view slot before the export starts.
            for i in range(MAX_HOLDS):
                ps.hold(f'view{i}')

            # Destroy the persisted body of block 1 (EFGH).
            corrupt_persisted_body(path, b'EFGH')

            scratch = Path(tmp) / 'scratch'
            scratch.mkdir()
            emits = []
            replace_ran = False
            lower = payload.lower()

            def emit(rid, data, final):
                nonlocal replace_ran
                emits.append((rid, data, final))
                if not replace_ran:
                    replace_ran = True
                    # The receiver pauses: an independent process replaces the
                    # whole archive and the call waits for its completion.
                    run_replace_worker(path, 4, lower.decode('ascii'))
                    # The current version is now lowercase before we return.
                    fresh = PackedStream(path, 4)
                    self.assertEqual(fresh.read(0, len(lower)), lower)

            results = ps.export_ranges(
                self._requests(), emit, max_output_bytes=12,
                scratch_dir=scratch)

            self.assertTrue(replace_ran)
            # r0 intersects block 1; its first bad block is 1.  r3 spans
            # bytes 8..19 (blocks 2..4) and never touches block 1, so it
            # stays healthy and is merely unselected for lack of quota.
            self.assertEqual(results, [
                ('r0', 'corrupt', 1),
                ('r1', 'sent', 7),
                ('r2', 'sent', 5),
                ('r3', 'unselected', None),
                ('r4', 'unselected', None),
            ])
            # No callback ever carries a corrupt request, and all delivered
            # bytes are the frozen uppercase content.
            delivered_ids = [rid for rid, _data, _final in emits]
            self.assertNotIn('r0', delivered_ids)
            self.assertNotIn('r3', delivered_ids)
            by_id = {}
            for rid, data, _final in emits:
                by_id.setdefault(rid, bytearray()).extend(data)
            self.assertEqual(bytes(by_id['r1']), b'IJKLMNO')
            self.assertEqual(bytes(by_id['r2']), b'PQRST')
            # Input order, offset order and the final flags.  Fragments are
            # sliced on archive block boundaries: r2 starts at offset 15, the
            # tail of block 3, then the whole of block 4.
            self.assertEqual(emits, [
                ('r1', b'IJKL', False),
                ('r1', b'MNO', True),
                ('r2', b'P', False),
                ('r2', b'QRST', True),
            ])

            # The live archive really is lowercase after the worker commit.
            reopened = PackedStream(path, 4)
            self.assertEqual(reopened.read(0, len(lower)), lower)
            # The remaining batch bytes came from the export-time snapshot.
            self.assertEqual(bytes(by_id['r2']), b'PQRST')
            # All eight fixed views survive the concurrent replace and keep
            # their pinned uppercase geometry.  The EFGH body was genuinely
            # corrupted and is content-shared, so block 1 still verifies as
            # damaged through every view while healthy blocks read normally;
            # the view mechanism itself is fully usable.
            for i in range(MAX_HOLDS):
                self.assertEqual(
                    reopened.read(0, 4, view=f'view{i}'), b'ABCD')
                self.assertEqual(
                    reopened.read(8, 8, view=f'view{i}'), b'IJKLMNOP')
                with self.assertRaises(CorruptBlock):
                    reopened.read(4, 4, view=f'view{i}')
            self.assertEqual(os.listdir(scratch), [])

    def test_corruption_in_last_block_still_sends_no_prefix(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            ps = PackedStream(path, 4)
            ps.replace(io.BytesIO(b'ABCDEFGHIJKLMNOPQRSTUVWX'))
            corrupt_persisted_body(path, b'UVWX')  # block 5
            scratch = Path(tmp) / 'scratch'
            scratch.mkdir()
            emits = []

            def emit(rid, data, final):
                emits.append((rid, data, final))

            results = ps.export_ranges(
                [('only', 16, 8, 5)], emit, max_output_bytes=8,
                scratch_dir=scratch)
            self.assertEqual(results, [('only', 'corrupt', 5)])
            self.assertEqual(emits, [])
            self.assertEqual(os.listdir(scratch), [])


class SelectionRuleTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'stream.db'
        self.ps = PackedStream(self.path, 4)
        # 8 blocks of 4 bytes: blocks 0..7.
        self.ps.replace(io.BytesIO(bytes(range(32))))
        self.scratch = Path(self._tmp.name) / 'scratch'
        self.scratch.mkdir()

    def _run(self, requests, quota):
        emits = []

        def emit(rid, data, final):
            emits.append((rid, data, final))

        results = self.ps.export_ranges(
            requests, emit, max_output_bytes=quota,
            scratch_dir=self.scratch)
        self.assertEqual(os.listdir(self.scratch), [])
        return results, emits

    def test_equal_priority_prefers_fewer_bytes(self):
        # Both plans fit quota 8 (4 + 3 bytes) and both are taken, since the
        # bytes tie-break only applies between plans with equal total value.
        requests = [
            ('big', 0, 4, 10),
            ('small', 8, 3, 10),
        ]
        results, _emits = self._run(requests, 8)
        self.assertEqual([r[1] for r in results], ['sent', 'sent'])
        # With quota for only one, equal value and priority picks the smaller.
        results, _emits = self._run(requests, 4)
        self.assertEqual([r[1] for r in results], ['unselected', 'sent'])
        # A higher-value big request beats the smaller one at tight quota.
        results, _emits = self._run(
            [('big', 0, 4, 11), ('small', 8, 3, 10)], 4)
        self.assertEqual([r[1] for r in results], ['sent', 'unselected'])

    def test_equal_value_and_bytes_prefers_earlier_input_position(self):
        # Same value and same bytes: the first request is picked.
        requests = [
            ('a', 0, 4, 10),
            ('b', 8, 4, 10),
        ]
        results, _emits = self._run(requests, 4)
        self.assertEqual([r[1] for r in results], ['sent', 'unselected'])
        # Reversed input flips the choice.
        results, _emits = self._run(list(reversed(requests)), 4)
        self.assertEqual([r[1] for r in results], ['sent', 'unselected'])
        self.assertEqual(results[0][0], 'b')

    def test_overlapping_requests_each_consume_quota_and_each_deliver(self):
        requests = [
            ('x', 0, 4, 10),
            ('y', 0, 4, 10),
        ]
        results, emits = self._run(requests, 8)
        self.assertEqual([r[1] for r in results], ['sent', 'sent'])
        self.assertEqual(
            [item[0] for item in emits], ['x', 'y'])
        self.assertEqual(
            b''.join(data for _rid, data, _f in emits),
            bytes(range(4)) + bytes(range(4)))
        # With quota for one copy only, the earlier request wins the tie.
        results, emits = self._run(requests, 4)
        self.assertEqual([r[1] for r in results], ['sent', 'unselected'])
        self.assertEqual([item[0] for item in emits], ['x'])

    def test_zero_length_requests_cost_nothing_and_emit_once(self):
        requests = [
            ('z1', 32, 0, 7),   # zero length at the stream end
            ('z2', 4, 0, 9),    # zero length in the middle
            ('full', 0, 4, 5),
        ]
        results, emits = self._run(requests, 0)
        self.assertEqual(results, [
            ('z1', 'sent', 0),
            ('z2', 'sent', 0),
            ('full', 'unselected', None),
        ])
        self.assertEqual(emits, [('z1', b'', True), ('z2', b'', True)])
        results, emits = self._run(requests, 4)
        self.assertEqual([r[1] for r in results],
                         ['sent', 'sent', 'sent'])

    def test_quota_exhaustion_still_reports_corruption(self):
        corrupt_persisted_body(self.path, bytes(range(4, 8)))
        requests = [
            ('bad', 0, 8, 100),       # intersects blocks 0 and 1
            ('healthy', 8, 4, 1),     # block 2, too expensive for quota 0
        ]
        results, emits = self._run(requests, 0)
        self.assertEqual(results, [
            ('bad', 'corrupt', 1),
            ('healthy', 'unselected', None),
        ])
        self.assertEqual(emits, [])

    def test_missing_body_is_corruption_with_first_bad_block(self):
        remove_persisted_body(self.path, bytes(range(12, 16)))  # block 3
        requests = [
            ('a', 8, 8, 9),    # blocks 2,3 -> first bad 3
            ('b', 16, 4, 9),   # block 4 stays healthy
        ]
        results, emits = self._run(requests, 100)
        self.assertEqual(results, [
            ('a', 'corrupt', 3),
            ('b', 'sent', 4),
        ])
        self.assertEqual([item[0] for item in emits], ['b'])

    def test_first_bad_block_is_the_earliest_intersecting_block(self):
        corrupt_persisted_body(self.path, bytes(range(8, 12)))   # block 2
        requests = [('span', 4, 12, 3)]  # blocks 1,2,3
        results, emits = self._run(requests, 100)
        self.assertEqual(results, [('span', 'corrupt', 2)])
        self.assertEqual(emits, [])


class ReceiverErrorTests(unittest.TestCase):
    def test_receiver_exception_propagates_and_scratch_is_emptied(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            ps = PackedStream(path, 4)
            ps.replace(io.BytesIO(bytes(range(32))))
            scratch = Path(tmp) / 'scratch'
            scratch.mkdir()
            requests = [
                ('done', 0, 4, 10),
                ('boom', 4, 8, 10),
                ('never', 12, 4, 10),
            ]
            seen = []

            class ReceiverBoom(RuntimeError):
                pass

            def emit(rid, data, final):
                seen.append((rid, bytes(data), final))
                if rid == 'boom' and final:
                    raise ReceiverBoom('receiver disconnected')

            with self.assertRaisesRegex(ReceiverBoom,
                                        'receiver disconnected'):
                ps.export_ranges(requests, emit, max_output_bytes=64,
                                 scratch_dir=scratch)
            # The completed request reached a successful final; the failing
            # one delivered its prefix and raised on its final=True call, so
            # no final was ever received successfully; no callback ran for
            # the later request.
            self.assertEqual([item[0] for item in seen],
                             ['done', 'boom', 'boom'])
            self.assertTrue(seen[0][2])          # done: successful final
            self.assertFalse(seen[1][2])         # boom: prefix fragment
            self.assertTrue(seen[2][2])          # boom: final call raised
            self.assertNotIn('never', [item[0] for item in seen])
            self.assertEqual(os.listdir(scratch), [])


class ContractTests(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / 'stream.db'
        self.ps = PackedStream(self.path, 4)
        self.ps.replace(io.BytesIO(b'ABCDEFGH'))
        self.scratch = Path(self._tmp.name) / 'scratch'
        self.scratch.mkdir()

    def assert_value_error_without_emit(self, requests, **kwargs):
        called = []

        def emit(rid, data, final):
            called.append((rid, data, final))

        with self.assertRaises(ValueError):
            self.ps.export_ranges(
                requests, emit,
                max_output_bytes=kwargs.get('max_output_bytes', 16),
                scratch_dir=kwargs.get('scratch_dir', self.scratch))
        self.assertEqual(called, [])

    def test_request_container_and_item_shape(self):
        good = ('id', 0, 1, 1)
        self.assert_value_error_without_emit(iter([good]))
        self.assert_value_error_without_emit([('id', 0, 1)])
        self.assert_value_error_without_emit([['id', 0, 1, 1]])
        self.assert_value_error_without_emit([('id', 0, 1, 1)] * 29)

    def test_id_grammar_and_duplicates(self):
        for bad_id in ['', 'a b', 'a/b', 'café', 'a' * 65, 'a:b']:
            self.assert_value_error_without_emit([(bad_id, 0, 1, 1)])
        self.assert_value_error_without_emit([
            ('dup', 0, 1, 1), ('dup', 2, 1, 1)])

    def test_scalar_types_reject_bools_and_floats(self):
        self.assert_value_error_without_emit([('id', True, 1, 1)])
        self.assert_value_error_without_emit([('id', 0, True, 1)])
        self.assert_value_error_without_emit([('id', 0, 1, True)])
        self.assert_value_error_without_emit([('id', 0, 1, 0)])
        self.assert_value_error_without_emit([('id', 0, 1, 10 ** 9 + 1)])
        self.assert_value_error_without_emit([('id', -1, 1, 1)])
        self.assert_value_error_without_emit(
            [('id', 0, 1, 1)], max_output_bytes=True)
        self.assert_value_error_without_emit(
            [('id', 0, 1, 1)], max_output_bytes=2 ** 30 + 1)

    def test_ranges_outside_stream(self):
        self.assert_value_error_without_emit([('id', 9, 0, 1)])
        self.assert_value_error_without_emit([('id', 8, 1, 1)])
        self.assert_value_error_without_emit([('id', 4, 5, 1)])

    def test_scratch_rules_and_emit_callable(self):
        self.assert_value_error_without_emit(
            [('id', 0, 1, 1)], scratch_dir=self.path)  # not a directory
        missing = Path(self._tmp.name) / 'no-such-dir'
        self.assert_value_error_without_emit(
            [('id', 0, 1, 1)], scratch_dir=missing)
        occupied = Path(self._tmp.name) / 'occupied'
        occupied.mkdir()
        (occupied / 'leftover').write_bytes(b'x')
        self.assert_value_error_without_emit(
            [('id', 0, 1, 1)], scratch_dir=occupied)
        with self.assertRaises(ValueError):
            self.ps.export_ranges(
                [('id', 0, 1, 1)], 'not callable',
                max_output_bytes=16, scratch_dir=self.scratch)

    def test_block_and_original_byte_caps(self):
        # 29 distinct 4-byte blocks, still small enough on its own, exceed the
        # 8,192-block cap only on a tiny-block archive; verify the cap message
        # path via the 128 MiB original-byte cap instead on a 64 KiB stream.
        big_path = Path(self._tmp.name) / 'big.db'
        big = PackedStream(big_path, 65536)
        block = 65536
        # 2048 blocks = 128 MiB exactly is allowed; one more block exceeds it.
        payload = bytes((i * 73) & 0xFF for i in range(block)) * 2049
        big.replace(io.BytesIO(payload))
        scratch = Path(self._tmp.name) / 'big-scratch'
        scratch.mkdir()
        request = [('wide', 0, block * 2049, 1)]
        with self.assertRaises(ValueError):
            big.export_ranges(request, lambda *a: None,
                              max_output_bytes=2 ** 30, scratch_dir=scratch)
        self.assertEqual(os.listdir(scratch), [])

    def test_exact_128_mib_is_allowed(self):
        block = 65536
        big_path = Path(self._tmp.name) / 'exact.db'
        big = PackedStream(big_path, block)
        payload = bytes((i * 73) & 0xFF for i in range(block)) * 2048
        big.replace(io.BytesIO(payload))
        scratch = Path(self._tmp.name) / 'exact-scratch'
        scratch.mkdir()
        # quota 0: nothing is sent, but validation/snapshot still completes.
        results = big.export_ranges(
            [('wide', 0, block * 2048, 1)], lambda *a: None,
            max_output_bytes=0, scratch_dir=scratch)
        self.assertEqual(results, [('wide', 'unselected', None)])
        self.assertEqual(os.listdir(scratch), [])


class StreamingExportTests(unittest.TestCase):
    def test_384_blocks_three_ranges_memory_and_scratch_accounting(self):
        block = 65536
        count = 384
        size = block * count  # 24 MiB

        def block_bytes(number):
            # Deterministic, low-compressibility content (LCG over 64 KiB).
            state = (0x9E3779B97F4A7C15 ^ (number + 1)) & 0xFFFFFFFFFFFFFFFF
            out = bytearray(block)
            for i in range(block):
                state = (state * 6364136223846793005 + 1442695040888963407) \
                    & 0xFFFFFFFFFFFFFFFF
                out[i] = (state >> 33) & 0xFF
            return bytes(out)

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            ps = PackedStream(path, block)

            class Generated:
                def __init__(self):
                    self.number = 0

                def read(self, wanted):
                    if self.number >= count:
                        return b''
                    chunk = block_bytes(self.number)[:wanted]
                    if len(chunk) == block:
                        self.number += 1
                    return chunk

            self.assertEqual(ps.replace(Generated()), size)

            scratch = Path(tmp) / 'scratch'
            scratch.mkdir()
            requests = [(f'r{i}', 0, size, 100 + i) for i in range(3)]
            totals = {rid: 0 for rid, _o, _l, _p in requests}
            digests = {rid: hashlib.sha256()
                       for rid, _o, _l, _p in requests}
            max_scratch = 0

            def emit(rid, data, final):
                self.assertIsInstance(data, bytes)
                self.assertLessEqual(len(data), block)
                if totals[rid] == 0:
                    self.assertGreater(len(data), 0)
                totals[rid] += len(data)
                digests[rid].update(data)
                observed = scratch_total_bytes(scratch)
                nonlocal_max[0] = max(nonlocal_max[0], observed)

            nonlocal_max = [0]
            tracemalloc.start()
            try:
                results = ps.export_ranges(
                    requests, emit, max_output_bytes=72 * 1024 * 1024,
                    scratch_dir=scratch)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

            self.assertEqual(results, [
                ('r0', 'sent', size),
                ('r1', 'sent', size),
                ('r2', 'sent', size),
            ])
            for rid, _o, _l, _p in requests:
                self.assertEqual(totals[rid], size)
            # Each receiver reconstructs the same 24 MiB digest.
            digest = digests['r0'].digest()
            self.assertTrue(all(d.digest() == digest for d in digests.values()))
            self.assertEqual(os.listdir(scratch), [])

            print(
                f'\nstreaming export: sent='
                f'{sum(totals.values())} bytes '
                f'(3 x {size}), tracemalloc_peak={peak} bytes '
                f'({peak / 1024 / 1024:.2f} MiB), '
                f'max_scratch_during_callbacks={nonlocal_max[0]} bytes '
                f'({nonlocal_max[0] / 1024 / 1024:.2f} MiB), '
                f'cap={size + 2 * 1024 * 1024} bytes')
            self.assertLess(peak, 8 * 1024 * 1024)
            # Distinct logical blocks total 24 MiB; the allowance is +2 MiB.
            self.assertLessEqual(nonlocal_max[0], size + 2 * 1024 * 1024)


if __name__ == '__main__':
    unittest.main(verbosity=2)
