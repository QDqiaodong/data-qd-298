"""Acceptance tests for maintenance compaction, payload fault localisation and
point repair over the compacted shared-payload storage.

These scenarios follow the real read/write, fixed-view, export and maintenance
entry points.  Storage faults really flip bytes inside a persisted
``payload_units`` row through :func:`damage_payload`, which understands the
final on-disk format directly (no simulated read failures, no changes to
commitments or dependency metadata).
"""

import hashlib
import io
import os
import random
import sqlite3
import tracemalloc
import unittest
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_stream import (
    CapacityExceeded,
    CompactionLimit,
    CorruptBlock,
    PackedStream,
    ReadOnlyArchive,
)

BLOCK = 65536
PREFIX_LEN = 48 * 1024
SIMILAR_COUNT = 96
COMPACT_LIMIT = 3 * 1024 * 1024
GROWTH_LIMIT = 384 * 1024


def damage_payload(path, unit_id):
    """Damage one real persisted payload unit in a compacted archive.

    Opens the final storage format directly and flips the first byte of the
    named ``payload_units`` blob.  Commitments (``version_blocks``) and the
    dependency description (``body_codings``/``body_units``) are left exactly
    as they were, so the fault is a genuine physical payload failure rather
    than a simulated read error.
    """
    with sqlite3.connect(path) as db:
        row = db.execute(
            'SELECT payload FROM payload_units WHERE unit_id=?',
            (unit_id,)).fetchone()
        if row is None:
            raise KeyError(f'no payload unit {unit_id!r} in {path}')
        blob = bytearray(row[0])
        blob[0] ^= 0xFF
        db.execute(
            'UPDATE payload_units SET payload=? WHERE unit_id=?',
            (bytes(blob), unit_id))
        db.commit()


def build_similar_library(path, seed=20261204, block=BLOCK, count=SIMILAR_COUNT):
    """The acceptance fixture: 96 shared-prefix random blocks plus one
    unrelated random block ``H`` (the last block), held under ``night``."""
    rng = random.Random(seed)
    prefix = rng.randbytes(PREFIX_LEN)
    blocks = []
    for _ in range(count):
        blocks.append(prefix + rng.randbytes(block - PREFIX_LEN))
    H = rng.randbytes(block)
    blocks.append(H)
    stream = PackedStream(path, block)
    stream.replace(io.BytesIO(b''.join(blocks)))
    stream.hold('night')
    return stream, blocks, H


def no_compact_temp_files(directory):
    return not any('compact' in name for name in os.listdir(directory))


class CompactionAcceptance1Tests(unittest.TestCase):
    """File-size/memory limits, limit refusal and shared-unit localisation."""

    def test_limit_refusal_then_successful_compaction_and_localisation(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            stream, blocks, H = build_similar_library(path)
            size_before = os.path.getsize(path)

            # A 4 KiB quota cannot hold the result: CompactionLimit, then the
            # reopened archive keeps every byte and no work file remains.
            with self.assertRaises(CompactionLimit):
                stream.compact(max_file_bytes=4096)
            self.assertTrue(no_compact_temp_files(tmp))
            reopened = PackedStream(path, BLOCK)
            for index in (0, 7, SIMILAR_COUNT - 1, SIMILAR_COUNT):
                self.assertEqual(
                    reopened.read(index * BLOCK, BLOCK), blocks[index])
                self.assertEqual(
                    reopened.read(index * BLOCK, BLOCK, view='night'),
                    blocks[index])

            # Successful compaction with the 3 MiB maintenance budget.
            tracemalloc.start()
            try:
                size_after = stream.compact(max_file_bytes=COMPACT_LIMIT)
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLessEqual(size_after, COMPACT_LIMIT)
            self.assertEqual(os.path.getsize(path), size_after)
            self.assertLess(
                peak, 8 * 1024 * 1024,
                f'compaction Python peak {peak} exceeds 8 MiB')

            compacted = PackedStream(path, BLOCK)
            rng = random.Random(909)
            for _ in range(12):
                index = rng.randrange(len(blocks))
                data = compacted.read(index * BLOCK, BLOCK)
                self.assertEqual(
                    hashlib.sha256(data).digest(),
                    hashlib.sha256(blocks[index]).digest())
                data_night = compacted.read(
                    index * BLOCK, BLOCK, view='night')
                self.assertEqual(
                    hashlib.sha256(data_night).digest(),
                    hashlib.sha256(blocks[index]).digest())

            # A unit shared by two of the 96 similar identities; H must not
            # depend on it.
            units_first = set(compacted.payload_units(None, 0))
            units_other = set(compacted.payload_units(None, 13))
            shared = units_first & units_other
            self.assertTrue(shared)
            units_H = set(
                compacted.payload_units(None, SIMILAR_COUNT))
            self.assertFalse(units_H & shared)

            affected = 0
            for number in range(len(blocks)):
                if set(compacted.payload_units(None, number)) & shared:
                    affected += 1
            self.assertEqual(affected, SIMILAR_COUNT)

            # Every block depends on at most eight units; ids are 1-128 ASCII.
            for number in range(len(blocks)):
                units = compacted.payload_units(None, number)
                self.assertTrue(units)
                self.assertLessEqual(len(units), 8)
                self.assertEqual(len(units), len(set(units)))
                for unit_id in units:
                    self.assertIsInstance(unit_id, str)
                    self.assertTrue(unit_id.isascii())
                    self.assertTrue(1 <= len(unit_id) <= 128)

            print(
                f'\nfile {size_before} -> {size_after} bytes, '
                f'peak={peak / 1048576:.2f} MiB, shared unit '
                f'{sorted(shared)[0]} affects {affected} logical blocks')


class CompactionAcceptance2Tests(unittest.TestCase):
    """Real shared-unit damage, export reporting and point repair."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.path = self.tmp / 'stream.db'
        self.stream, self.blocks, self.H = build_similar_library(self.path)
        self.stream.compact(max_file_bytes=256 * 1024 * 1024)
        self.shared_unit = sorted(
            set(self.stream.payload_units(None, 0))
            & set(self.stream.payload_units(None, 13)))[0]

    def test_damage_export_repair_and_independent_recovery(self):
        stream = PackedStream(self.path, BLOCK)
        blocks, H = self.blocks, self.H
        A_index, A = 0, blocks[0]
        B_index = 31

        damage_payload(self.path, self.shared_unit)

        # Two distinct affected identities fail in both current and night;
        # every non-dependent block, including H, keeps its exact bytes.
        for number in (A_index, B_index):
            with self.assertRaises(CorruptBlock):
                stream.read(number * BLOCK, BLOCK)
            with self.assertRaises(CorruptBlock):
                stream.read(number * BLOCK, BLOCK, view='night')
        self.assertEqual(stream.read(SIMILAR_COUNT * BLOCK, BLOCK), H)
        for number in range(SIMILAR_COUNT):
            with self.assertRaises(CorruptBlock):
                stream.read(number * BLOCK, BLOCK)

        # Export: A has the higher priority but is corrupt; the one-block
        # quota then selects H.  The corrupt request reports its real block.
        scratch = self.tmp / 'scratch'
        scratch.mkdir()
        requests = [
            ('reqA', A_index * BLOCK, BLOCK, 100),
            ('reqH', SIMILAR_COUNT * BLOCK, BLOCK, 50),
        ]
        emitted = []

        def emit(request_id, data, final):
            emitted.append((request_id, bytes(data), final))

        results = stream.export_ranges(
            requests, emit, max_output_bytes=BLOCK, scratch_dir=scratch)
        self.assertEqual(results, [
            ('reqA', 'corrupt', A_index),
            ('reqH', 'sent', BLOCK),
        ])
        self.assertEqual([item[0] for item in emitted], ['reqH'])
        self.assertEqual(b''.join(item[1] for item in emitted), H)

        # A wrong full-block candidate is rejected and changes nothing.
        wrong = bytes((index & 0xFF for index in range(BLOCK)))
        with self.assertRaises(ValueError):
            stream.repair('night', A_index, wrong)
        with self.assertRaises(CorruptBlock):
            stream.read(A_index * BLOCK, BLOCK)

        size_before = os.path.getsize(self.path)
        repaired = stream.repair('night', A_index, A)
        size_after = os.path.getsize(self.path)
        self.assertTrue(repaired)
        self.assertLessEqual(size_after - size_before, GROWTH_LIMIT)

        # Both views of A recover; a repeat repair reports no change.
        self.assertEqual(stream.read(A_index * BLOCK, BLOCK), A)
        self.assertEqual(
            stream.read(A_index * BLOCK, BLOCK, view='night'), A)
        self.assertFalse(stream.repair('night', A_index, A))

        # The previously healthy block H stays healthy.
        self.assertEqual(stream.read(SIMILAR_COUNT * BLOCK, BLOCK), H)

        # Every other formerly affected block now either verifies against its
        # original commitment or still reports CorruptBlock (never wrong bytes).
        for number in range(SIMILAR_COUNT):
            try:
                data = stream.read(number * BLOCK, BLOCK)
            except CorruptBlock:
                continue
            self.assertEqual(
                hashlib.sha256(data).digest(),
                hashlib.sha256(blocks[number]).digest())
        # With the shared leader restored the whole cluster is back.
        for number in range(SIMILAR_COUNT):
            self.assertEqual(
                stream.read(number * BLOCK, BLOCK), blocks[number])

        # Retrying the same export now chooses and delivers all of A.
        emitted.clear()
        results = stream.export_ranges(
            requests, emit, max_output_bytes=BLOCK, scratch_dir=scratch)
        self.assertEqual(results, [
            ('reqA', 'sent', BLOCK),
            ('reqH', 'unselected', None),
        ])
        sent = b''.join(item[1] for item in emitted
                        if item[0] == 'reqA')
        self.assertEqual(sent, A)
        self.assertTrue(all(item[2] for item in emitted
                            if item[0] == 'reqA'))

    def test_independent_library_repairs_a_non_leader_identity_alone(self):
        # A separate, independently built copy of the same fixture: damage the
        # same physical unit but repair a different affected member using only
        # that member's full block.
        other_path = self.tmp / 'other.db'
        other, blocks, _H = build_similar_library(other_path)
        other.compact(max_file_bytes=256 * 1024 * 1024)
        other_shared = sorted(
            set(other.payload_units(None, 0))
            & set(other.payload_units(None, 13)))[0]
        self.assertEqual(other_shared, self.shared_unit)
        damage_payload(other_path, other_shared)

        target = 41
        with self.assertRaises(CorruptBlock):
            other.read(target * BLOCK, BLOCK)
        repaired = other.repair(None, target, blocks[target])
        self.assertTrue(repaired)
        self.assertEqual(other.read(target * BLOCK, BLOCK), blocks[target])
        self.assertEqual(
            other.read(target * BLOCK, BLOCK, view='night'),
            blocks[target])

        # The previously healthy unrelated H is untouched; the other cluster
        # members remain unavailable because their shared leader is still bad.
        self.assertEqual(other.read(SIMILAR_COUNT * BLOCK, BLOCK), _H)
        for number in range(SIMILAR_COUNT):
            if number == target:
                continue
            with self.assertRaises(CorruptBlock):
                other.read(number * BLOCK, BLOCK)


class CompactionAcceptance3Tests(unittest.TestCase):
    """Patch quota after compaction, plus the small-layout regression sweep."""

    def test_publish_quota_and_view_semantics_after_compaction(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            path = tmp / 'stream.db'
            stream, blocks, old_H = build_similar_library(path)
            stream.compact(max_file_bytes=256 * 1024 * 1024)
            new_H = random.Random(4242).randbytes(BLOCK)
            total = (SIMILAR_COUNT + 1) * BLOCK

            # 97 distinct identities exist; replacing H adds a 98th, so the
            # quota of 97 must refuse and 98 must succeed.
            with self.assertRaises(CapacityExceeded) as ctx:
                stream.publish(
                    total, [(SIMILAR_COUNT * BLOCK, new_H)], max_bodies=97)
            self.assertEqual(ctx.exception.needed, 98)
            self.assertEqual(ctx.exception.limit, 97)

            size_before = os.path.getsize(path)
            stream.publish(
                total, [(SIMILAR_COUNT * BLOCK, new_H)], max_bodies=98)
            size_after = os.path.getsize(path)
            self.assertLessEqual(size_after - size_before, GROWTH_LIMIT)

            self.assertEqual(
                stream.read(SIMILAR_COUNT * BLOCK, BLOCK), new_H)
            self.assertEqual(
                stream.read(SIMILAR_COUNT * BLOCK, BLOCK, view='night'),
                old_H)
            self.assertEqual(stream.read(0, BLOCK), blocks[0])
            self.assertEqual(
                stream.read(0, BLOCK, view='night'), blocks[0])

            stream.release('night')
            self.assertEqual(
                stream.read(SIMILAR_COUNT * BLOCK, BLOCK), new_H)
            self.assertEqual(stream.read(0, BLOCK), blocks[0])

    def test_small_layout_round_trips_through_every_old_path(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            db = tmp / 'capture.db'
            bs = 8
            stream = PackedStream(db, bs)
            shared = b'SHARED01'
            other = b'OTHER001'
            old_tail = b'old!'
            new_tail = b'new!'
            stream.replace(io.BytesIO(shared + other + old_tail))
            stream.hold('night')
            stream.replace(io.BytesIO(shared + shared + other + new_tail))

            # The compacted representation must not leave the old paths only
            # able to handle independent zlib blocks.
            stream.compact(max_file_bytes=256 * 1024 * 1024)
            self.assertEqual(stream.read(0, 28),
                             shared + shared + other + new_tail)
            self.assertEqual(stream.read(0, 20, view='night'),
                             shared + other + old_tail)
            self.assertEqual(stream.read(24, 4), new_tail)  # short tail

            # Patch publish on the compacted library.
            stream.publish(28, [(0, b'Q')], max_bodies=64)
            self.assertEqual(stream.read(0, 1), b'Q')
            self.assertEqual(
                stream.read(0, 8, view='night'), shared)

            # Point repair through a held view after a real unit fault.
            unit = stream.payload_units(None, 1)[0]
            damage_payload(db, unit)
            with self.assertRaises(CorruptBlock):
                stream.read(bs, bs)
            self.assertTrue(stream.repair(None, 1, shared))
            self.assertEqual(stream.read(bs, bs), shared)
            self.assertFalse(stream.repair(None, 1, shared))

            # Recovery pack make + restore round trip.  The post-publish
            # identities are: current blocks 0..3 plus night-only blocks 0/2;
            # current 1 == night 0 and current 2 == night 1, so each identity
            # appears through exactly one reference below.
            groups = [
                [(None, 0)],
                [(None, 1)],
                [(None, 2)],
                [(None, 3)],
                [('night', 2)],
            ]
            media = [tmp / f'medium{i}.rp' for i in range(3)]
            seal = stream.make_recovery_pack(media, groups)
            self.assertEqual(stream.restore_recovery_pack(media, seal), 0)
            fault_unit = stream.payload_units('night', 1)[0]
            damage_payload(db, fault_unit)
            with self.assertRaises(CorruptBlock):
                stream.read(8, 8, view='night')
            fixed = stream.restore_recovery_pack(media, seal)
            self.assertEqual(fixed, 1)
            self.assertEqual(stream.read(8, 8, view='night'), other)

            # Relocation to a target that need not share the representation.
            target = tmp / 'relocated.db'
            catchup = stream.relocate(
                target, max_catchup_bytes=128 * 1024 * 1024)
            self.assertEqual(catchup, 0)
            moved = PackedStream(target, bs)
            self.assertEqual(moved.read(0, 28),
                             b'Q' + shared[1:] + shared + other + new_tail)
            self.assertEqual(
                moved.read(16, 4, view='night'), old_tail)
            moved.compact(max_file_bytes=256 * 1024 * 1024)
            self.assertEqual(
                moved.read(0, 28),
                b'Q' + shared[1:] + shared + other + new_tail)


class CompactionContractTests(unittest.TestCase):
    """Parameter limits, failure hygiene and the read-only handover."""

    def test_parameter_validation(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            stream = PackedStream(path, 8)
            stream.replace(io.BytesIO(b'abcdefgh'))
            for bad in (4095, 256 * 1024 * 1024 + 1, 0, -1, True, False,
                        4096.0, '3000000', None):
                with self.assertRaises(ValueError):
                    stream.compact(max_file_bytes=bad)

    def test_corrupt_body_and_missing_commitment_abort_compaction(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            stream = PackedStream(path, 8)
            stream.replace(io.BytesIO(b'ABCDEFGH'))
            original_size = os.path.getsize(path)
            digest = hashlib.sha256(b'ABCDEFGH').digest()
            with sqlite3.connect(path) as db:
                db.execute('UPDATE bodies SET packed=? WHERE digest=?',
                           (b'broken', digest))
                db.commit()
            with self.assertRaises(CorruptBlock):
                stream.compact(max_file_bytes=256 * 1024 * 1024)
            self.assertEqual(os.path.getsize(path), original_size)
            self.assertTrue(no_compact_temp_files(tmp))

            stream.repair(None, 0, b'ABCDEFGH')
            stream.compact(max_file_bytes=256 * 1024 * 1024)
            with sqlite3.connect(path) as db:
                version = db.execute(
                    'SELECT id FROM versions WHERE is_current=1').fetchone()[0]
                db.execute(
                    'DELETE FROM version_blocks WHERE version_id=? AND number=0',
                    (version,))
                db.commit()
            with self.assertRaises(CorruptBlock):
                stream.compact(max_file_bytes=256 * 1024 * 1024)
            self.assertTrue(no_compact_temp_files(tmp))

    def test_read_only_archive_refuses_compaction(self):
        with TemporaryDirectory() as tmp:
            old = Path(tmp) / 'old.db'
            new = Path(tmp) / 'new.db'
            stream = PackedStream(old, 8)
            stream.replace(io.BytesIO(b'ABCDEFGH'))
            stream.relocate(new, max_catchup_bytes=1024)
            with self.assertRaises(ReadOnlyArchive):
                stream.compact(max_file_bytes=1024 * 1024)
            # Reads through the handed-over path still work.
            self.assertEqual(PackedStream(old, 8).read(0, 8), b'ABCDEFGH')

    def test_legacy_archive_uses_compaction_from_the_original_constructor(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'legacy.db'
            stream = PackedStream(path, 8)
            stream.replace(io.BytesIO(b'ABCDEFGH'))
            with sqlite3.connect(path) as db:
                self.assertEqual(
                    db.execute(
                        'SELECT schema_version FROM meta').fetchone()[0], 2)
            size = stream.compact(max_file_bytes=256 * 1024 * 1024)
            self.assertLessEqual(size, 256 * 1024 * 1024)
            with sqlite3.connect(path) as db:
                self.assertEqual(
                    db.execute(
                        'SELECT schema_version FROM meta').fetchone()[0], 3)
                # The legacy table is gone from the self-contained main file.
                tables = {
                    row[0] for row in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertNotIn('bodies', tables)
            self.assertEqual(PackedStream(path, 8).read(0, 8), b'ABCDEFGH')

    def test_payload_units_error_semantics(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            stream = PackedStream(path, 4)
            stream.replace(io.BytesIO(b'ABCDWXYZ'))
            with self.assertRaises(ValueError):
                stream.payload_units(None, 9)
            with self.assertRaises(ValueError):
                stream.payload_units(None, True)
            with self.assertRaises(KeyError):
                stream.payload_units('missing', 0)
            with sqlite3.connect(path) as db:
                version = db.execute(
                    'SELECT id FROM versions WHERE is_current=1').fetchone()[0]
                db.execute(
                    'DELETE FROM version_blocks WHERE version_id=? AND number=1',
                    (version,))
                db.commit()
            with self.assertRaises(CorruptBlock):
                stream.payload_units(None, 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
