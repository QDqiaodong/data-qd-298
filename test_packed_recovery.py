"""Acceptance and regression tests for PackedStream recovery packs.

The three scenarios mirror the task's acceptance list:

1. A 64 KiB-block archive with >= 160 low-compressibility full blocks, a held
   ``night`` view carrying the old short tail, and a current version where one
   shared full block sits at two offsets with a new same-length short tail.
   Two packs partition the same identities: pack A puts the shared block and
   the old tail in one fault domain; pack B separates them.  Real persisted
   bodies are removed/corrupted, the first medium of each pack is removed,
   and pack B must report ``cross_domain_damage`` while pack A restores both
   bodies (count 2) with byte-exact verification in a reopened process.
2. A smaller fixture rotates all three single-medium failures, substitutes a
   foreign pack file once, checks ``insufficient_media`` with one medium,
   ``RecoveryMismatch`` after a content/commitment change and ``0`` on a
   healthy repeat restore.
3. Contract errors: two references of the same identity in one grouping, a
   grouping that misses a held-view-only body, and making a pack against a
   corrupted archive body must all raise the right exception and leave the
   archive and media paths untouched.

Storage faults act directly on the real ``bodies`` rows, ``version_blocks``
rows or the media files.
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
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_stream import (
    CorruptBlock,
    PackedStream,
    RecoveryMismatch,
    RecoveryUnavailable,
)

PROJECT_DIR = Path(__file__).resolve().parent
BLOCK = 65536
CAP_EXTRA = 24 * 1024

# Runs in a separate process and checks the restored bytes against the
# expected SHA-256 digests passed as hex arguments (full plaintext hex would
# exceed the per-argument MAX_ARG_STRLEN limit for 64 KiB blocks).
VERIFY_WORKER = r"""
import hashlib, sys
sys.path.insert(0, sys.argv[4])
from packed_stream import PackedStream
db, block_size, tail_len = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
b0_digest, told_digest, tnew_digest = sys.argv[5], sys.argv[6], sys.argv[7]
ps = PackedStream(db, block_size)
checks = []
cur0 = ps.read(0, block_size)
checks.append(('current_block0_shared',
               hashlib.sha256(cur0).hexdigest() == b0_digest))
cur1 = ps.read(block_size, block_size)
checks.append(('current_block1_shared',
               hashlib.sha256(cur1).hexdigest() == b0_digest))
night0 = ps.read(0, block_size, view='night')
checks.append(('night_block0_shared',
               hashlib.sha256(night0).hexdigest() == b0_digest))
night_tail_off = 160 * block_size
night_tail = ps.read(night_tail_off, tail_len, view='night')
checks.append(('night_old_tail',
               hashlib.sha256(night_tail).hexdigest() == told_digest))
cur_tail = ps.read(night_tail_off, tail_len)
checks.append(('current_new_tail_healthy',
               hashlib.sha256(cur_tail).hexdigest() == tnew_digest))
bad = [name for name, ok in checks if not ok]
for name, ok in checks:
    print('CHECK %s ok=%s' % (name, ok))
if bad:
    print('VERIFY_FAILED', bad)
    sys.exit(1)
print('VERIFY_OK')
"""


def low_compress_blocks(count, block=BLOCK, seed=20261203):
    """Deterministic distinct pseudo-random full blocks (low compressibility)."""
    rng = random.Random(seed)
    return [rng.randbytes(block) for _ in range(count)]


def block_digest(content):
    return hashlib.sha256(content).digest()


def remove_persisted_body(path, content):
    digest = block_digest(content)
    with sqlite3.connect(path) as db:
        cursor = db.execute('DELETE FROM bodies WHERE digest=?', (digest,))
        db.commit()
        assert cursor.rowcount == 1, (content[:8], cursor.rowcount)


def corrupt_persisted_body(path, content, payload=b'not a valid zlib block'):
    digest = block_digest(content)
    with sqlite3.connect(path) as db:
        cursor = db.execute('UPDATE bodies SET packed=? WHERE digest=?',
                            (payload, digest))
        db.commit()
        assert cursor.rowcount == 1, (content[:8], cursor.rowcount)


def delete_commitment(path, view, number):
    """Delete one version_blocks commitment of the current or a held view."""
    with sqlite3.connect(path) as db:
        if view is None:
            row = db.execute(
                'SELECT id FROM versions WHERE is_current=1').fetchone()
        else:
            row = db.execute('SELECT id FROM versions WHERE name=?',
                             (view,)).fetchone()
        assert row is not None
        cursor = db.execute(
            'DELETE FROM version_blocks WHERE version_id=? AND number=?',
            (row[0], number))
        db.commit()
        assert cursor.rowcount == 1


def identity_rep_map(ps):
    """Map every distinct (length, digest) identity to one representative ref."""
    rep = {}
    with ps._db() as db:
        descriptor = ps._archive_descriptor(db)
        for version in descriptor['versions']:
            view = None if version['current'] else version['name']
            for number, length, digest in version['blocks']:
                rep.setdefault((length, digest), (view, number))
    return rep, descriptor


def build_partition(rep, keys, special_pair, together):
    """Build a full-coverage group partition with the special pair placed as
    one domain (together=True) or in two different domains (together=False)."""
    x_key, t_key = special_pair
    other_keys = [k for k in keys if k not in (x_key, t_key)]
    groups = []
    if together:
        groups.append([list(rep[x_key]), list(rep[t_key])])
        pool = other_keys
    else:
        # Pair each special identity with a different ordinary identity so
        # the two special bodies definitely land in distinct groups.
        groups.append([list(rep[x_key]), list(rep[other_keys[0]])])
        groups.append([list(rep[t_key]), list(rep[other_keys[1]])])
        pool = other_keys[2:]
    for i in range(0, len(pool), 2):
        pair = pool[i:i + 2]
        groups.append([list(rep[k]) for k in pair])
    return groups


def run_verify_worker(db, block, tail_len, b0_digest_hex, told_digest_hex,
                      tnew_digest_hex):
    proc = subprocess.run(
        [sys.executable, '-I', '-c', VERIFY_WORKER,
         str(db), str(block), str(tail_len), str(PROJECT_DIR),
         b0_digest_hex, told_digest_hex, tnew_digest_hex],
        capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise AssertionError(
            f'verify worker failed rc={proc.returncode}\n'
            f'stdout={proc.stdout}\nstderr={proc.stderr}')
    if 'VERIFY_OK' not in proc.stdout:
        raise AssertionError(f'verify worker did not confirm: {proc.stdout!r}')
    return proc.stdout.strip()


class AcceptanceScenario1Tests(unittest.TestCase):
    """Item 1: 160-block archive, two groupings, cross-domain vs same-domain."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / 'capture.db'
        self.blocks = low_compress_blocks(160)
        self.b0 = self.blocks[0]
        self.tail_len = 40
        self.tail_old = bytes((i * 7 + 3) & 0xFF for i in range(self.tail_len))
        self.tail_new = bytes((i * 13 + 11) & 0xFF for i in range(self.tail_len))
        self.ps = PackedStream(self.db, BLOCK)
        # V1: 160 distinct full blocks + old short tail; pin as night.
        self.ps.replace(io.BytesIO(b''.join(self.blocks) + self.tail_old))
        self.ps.hold('night')
        # Current V2: B0 shared at offsets 0 and 64KiB, then B1..B158,
        # and a different same-length short tail.
        v2 = (self.b0 + self.b0 + b''.join(self.blocks[1:159])
              + self.tail_new)
        self.assertEqual(len(v2), 160 * BLOCK + self.tail_len)
        self.ps.replace(io.BytesIO(v2))
        self.rep, self.descriptor = identity_rep_map(self.ps)
        self.assertEqual(self.descriptor['total_refs'], 322)
        self.assertEqual(len(self.descriptor['identities']), 162)
        self.x_key = (BLOCK, block_digest(self.b0))
        self.told_key = (self.tail_len, block_digest(self.tail_old))
        self.tnew_key = (self.tail_len, block_digest(self.tail_new))
        self.assertEqual(self.rep[self.x_key], (None, 0))
        self.assertEqual(self.rep[self.told_key], ('night', 160))
        self.assertEqual(self.rep[self.tnew_key], (None, 160))
        self.keys = sorted(self.descriptor['identities'],
                           key=lambda k: (k[0], k[1]))

    def _make_pack(self, tag, groups):
        paths = [self.tmp / f'pack{tag}_medium{i}.rp' for i in range(3)]
        for path in paths:
            self.assertFalse(path.exists())
        tracemalloc.start()
        try:
            seal = self.ps.make_recovery_pack(paths, groups)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIsInstance(seal, str)
        self.assertTrue(seal)
        self.assertLessEqual(len(seal), 256)
        seal.encode('ascii')
        sizes = [path.stat().st_size for path in paths]
        cap = BLOCK + CAP_EXTRA
        for path, size in zip(paths, sizes):
            self.assertLessEqual(size, cap,
                                 f'{path.name} size {size} > cap {cap}')
        self.assertLess(peak, 8 * 1024 * 1024,
                        f'make peak {peak} exceeds 8 MiB')
        return paths, seal, sizes, peak

    def test_two_packs_incident_cross_domain_then_same_domain_restore(self):
        groups_a = build_partition(
            self.rep, self.keys, (self.x_key, self.told_key), together=True)
        groups_b = build_partition(
            self.rep, self.keys, (self.x_key, self.told_key), together=False)
        self.assertEqual(len(groups_a), 81)
        self.assertEqual(len(groups_b), 81)

        media_a, seal_a, sizes_a, peak_a = self._make_pack('A', groups_a)
        media_b, seal_b, sizes_b, peak_b = self._make_pack('B', groups_b)
        print(f'\n[acceptance1] make peaks A={peak_a / 1048576:.2f}MiB '
              f'B={peak_b / 1048576:.2f}MiB')
        print(f'[acceptance1] medium sizes A={sizes_a} '
              f'(cap {BLOCK + CAP_EXTRA}); B={sizes_b}')
        self.assertEqual(sizes_a[0], sizes_a[1])  # all slots similar scale

        # Real persistent damage: remove the shared full block body and
        # corrupt the old night short tail body.
        remove_persisted_body(self.db, self.b0)
        corrupt_persisted_body(self.db, self.tail_old)

        # Remove the first medium of each pack.
        os.remove(media_a[0])
        os.remove(media_b[0])
        self.assertFalse(media_a[0].exists())
        self.assertFalse(media_b[0].exists())

        # Pack B places the two damaged identities in different domains:
        # the incident is cross-domain and nothing is repaired.
        with self.assertRaises(RecoveryUnavailable) as caught:
            self.ps.restore_recovery_pack(media_b, seal_b)
        self.assertEqual(caught.exception.reason, 'cross_domain_damage')
        reopened = PackedStream(self.db, BLOCK)
        with self.assertRaises(CorruptBlock):
            reopened.read(0, BLOCK)
        with self.assertRaises(CorruptBlock):
            reopened.read(160 * BLOCK, self.tail_len, view='night')
        # The current new tail stays readable throughout.
        self.assertEqual(reopened.read(160 * BLOCK, self.tail_len),
                         self.tail_new)

        # Pack A groups the pair in one domain: restore both bodies.
        tracemalloc.start()
        try:
            repaired = self.ps.restore_recovery_pack(media_a, seal_a)
            _cur, restore_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(repaired, 2)
        self.assertLess(restore_peak, 8 * 1024 * 1024,
                       f'restore peak {restore_peak} exceeds 8 MiB')
        print(f'[acceptance1] pack A restore repaired={repaired} '
              f'peak={restore_peak / 1048576:.2f}MiB reason=ok')

        # In-process reopen verifies every reference.
        reopened = PackedStream(self.db, BLOCK)
        self.assertEqual(reopened.read(0, BLOCK), self.b0)
        self.assertEqual(reopened.read(BLOCK, BLOCK), self.b0)
        self.assertEqual(reopened.read(0, BLOCK, view='night'), self.b0)
        self.assertEqual(
            reopened.read(160 * BLOCK, self.tail_len, view='night'),
            self.tail_old)
        self.assertEqual(reopened.read(160 * BLOCK, self.tail_len),
                         self.tail_new)
        # The untouched 159 other full blocks and their views remain good.
        self.assertEqual(reopened.read(2 * BLOCK, BLOCK), self.blocks[1])
        self.assertEqual(reopened.read(159 * BLOCK, BLOCK, view='night'),
                         self.blocks[159])

        # A fresh process reopening sees the same restored bytes (verified by
        # comparing SHA-256 of every referenced block to the known plaintext
        # digests).
        worker_out = run_verify_worker(
            self.db, BLOCK, self.tail_len,
            block_digest(self.b0).hex(),
            block_digest(self.tail_old).hex(),
            block_digest(self.tail_new).hex())
        print('[acceptance1] subprocess reopen verification:\n'
              + '\n'.join('  ' + line for line in worker_out.splitlines()))

        # Media are read-only during restore: the surviving slot files still
        # hash to the checksums carried by the seal (slot 0 was removed).
        _pack_id, expected_hashes = self.ps._parse_seal(seal_a)
        for slot in (1, 2):
            hasher = hashlib.sha256()
            with open(media_a[slot], 'rb') as handle:
                for chunk in iter(lambda: handle.read(1 << 16), b''):
                    hasher.update(chunk)
            self.assertEqual(hasher.digest(), expected_hashes[slot])

        # A repeated restore on the now-healthy archive returns 0.
        self.assertEqual(
            self.ps.restore_recovery_pack(media_a, seal_a), 0)


class AcceptanceScenario2Tests(unittest.TestCase):
    """Item 2: rotate medium failures, foreign substitution, mismatch, idempotence."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / 'small.db'
        self.block = 65536
        self.n = 24  # smaller same-pattern archive: 24 full blocks
        self.blocks = low_compress_blocks(self.n, seed=99)
        self.b0 = self.blocks[0]
        self.tail_len = 24
        self.tail_old = bytes(range(self.tail_len))
        self.tail_new = bytes((i * 5 + 1) & 0xFF for i in range(self.tail_len))
        self.ps = PackedStream(self.db, self.block)
        self.ps.replace(io.BytesIO(b''.join(self.blocks) + self.tail_old))
        self.ps.hold('night')
        v2 = (self.b0 + self.b0 + b''.join(self.blocks[1:self.n - 1])
              + self.tail_new)
        self.ps.replace(io.BytesIO(v2))
        self.rep, self.descriptor = identity_rep_map(self.ps)
        self.x_key = (self.block, block_digest(self.b0))
        self.told_key = (self.tail_len, block_digest(self.tail_old))
        self.keys = sorted(self.descriptor['identities'],
                           key=lambda k: (k[0], k[1]))
        # Same-domain pack (the pair together).
        self.groups = build_partition(
            self.rep, self.keys, (self.x_key, self.told_key), together=True)
        self.media = [self.tmp / f'small_m{i}.rp' for i in range(3)]
        self.seal = self.ps.make_recovery_pack(self.media, self.groups)
        # A second, differently-grouped pack used for foreign substitution.
        self.groups2 = build_partition(
            self.rep, self.keys, (self.x_key, self.told_key), together=False)
        self.media2 = [self.tmp / f'other_m{i}.rp' for i in range(3)]
        self.seal2 = self.ps.make_recovery_pack(self.media2, self.groups2)
        self.cap = self.block + CAP_EXTRA
        for paths in (self.media, self.media2):
            for p in paths:
                self.assertLessEqual(p.stat().st_size, self.cap)

    def _damage_pair(self):
        remove_persisted_body(self.db, self.b0)
        corrupt_persisted_body(self.db, self.tail_old)

    def _assert_pair_restored(self, ps=None):
        ps = ps or PackedStream(self.db, self.block)
        self.assertEqual(ps.read(0, self.block), self.b0)
        self.assertEqual(ps.read(self.block, self.block), self.b0)
        self.assertEqual(ps.read(0, self.block, view='night'), self.b0)
        self.assertEqual(
            ps.read(self.n * self.block, self.tail_len, view='night'),
            self.tail_old)
        self.assertEqual(ps.read(self.n * self.block, self.tail_len),
                         self.tail_new)

    def test_rotate_each_single_medium_failure(self):
        for lost_slot in range(3):
            with self.subTest(lost_slot=lost_slot):
                # Re-damage the pair for each rotation.
                self._damage_pair()
                lost = self.media[lost_slot]
                backup = lost.read_bytes()
                try:
                    os.remove(lost)
                    repaired = self.ps.restore_recovery_pack(
                        self.media, self.seal)
                    self.assertEqual(repaired, 2)
                    self._assert_pair_restored()
                finally:
                    # Restore the medium file for the next rotation.
                    if not lost.exists():
                        lost.write_bytes(backup)
        # All three media are present again and the archive is healthy.
        for p in self.media:
            self.assertTrue(p.exists())
        self.assertEqual(self.ps.restore_recovery_pack(self.media, self.seal),
                         0)

    def test_foreign_pack_file_cannot_impersonate_slot(self):
        self._damage_pair()
        # Replace slot 1 of pack 1 with slot 1 of the other pack.
        foreign = self.media2[1].read_bytes()
        target = self.media[1]
        original = target.read_bytes()
        try:
            target.write_bytes(foreign)
            # Slots 0 and 2 of pack 1 are genuine: two valid media remain,
            # so the same-domain pair is still reconstructed.
            repaired = self.ps.restore_recovery_pack(self.media, self.seal)
            self.assertEqual(repaired, 2)
            self._assert_pair_restored()
        finally:
            target.write_bytes(original)

    def test_only_one_valid_medium_reports_insufficient_media(self):
        self._damage_pair()
        # Keep only media[0] valid: remove slots 1 and 2.
        removed = []
        try:
            for slot in (1, 2):
                removed.append((self.media[slot], self.media[slot].read_bytes()))
                os.remove(self.media[slot])
            with self.assertRaises(RecoveryUnavailable) as caught:
                self.ps.restore_recovery_pack(self.media, self.seal)
            self.assertEqual(caught.exception.reason, 'insufficient_media')
            # No partial repair: both damages persist after reopen.
            reopened = PackedStream(self.db, self.block)
            with self.assertRaises(CorruptBlock):
                reopened.read(0, self.block)
            with self.assertRaises(CorruptBlock):
                reopened.read(self.n * self.block, self.tail_len,
                              view='night')
        finally:
            for path, data in removed:
                if not path.exists():
                    path.write_bytes(data)

    def test_two_media_after_identity_change_raises_mismatch(self):
        # Damage the pair and remove one medium so exactly two are valid.
        self._damage_pair()
        backup0 = self.media[0].read_bytes()
        try:
            os.remove(self.media[0])
            # Change a healthy current block's content via a patch publish:
            # current block 2 (B1) gets a new distinct full block.
            new_block = b'\x5a' * self.block
            edits = [(2 * self.block, new_block)]
            self.ps.publish(self.n * self.block + self.tail_len, edits,
                            max_bodies=64)
            with self.assertRaises(RecoveryMismatch):
                self.ps.restore_recovery_pack(self.media, self.seal)
            # The damaged pair was not repaired early.
            reopened = PackedStream(self.db, self.block)
            with self.assertRaises(CorruptBlock):
                reopened.read(0, self.block)
            with self.assertRaises(CorruptBlock):
                reopened.read(self.n * self.block, self.tail_len,
                              view='night')
            # The new current content is the published block; old commitments
            # were not written back by the failed restore.
            self.assertEqual(reopened.read(2 * self.block, self.block),
                             new_block)
        finally:
            if not self.media[0].exists():
                self.media[0].write_bytes(backup0)

    def test_deleted_commitment_raises_mismatch_without_rewrite(self):
        self._damage_pair()
        backup2 = self.media[2].read_bytes()
        try:
            os.remove(self.media[2])
            # Delete a current commitment row (block 3).
            delete_commitment(self.db, None, 3)
            with self.assertRaises(RecoveryMismatch):
                self.ps.restore_recovery_pack(self.media, self.seal)
            with sqlite3.connect(self.db) as conn:
                count = conn.execute(
                    'SELECT COUNT(*) FROM version_blocks vb '
                    'JOIN versions v ON v.id=vb.version_id '
                    'WHERE v.is_current=1 AND vb.number=3').fetchone()[0]
            self.assertEqual(count, 0)  # old commitment not restored
        finally:
            if not self.media[2].exists():
                self.media[2].write_bytes(backup2)

    def test_healthy_archive_repeat_restore_returns_zero(self):
        # No damage at all.
        self.assertEqual(self.ps.restore_recovery_pack(self.media, self.seal),
                         0)


class ContractAndErrorTests(unittest.TestCase):
    """Item 3 plus input-shape and empty-archive contracts."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / 'contract.db'
        self.ps = PackedStream(self.db, 4)
        self.ps.replace(io.BytesIO(b'ABCDWXYZab'))  # ABCD|WXYZ|ab
        self.ps.hold('night')
        # Current and night are identical snapshots here, so the three
        # distinct identities are ABCD, WXYZ and ab; pick one ref each.
        self.good_groups = [[(None, 0), ('night', 2)], [('night', 1)]]
        self.media = [self.tmp / f'c_m{i}.rp' for i in range(3)]

    def test_duplicate_identity_across_two_refs_is_value_error_and_no_files(self):
        # ABCD is current block 0 and night block 0: two references to the
        # same identity inside one group must be rejected.
        groups = [[(None, 0), ('night', 0)], [('night', 1)], [(None, 1)],
                  [('night', 2)], [(None, 2)]]
        with self.assertRaises(ValueError):
            self.ps.make_recovery_pack(self.media, groups)
        for path in self.media:
            self.assertFalse(path.exists())
        # Archive untouched and still readable.
        self.assertEqual(self.ps.read(0, 4), b'ABCD')
        self.assertEqual(self.ps.read(8, 2, view='night'), b'ab')

    def test_missing_held_view_only_body_is_value_error_and_no_files(self):
        # Build a fixture where night uniquely owns the old short tail 'ab'
        # (and WXYZ) after the current is rewritten to ABCD|ABCD|cd.
        rich_db = self.tmp / 'rich.db'
        rich = PackedStream(rich_db, 4)
        rich.replace(io.BytesIO(b'ABCDWXYZab'))
        rich.hold('night')
        rich.publish(12, [(4, b'AB'), (6, b'CD'), (10, b'cd')],
                     max_bodies=4)
        rich_media = [self.tmp / f'rich_m{i}.rp' for i in range(3)]
        # Cover current {ABCD, abcd} and night's ABCD/WXYZ but omit night's
        # unique short tail 'ab' (night block 2).
        groups = [[(None, 0), (None, 2)], [('night', 0)], [('night', 1)]]
        with self.assertRaises(ValueError):
            rich.make_recovery_pack(rich_media, groups)
        for path in rich_media:
            self.assertFalse(path.exists())

    def test_corrupt_body_make_raises_corrupt_block_and_writes_nothing(self):
        corrupt_persisted_body(self.db, b'ab')
        with self.assertRaises(CorruptBlock):
            self.ps.make_recovery_pack(self.media, self.good_groups)
        for path in self.media:
            self.assertFalse(path.exists())
        # The corruption is real and the archive was not "fixed".
        with self.assertRaises(CorruptBlock):
            self.ps.read(8, 2, view='night')

    def test_media_shape_contracts(self):
        with self.assertRaises(ValueError):
            self.ps.make_recovery_pack(['only', 'two'], self.good_groups)
        with self.assertRaises(ValueError):
            self.ps.make_recovery_pack(self.media[:2] + [self.media[0]],
                                       self.good_groups)  # duplicate paths
        with self.assertRaises(ValueError):
            self.ps.make_recovery_pack([self.tmp / 'missing-dir' / 'm0',
                                        self.media[1], self.media[2]],
                                       self.good_groups)
        # Existing path is rejected.
        existing = self.tmp / 'exists.db'
        existing.write_bytes(b'x')
        with self.assertRaises(ValueError):
            self.ps.make_recovery_pack([existing, self.media[1], self.media[2]],
                                       self.good_groups)
        # Bad group shapes and block types.
        bad_group_inputs = [
            'not-a-list',
            [('not', 'a', 'group')],
            [[(None, 0)] * 3],
            [[(None, -1)]],
            [[(None, True)]],
            [[(1.0, 0)]],
            [[('ghost', 0)]],
            [[(None, 99)]],
            [[]],
        ]
        fresh = [self.tmp / f'shape_m{i}.rp' for i in range(3)]
        for bad in bad_group_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.ps.make_recovery_pack(fresh, bad)
        for path in fresh:
            self.assertFalse(path.exists())

    def test_seal_shape_contracts_on_restore(self):
        seal = self.ps.make_recovery_pack(self.media, self.good_groups)
        for bad_seal in [123, b'RP3-x', '', 'x' * 257, 'café-seal']:
            with self.subTest(bad_seal=type(bad_seal).__name__):
                with self.assertRaises(ValueError):
                    self.ps.restore_recovery_pack(self.media, bad_seal)
        # A well-shaped but unknown seal matches no medium -> insufficient.
        with self.assertRaises(RecoveryUnavailable) as caught:
            self.ps.restore_recovery_pack(self.media, 'RP3-' + 'A' * 100)
        self.assertEqual(caught.exception.reason, 'insufficient_media')
        # Media were not modified by restore.
        for path in self.media:
            self.assertTrue(path.exists())

    def test_empty_archive_has_empty_groups_pack_and_restore_zero(self):
        empty_db = self.tmp / 'empty.db'
        empty = PackedStream(empty_db, 4)
        paths = [self.tmp / f'empty_m{i}.rp' for i in range(3)]
        seal = empty.make_recovery_pack(paths, [])
        self.assertTrue(seal and len(seal) <= 256)
        for path in paths:
            self.assertLessEqual(path.stat().st_size, 4 + CAP_EXTRA)
        self.assertEqual(empty.restore_recovery_pack(paths, seal), 0)
        # Empty tuple is accepted too.
        paths2 = [self.tmp / f'empty2_m{i}.rp' for i in range(3)]
        seal2 = empty.make_recovery_pack(paths2, ())
        self.assertEqual(empty.restore_recovery_pack(paths2, seal2), 0)

    def test_too_many_groups_rejected(self):
        fresh = [self.tmp / f'many_m{i}.rp' for i in range(3)]
        groups = [[(None, 0)]] * 257
        with self.assertRaises(ValueError):
            self.ps.make_recovery_pack(fresh, groups)
        for path in fresh:
            self.assertFalse(path.exists())

    def test_corrupt_medium_content_counts_as_unavailable(self):
        seal = self.ps.make_recovery_pack(self.media, self.good_groups)
        # Damage the pair in the archive and corrupt/remove two media so
        # only one complete matching medium remains.
        remove_persisted_body(self.db, b'ABCD')
        remove_persisted_body(self.db, b'ab')
        with open(self.media[0], 'r+b') as handle:
            handle.seek(0)
            handle.write(b'XXXX' + b'\x00' * 100)
        self.media[1].unlink()
        with self.assertRaises(RecoveryUnavailable) as caught:
            self.ps.restore_recovery_pack(self.media, seal)
        self.assertEqual(caught.exception.reason, 'insufficient_media')


class CapsuleEngineEdgeTests(unittest.TestCase):
    def test_tuple_media_and_tuple_groups_with_path_objects(self):
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            db = tmp / 't.db'
            ps = PackedStream(db, 4)
            ps.replace(io.BytesIO(b'ABCDWXYZab'))
            ps.hold('night')
            # media as a tuple of Path objects; groups as tuples.  Current and
            # night are identical snapshots here, so the three distinct
            # identities are ABCD, WXYZ and ab and each is picked once.
            media = tuple(tmp / f't_m{i}.rp' for i in range(3))
            groups = (
                ((None, 0), ('night', 2)),   # ABCD + old tail (one domain)
                (('night', 1),),             # WXYZ (solo domain)
            )
            seal = ps.make_recovery_pack(media, groups)
            self.assertIsInstance(seal, str)
            # The partition covers the three identities exactly once even
            # though current and night share them (each identity picked once).
            remove_persisted_body(db, b'ABCD')
            remove_persisted_body(db, b'ab')
            os.remove(media[0])
            repaired = ps.restore_recovery_pack(list(media), seal)
            self.assertEqual(repaired, 2)
            reopened = PackedStream(db, 4)
            self.assertEqual(reopened.read(0, 4), b'ABCD')
            self.assertEqual(reopened.read(8, 2, view='night'), b'ab')

    def test_recovery_of_non_first_group_uses_record_walk(self):
        # Tiny archive where every capsule fits the cap; place the damaged
        # domain in group 1 (not the first record) and lose slot 0, forcing
        # the {slot1, slot2} reconstruction pair.
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            db = tmp / 'g.db'
            ps = PackedStream(db, 4)
            ps.replace(io.BytesIO(b'ABCDWXYZab'))
            ps.hold('night')
            media = [tmp / f'g_m{i}.rp' for i in range(3)]
            groups = [
                [(None, 0)],                      # ABCD (group 0)
                [('night', 1), ('night', 2)],     # WXYZ + ab (group 1)
            ]
            seal = ps.make_recovery_pack(media, groups)
            self.assertTrue(all(p.stat().st_size <= 4 + CAP_EXTRA
                                for p in media))
            remove_persisted_body(db, b'WXYZ')
            remove_persisted_body(db, b'ab')
            os.remove(media[0])
            self.assertEqual(ps.restore_recovery_pack(media, seal), 2)
            reopened = PackedStream(db, 4)
            self.assertEqual(reopened.read(4, 4, view='night'), b'WXYZ')
            self.assertEqual(reopened.read(8, 2, view='night'), b'ab')
            self.assertEqual(reopened.read(4, 4), b'WXYZ')
            self.assertEqual(reopened.read(8, 2), b'ab')

    def test_unstored_domain_reports_invalid_reconstruction_without_repair(self):
        # At 64 KiB block size the capped media only retain the first domain
        # capsule; damaging a later domain cannot be reconstructed and must
        # raise invalid_reconstruction while leaving the damage in place.
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            db = tmp / 'cap.db'
            blocks = low_compress_blocks(6, seed=777)
            ps = PackedStream(db, BLOCK)
            payload = b''.join(blocks) + b'tail16bytes!!'
            ps.replace(io.BytesIO(payload))
            media = [tmp / f'cap_m{i}.rp' for i in range(3)]
            groups = [
                [(None, 0), (None, 1)],
                [(None, 2), (None, 3)],
                [(None, 4), (None, 5)],
                [(None, 6)],
            ]
            seal = ps.make_recovery_pack(media, groups)
            sizes = [p.stat().st_size for p in media]
            self.assertTrue(all(s <= BLOCK + CAP_EXTRA for s in sizes), sizes)
            # Only the first domain capsule fits; the second domain is absent.
            remove_persisted_body(db, blocks[2])
            with self.assertRaises(RecoveryUnavailable) as caught:
                ps.restore_recovery_pack(media, seal)
            self.assertEqual(caught.exception.reason,
                             'invalid_reconstruction')
            reopened = PackedStream(db, BLOCK)
            with self.assertRaises(CorruptBlock):
                reopened.read(2 * BLOCK, BLOCK)
            # No partial repair touched the missing body row.
            with sqlite3.connect(db) as conn:
                count = conn.execute(
                    'SELECT COUNT(*) FROM bodies WHERE digest=?',
                    (block_digest(blocks[2]),)).fetchone()[0]
            self.assertEqual(count, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
