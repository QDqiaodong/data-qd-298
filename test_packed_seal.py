"""Acceptance and regression tests for trusted seal / page forensics /
offline verified delivery.

Covers the three acceptance scenarios from the task:

1. The block-4 ``ABCD|WXYZ|ABCD|mn`` fixture with a held ``night`` view:
   sealing, the QRST current-version swap, real damage to the night-unique
   WXYZ body, re-seal failure with no witness, keyless proofs for healthy
   pages, ``WitnessMismatch`` across versions, cross-seal rejection and the
   page-0 -> page-2 relabel attack, including a *subprocess* receiver that
   only receives the packets, key and seal (no archive, no witness).
2. Ordered delivery of pages 2/3 with reverse arrival: the pre-existing
   target stays visible while paused, a foreign-seal packet triggers
   ``bad_proof`` and leaves the old target plus no staging residue; missing
   pages and iterator failure keep the target; a valid retransmission run
   delivers ``ABCDmn`` (6 bytes); tampering, out-of-range, contract and empty
   selections are covered.
3. 384 distinct low-compressibility 64 KiB blocks: witness size cap,
   seek/read byte counting for one proof (<= 16 KiB), reverse on-demand
   packet delivery with pause-time target/staging checks, SHA-256 output
   verification and tracemalloc peaks below 8 MiB for seal/prove/receive.
4. A small *compacted* (schema-v3) archive: seal/prove through the shared
   payload layer, real shared-unit damage rejects dependent pages while an
   unrelated healthy page still proves and delivers.
"""

import hashlib
import io
import os
import pickle
import random
import resource
import sqlite3
import subprocess
import sys
import threading
import tracemalloc
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from packed_stream import (
    MAX_SEAL_PAGES,
    PROOF_LIMIT,
    WITNESS_FILE_LIMIT,
    WITNESS_READ_BUDGET,
    CorruptBlock,
    PackedStream,
    VerifiedReceiveError,
    WitnessMismatch,
    receive_verified,
    _PROOF_HEADER_STRUCT,
)

PROJECT_DIR = Path(__file__).resolve().parent

# The 32-byte key shared out of band by the sealer and the offline receiver.
KEY = hashlib.sha256(b'night-trusted-channel-key').digest()
OTHER_KEY = hashlib.sha256(b'a-different-shared-key').digest()


def corrupt_v2_body(db_path, content, payload=b'\x00\x00bad-body'):
    """Overwrite the persisted legacy ``bodies`` row for ``content``."""
    digest = hashlib.sha256(content).digest()
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            'UPDATE bodies SET packed=? WHERE digest=?', (payload, digest))
        conn.commit()
        assert cursor.rowcount == 1, (content, cursor.rowcount)


def damage_payload_unit(db_path, unit_id):
    """Flip the first byte of a real compacted ``payload_units`` blob."""
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            'SELECT payload FROM payload_units WHERE unit_id=?',
            (unit_id,)).fetchone()
        assert row is not None
        blob = bytearray(row[0])
        blob[0] ^= 0xFF
        conn.execute('UPDATE payload_units SET payload=? WHERE unit_id=?',
                     (bytes(blob), unit_id))
        conn.commit()


class CountingWitness:
    """Wrap a real witness file and count seek/read usage."""

    def __init__(self, path):
        self._fh = open(path, 'rb')
        self.read_bytes = 0
        self.read_calls = 0
        self.seek_calls = 0

    def seek(self, offset, whence=os.SEEK_SET):
        self.seek_calls += 1
        return self._fh.seek(offset, whence)

    def read(self, size=-1):
        chunk = self._fh.read(size)
        self.read_calls += 1
        self.read_bytes += len(chunk)
        return chunk

    def close(self):
        return self._fh.close()


RECEIVER_WORKER = r"""
import pickle, sys
sys.path.insert(0, sys.argv[1])
from packed_stream import receive_verified, VerifiedReceiveError
with open(sys.argv[2], 'rb') as fh:
    job = pickle.load(fh)
try:
    delivered = receive_verified(
        job['target'], job['seal'], job['key'],
        first=job['first'], count=job['count'], packets=job['packets'])
    verdict = ('ok', delivered)
except VerifiedReceiveError as exc:
    verdict = ('reject', exc.reason)
except ValueError as exc:
    verdict = ('value_error', str(exc))
except BaseException as exc:  # propagate anything else as a verdict
    verdict = ('error', type(exc).__name__, str(exc))
with open(sys.argv[3], 'wb') as fh:
    pickle.dump(verdict, fh)
"""


def remote_receive(root, target, seal, first, count, packets, key=KEY):
    """Run ``receive_verified`` in an isolated ``python -I`` subprocess.

    The child receives only the job payload: target path, seal, key and the
    packets.  No archive path or witness path is ever passed.
    """
    root = Path(root)
    job_path = root / 'recv-job.pkl'
    out_path = root / 'recv-out.pkl'
    job = {
        'target': str(target),
        'seal': seal,
        'key': key,
        'first': first,
        'count': count,
        'packets': list(packets),
    }
    job_path.write_bytes(pickle.dumps(job))
    proc = subprocess.run(
        [sys.executable, '-I', '-c', RECEIVER_WORKER,
         str(PROJECT_DIR), str(job_path), str(out_path)],
        capture_output=True, timeout=180)
    if proc.returncode != 0:
        raise AssertionError(
            f'receiver subprocess crashed rc={proc.returncode}\n'
            f'stdout={proc.stdout.decode(errors="replace")}\n'
            f'stderr={proc.stderr.decode(errors="replace")}')
    return pickle.loads(out_path.read_bytes())


class PausingPackets:
    """A packet iterable that blocks after ``pause_at`` is consumed.

    ``resumed`` is set once the consumer has processed the pause packet and
    asked for the next one (so the packet's staging write is durable);
    ``release`` lets the iteration continue.
    """

    def __init__(self, packets, pause_at=0):
        self._packets = list(packets)
        self.pause_at = pause_at
        self.resumed = threading.Event()
        self.release = threading.Event()

    def __iter__(self):
        for index, packet in enumerate(self._packets):
            yield packet
            if index == self.pause_at:
                self.resumed.set()
                if not self.release.wait(timeout=60):
                    raise RuntimeError('pause gate timed out')


def run_receive_thread(**kwargs):
    outcome = {}

    def target():
        try:
            outcome['result'] = receive_verified(**kwargs)
        except BaseException as exc:  # noqa: BLE001 - captured for asserts
            outcome['error'] = exc

    thread = threading.Thread(target=target)
    thread.start()
    return thread, outcome


def staging_files(directory, target_name):
    prefix = f'.{target_name}.recv-'
    return [p for p in Path(directory).iterdir()
            if p.name.startswith(prefix) and p.name.endswith('.tmp')]


def build_night_world(root):
    """The block-4 fixture shared by acceptance scenarios 1 and 2."""
    root = Path(root)
    db = root / 'archive.db'
    night_witness = root / 'night.witness'
    current_witness = root / 'current.witness'
    stream = PackedStream(db, 4)
    stream.replace(io.BytesIO(b'ABCDWXYZABCDmn'))   # ABCD|WXYZ|ABCD|mn
    stream.hold('night')
    seal_night = stream.seal_view('night', night_witness, key=KEY)
    # A later published version swaps only page 1; pages 0,2,3 keep bytes.
    stream.replace(io.BytesIO(b'ABCDQRSTABCDmn'))   # ABCD|QRST|ABCD|mn
    seal_current = stream.seal_view(None, current_witness, key=KEY)
    return SimpleNamespace(
        root=root, db=db, stream=stream,
        night_witness=night_witness, current_witness=current_witness,
        seal_night=seal_night, seal_current=seal_current)


def prove(path_witness, stream, view, page, wrapper=None):
    handle = wrapper or open(path_witness, 'rb')
    try:
        return stream.prove_page(view, page, handle)
    finally:
        if wrapper is None:
            handle.close()


class AcceptanceScenario1Tests(unittest.TestCase):
    """Position binding, version drift, real damage and cross-seal rejection."""

    def test_full_scenario_with_subprocess_receiver(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            s = world.stream

            # Credential/witness shape and independent identities.
            self.assertTrue(world.seal_night and len(world.seal_night) <= 256)
            self.assertTrue(world.seal_current
                            and len(world.seal_current) <= 256)
            self.assertLessEqual(
                os.path.getsize(world.night_witness), WITNESS_FILE_LIMIT)
            second_night_witness = root / 'night-again.witness'
            seal_night_again = s.seal_view(
                'night', second_night_witness, key=KEY)
            self.assertNotEqual(world.seal_night, seal_night_again)

            # A packet from the first night sealing must not verify under the
            # second night sealing even though the view content is identical.
            p2_first = prove(world.night_witness, s, None, 2)
            t_mix = root / 'mix.bin'
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(t_mix, seal_night_again, KEY,
                                 first=2, count=1, packets=[p2_first])
            self.assertEqual(cm.exception.reason, 'bad_proof')
            self.assertFalse(t_mix.exists())

            # The original night witness serving the DRIFTED current view:
            # page 1 geometry commitment differs -> WitnessMismatch; page 2
            # matches and yields a night-seal-bound packet.
            with open(world.night_witness, 'rb') as wf:
                with self.assertRaises(WitnessMismatch):
                    s.prove_page(None, 1, wf)
            p2_via_night_witness = prove(
                world.night_witness, s, None, 2)
            self.assertEqual((p2_via_night_witness[0],
                              p2_via_night_witness[1]), (2, b'ABCD'))
            self.assertTrue(0 < len(p2_via_night_witness[2]) <= PROOF_LIMIT)

            # A genuine packet from the new current sealing.
            p2_current = prove(world.current_witness, s, None, 2)
            self.assertEqual(p2_current[1], b'ABCD')

            # The night-witness/current-view page-2 packet is accepted by the
            # night seal, including in a fully independent subprocess that
            # never sees the archive or the witness file.
            target_indep = root / 'independent-delivery.bin'
            verdict = remote_receive(
                root, target_indep, world.seal_night, 2, 1,
                [p2_via_night_witness])
            self.assertEqual(verdict, ('ok', 4))
            self.assertEqual(target_indep.read_bytes(), b'ABCD')

            # The same current-seal page-2 packet succeeds under the current
            # seal ...
            target_cur_ok = root / 'current-ok.bin'
            delivered = receive_verified(
                target_cur_ok, world.seal_current, KEY,
                first=2, count=1, packets=[p2_current])
            self.assertEqual(delivered, 4)
            self.assertEqual(target_cur_ok.read_bytes(), b'ABCD')

            # ... but is rejected by the night seal as bad_proof.
            target_cross = root / 'cross-reject.bin'
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(target_cross, world.seal_night, KEY,
                                 first=2, count=1, packets=[p2_current])
            self.assertEqual(cm.exception.reason, 'bad_proof')
            self.assertFalse(target_cross.exists())

            # Now physically damage the night-unique WXYZ persisted body.
            corrupt_v2_body(world.db, b'WXYZ')

            # Re-sealing night fails with CorruptBlock and leaves no witness
            # at the new path (and no temp residue).
            reseal_path = root / 'night-reseal.witness'
            with self.assertRaises(CorruptBlock):
                s.seal_view('night', reseal_path, key=KEY)
            self.assertFalse(reseal_path.exists())
            self.assertEqual(
                [n for n in os.listdir(root) if 'seal-tmp' in n], [])

            # The damaged unique page cannot be proved ...
            with open(world.night_witness, 'rb') as wf:
                with self.assertRaises(CorruptBlock):
                    s.prove_page('night', 1, wf)

            # ... while the unrelated healthy pages still serve keyless.
            healthy = {}
            for page, expected in ((0, b'ABCD'), (2, b'ABCD'), (3, b'mn')):
                packet = prove(world.night_witness, s, 'night', page)
                self.assertEqual(packet[0], page)
                self.assertEqual(packet[1], expected)
                self.assertTrue(0 < len(packet[2]) <= PROOF_LIMIT)
                healthy[page] = packet

            # Relabel the night page-0 packet as page 2: must be rejected by
            # the night seal even though its bytes equal the real page 2.
            relabeled = (2, healthy[0][1], healthy[0][2])
            target_relabel = root / 'relabel-reject.bin'
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(target_relabel, world.seal_night, KEY,
                                 first=2, count=1, packets=[relabeled])
            self.assertEqual(cm.exception.reason, 'bad_proof')
            self.assertFalse(target_relabel.exists())

            # The two rejected packets' body bytes are exactly the correct
            # page-2 bytes.
            self.assertEqual(relabeled[1], b'ABCD')
            self.assertEqual(p2_current[1], b'ABCD')
            self.assertEqual(healthy[2][1], b'ABCD')

            # A subprocess receiver using the damaged-world healthy page-3
            # packet and the night seal delivers the short tail.
            target_tail = root / 'tail-indep.bin'
            verdict = remote_receive(
                root, target_tail, world.seal_night, 3, 1, [healthy[3]])
            self.assertEqual(verdict, ('ok', 2))
            self.assertEqual(target_tail.read_bytes(), b'mn')


class AcceptanceScenario2Tests(unittest.TestCase):
    """Atomic target handoff, rejection reasons and retransmission success."""

    def test_reverse_then_foreign_packet_rejection_preserves_old_target(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            target = root / 'delivery.bin'
            old_bytes = b'PRE-EXISTING-OLD-TARGET'
            target.write_bytes(old_bytes)

            p3 = prove(world.night_witness, world.stream, 'night', 3)
            p2 = prove(world.night_witness, world.stream, 'night', 2)
            foreign_p2 = prove(world.current_witness, world.stream, None, 2)

            gate = PausingPackets([p3, p2, foreign_p2], pause_at=0)
            thread, outcome = run_receive_thread(
                target=str(target), seal=world.seal_night, key=KEY,
                first=2, count=2, packets=gate)
            self.assertTrue(gate.resumed.wait(15))

            # While paused after the reverse first page, the formal path still
            # shows the pre-written old target ...
            self.assertTrue(target.exists())
            self.assertEqual(target.read_bytes(), old_bytes)
            staging = staging_files(root, target.name)
            self.assertEqual(len(staging), 1)
            staging_logical = sum(p.stat().st_size for p in staging)
            self.assertLessEqual(staging_logical, 6 + 1024 * 1024)
            self.assertEqual(staging_logical, 6)  # page3 at offset 4 + 2

            gate.release.set()
            thread.join(30)
            self.assertFalse(thread.is_alive())
            self.assertIsInstance(outcome.get('error'), VerifiedReceiveError)
            self.assertEqual(outcome['error'].reason, 'bad_proof')

            # Old target intact and every staging file cleaned.
            self.assertEqual(target.read_bytes(), old_bytes)
            self.assertEqual(staging_files(root, target.name), [])
            self.assertEqual(
                [n for n in os.listdir(root) if '.recv-' in n], [])

    def test_missing_pages_reason_and_target_unchanged(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            target = root / 'missing-delivery.bin'
            target.write_bytes(b'KEEP-ME')
            p3 = prove(world.night_witness, world.stream, 'night', 3)

            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(target, world.seal_night, KEY,
                                 first=2, count=2, packets=[p3])
            self.assertEqual(cm.exception.reason, 'missing_pages')
            self.assertEqual(target.read_bytes(), b'KEEP-ME')
            self.assertEqual(staging_files(root, target.name), [])

            # Missing with a never-existing target leaves it absent.
            absent = root / 'absent.bin'
            with self.assertRaises(VerifiedReceiveError) as cm2:
                receive_verified(absent, world.seal_night, KEY,
                                 first=2, count=2, packets=[p3])
            self.assertEqual(cm2.exception.reason, 'missing_pages')
            self.assertFalse(absent.exists())

    def test_iterator_exception_propagates_unchanged_and_cleans_staging(self):
        class SourceDropped(OSError):
            pass

        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            target = root / 'broken-delivery.bin'
            target.write_bytes(b'OLD')

            def broken_packets():
                p3 = prove(world.night_witness, world.stream, 'night', 3)
                yield p3
                raise SourceDropped('synthetic fetch failure')

            with self.assertRaises(SourceDropped) as cm:
                receive_verified(target, world.seal_night, KEY,
                                 first=2, count=2,
                                 packets=broken_packets())
            self.assertIn('synthetic fetch failure', str(cm.exception))
            self.assertEqual(target.read_bytes(), b'OLD')
            self.assertEqual(staging_files(root, target.name), [])

    def test_reverse_order_with_valid_retransmit_succeeds(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            target = root / 'success-delivery.bin'
            target.write_bytes(b'OLD-CONTENT')

            p3 = prove(world.night_witness, world.stream, 'night', 3)
            p2 = prove(world.night_witness, world.stream, 'night', 2)
            # Same input order as the rejection run, but the appended third
            # packet is a valid retransmission of page 3.
            delivered = receive_verified(
                target, world.seal_night, KEY, first=2, count=2,
                packets=[p3, p2, p3])
            self.assertEqual(delivered, 6)
            self.assertEqual(target.stat().st_size, 6)
            self.assertEqual(target.read_bytes(), b'ABCDmn')
            self.assertEqual(staging_files(root, target.name), [])

    def test_byte_and_proof_tampering_bad_proof(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            p2 = prove(world.night_witness, world.stream, 'night', 2)
            page, data, proof = p2

            tampered_data = (page, b'ABXD', proof)
            target = root / 'tamper-data.bin'
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(target, world.seal_night, KEY,
                                 first=2, count=1, packets=[tampered_data])
            self.assertEqual(cm.exception.reason, 'bad_proof')
            self.assertFalse(target.exists())

            bad_proof_bytes = bytearray(proof)
            bad_proof_bytes[-1] ^= 0x01
            tampered_proof = (page, data, bytes(bad_proof_bytes))
            target2 = root / 'tamper-proof.bin'
            with self.assertRaises(VerifiedReceiveError) as cm2:
                receive_verified(target2, world.seal_night, KEY,
                                 first=2, count=1, packets=[tampered_proof])
            self.assertEqual(cm2.exception.reason, 'bad_proof')
            self.assertFalse(target2.exists())

            oversized = (page, data, b'P' * (PROOF_LIMIT + 1))
            with self.assertRaises(VerifiedReceiveError) as cm3:
                receive_verified(root / 'big-proof.bin', world.seal_night,
                                 KEY, first=2, count=1, packets=[oversized])
            self.assertEqual(cm3.exception.reason, 'bad_proof')

            empty_proof = (page, data, b'')
            with self.assertRaises(VerifiedReceiveError) as cm4:
                receive_verified(root / 'empty-proof.bin', world.seal_night,
                                 KEY, first=2, count=1, packets=[empty_proof])
            self.assertEqual(cm4.exception.reason, 'bad_proof')

    def test_out_of_range_and_bad_packet_shapes(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            p0 = prove(world.night_witness, world.stream, 'night', 0)
            p2 = prove(world.night_witness, world.stream, 'night', 2)

            # Page outside the requested [2,4) interval.
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(root / 'oor.bin', world.seal_night, KEY,
                                 first=2, count=2, packets=[p0])
            self.assertEqual(cm.exception.reason, 'out_of_range')

            # Negative page field is an out-of-range integer, not a type bug.
            with self.assertRaises(VerifiedReceiveError) as cm2:
                receive_verified(root / 'neg.bin', world.seal_night, KEY,
                                 first=2, count=2,
                                 packets=[(-1, p2[1], p2[2])])
            self.assertEqual(cm2.exception.reason, 'out_of_range')

            bad_packets = [
                None,
                ('not', 'a', 'triple'),
                (2, b'ABCD'),                         # too few fields
                (2, b'ABCD', p2[2], b'extra'),        # too many fields
                ('2', p2[1], p2[2]),                  # page not int
                (True, p2[1], p2[2]),                 # bool page
                (2, bytearray(b'ABCD'), p2[2]),       # data not bytes
                (2, p2[1], memoryview(p2[2])),       # proof not bytes
                [2, p2[1], p2[2]],                    # list is not a tuple
            ]
            for index, packet in enumerate(bad_packets):
                with self.subTest(packet=packet):
                    with self.assertRaises(VerifiedReceiveError) as cm:
                        receive_verified(root / f'bad-{index}.bin',
                                         world.seal_night, KEY,
                                         first=2, count=1, packets=[packet])
                    self.assertEqual(cm.exception.reason, 'bad_packet')

    def test_packet_cap_and_retransmit_boundary(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            p2 = prove(world.night_witness, world.stream, 'night', 2)
            # count=1 -> cap = 2*1+16 = 18. Eighteen valid copies succeed.
            target = root / 'cap-ok.bin'
            delivered = receive_verified(
                target, world.seal_night, KEY, first=2, count=1,
                packets=[p2] * 18)
            self.assertEqual(delivered, 4)
            self.assertEqual(target.read_bytes(), b'ABCD')

            # The 19th packet exceeds the cap -> bad_packet before proof work.
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(root / 'cap-over.bin', world.seal_night,
                                 KEY, first=2, count=1,
                                 packets=[p2] * 19)
            self.assertEqual(cm.exception.reason, 'bad_packet')
            self.assertFalse((root / 'cap-over.bin').exists())
            self.assertEqual(staging_files(root, 'cap-over.bin'), [])

    def test_empty_selection_delivers_empty_file(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            empty_target = root / 'empty.bin'
            delivered = receive_verified(
                empty_target, world.seal_night, KEY,
                first=0, count=0, packets=iter(()))
            self.assertEqual(delivered, 0)
            self.assertTrue(empty_target.exists())
            self.assertEqual(empty_target.read_bytes(), b'')

            # Empty selection at the end of the seal's page count.
            end_empty = root / 'empty-end.bin'
            self.assertEqual(receive_verified(
                end_empty, world.seal_night, KEY,
                first=4, count=0, packets=[]), 0)
            self.assertEqual(end_empty.read_bytes(), b'')

            # Any packet against an empty interval is out_of_range.
            p0 = prove(world.night_witness, world.stream, 'night', 0)
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(root / 'empty-with-packet.bin',
                                 world.seal_night, KEY,
                                 first=0, count=0, packets=[p0])
            self.assertEqual(cm.exception.reason, 'out_of_range')

            # first beyond the seal is a ValueError, before packets are read.
            class NoIter:
                def __iter__(self):
                    raise AssertionError('packets must not be iterated')

            with self.assertRaises(ValueError):
                receive_verified(root / 'x.bin', world.seal_night, KEY,
                                 first=5, count=0, packets=NoIter())

    def test_parameter_and_seal_validation(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            target = root / 'params.bin'

            def no_iter():
                raise AssertionError('packets must not be consumed')
                yield  # pragma: no cover

            for kwargs in (
                    dict(first=-1, count=1),
                    dict(first=0, count=-1),
                    dict(first=True, count=1),
                    dict(first=0, count=False),
                    dict(first=100, count=1),
                    dict(first=2, count=99)):
                with self.subTest(kwargs=kwargs):
                    with self.assertRaises(ValueError):
                        receive_verified(target, world.seal_night, KEY,
                                         packets=no_iter(), **kwargs)

            with self.assertRaises(ValueError):
                receive_verified(target, world.seal_night, b'short-key',
                                 first=0, count=1, packets=[])
            with self.assertRaises(ValueError):
                receive_verified(target, world.seal_night, KEY.decode(),
                                 first=0, count=1, packets=[])
            with self.assertRaises(ValueError):
                receive_verified(target, b'not-a-seal', KEY,
                                 first=0, count=1, packets=[])
            with self.assertRaises(ValueError):
                receive_verified(target, world.seal_night, OTHER_KEY,
                                 first=0, count=1, packets=[])
            with self.assertRaises(ValueError):
                receive_verified(root / 'no-such-dir' / 't.bin',
                                 world.seal_night, KEY,
                                 first=0, count=1, packets=[])
            # Non-iterable packets are a ValueError contract failure.
            with self.assertRaises(ValueError):
                receive_verified(target, world.seal_night, KEY,
                                 first=0, count=1, packets=None)


class AcceptanceScenario3ScaleTests(unittest.TestCase):
    BLOCK = 65536
    COUNT = 384

    def test_384_blocks_witness_budget_reverse_streaming_memory(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'big.db'
            rng = random.Random(3841)
            blocks = [rng.randbytes(self.BLOCK)
                      for _ in range(self.COUNT)]
            stream = PackedStream(db, self.BLOCK)
            stream.replace(io.BytesIO(b''.join(blocks)))

            witness_path = root / 'big.witness'
            tracemalloc.start()
            seal = stream.seal_view(None, witness_path, key=KEY)
            _current, seal_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            witness_size = os.path.getsize(witness_path)
            print(f'\n[seal3] seal peak={seal_peak / 1048576:.2f} MiB '
                  f'witness={witness_size} bytes '
                  f'({witness_size / 1024:.1f} KiB) seal={len(seal)} bytes')
            self.assertLess(seal_peak, 8 * 1024 * 1024)
            self.assertLessEqual(witness_size, WITNESS_FILE_LIMIT)
            self.assertGreater(witness_size, self.COUNT * 40)

            # Single-page forensics against a real counted file.
            counter = CountingWitness(witness_path)
            tracemalloc.start()
            page, data, proof = stream.prove_page(None, 123, counter)
            _current, prove_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            counter.close()
            self.assertEqual(page, 123)
            self.assertEqual(data, blocks[123])
            self.assertLessEqual(counter.read_bytes, WITNESS_READ_BUDGET,
                                 f'read {counter.read_bytes} witness bytes')
            self.assertLessEqual(len(proof), PROOF_LIMIT)
            self.assertGreater(len(proof), 0)
            self.assertLess(prove_peak, 8 * 1024 * 1024)
            print(f'[seal3] prove p123 read_bytes={counter.read_bytes} '
                  f'read_calls={counter.read_calls} '
                  f'seek_calls={counter.seek_calls} proof={len(proof)} '
                  f'peak={prove_peak / 1048576:.2f} MiB')

            # First and last pages also prove with the same tight budget.
            for probe_page in (0, self.COUNT - 1):
                cw = CountingWitness(witness_path)
                _p, d, pr = stream.prove_page(None, probe_page, cw)
                cw.close()
                self.assertEqual(d, blocks[probe_page])
                self.assertLessEqual(cw.read_bytes, WITNESS_READ_BUDGET)
                self.assertLessEqual(len(pr), PROOF_LIMIT)

            target = root / 'big-out.bin'
            expected_sha = hashlib.sha256(b''.join(blocks)).digest()
            witness_fh = CountingWitness(witness_path)
            order = list(range(self.COUNT - 1, -1, -1))
            gate = threading.Event()
            resumed = threading.Event()

            def on_demand_packets():
                for index, page_number in enumerate(order):
                    _p, page_data, page_proof = stream.prove_page(
                        None, page_number, witness_fh)
                    yield page_number, page_data, page_proof
                    if index == 0:
                        resumed.set()
                        gate.wait(60)

            tracemalloc.start()
            thread, outcome = run_receive_thread(
                target=str(target), seal=seal, key=KEY,
                first=0, count=self.COUNT, packets=on_demand_packets())
            self.assertTrue(resumed.wait(20))

            # Paused after the reverse-order first packet (the last page):
            # the formal path does not exist yet and staging logical length
            # stays within delivered + 1 MiB.
            self.assertFalse(target.exists())
            staging = staging_files(root, target.name)
            self.assertEqual(len(staging), 1)
            staging_logical = sum(p.stat().st_size for p in staging)
            delivered_total = self.COUNT * self.BLOCK
            self.assertLessEqual(staging_logical,
                                 delivered_total + 1024 * 1024)
            self.assertEqual(staging_logical, delivered_total)
            print(f'[seal3] paused after first reverse packet: '
                  f'staging={staging_logical} bytes '
                  f'(delivered={delivered_total}) target_exists='
                  f'{target.exists()}')

            gate.set()
            thread.join(120)
            tracemalloc.stop()
            self.assertFalse(thread.is_alive())
            if 'error' in outcome:
                raise outcome['error']
            self.assertEqual(outcome['result'], delivered_total)
            self.assertTrue(target.exists())
            self.assertEqual(target.stat().st_size, delivered_total)
            self.assertEqual(hashlib.sha256(target.read_bytes()).digest(),
                             expected_sha)
            witness_fh.close()
            self.assertEqual(staging_files(root, target.name), [])

            # Dedicated peak measurement for receive alone (packets made on
            # demand inside the traced region).
            witness_fh2 = CountingWitness(witness_path)

            def fresh_packets():
                for page_number in range(self.COUNT):
                    _p, page_data, page_proof = stream.prove_page(
                        None, page_number, witness_fh2)
                    yield page_number, page_data, page_proof

            target2 = root / 'big-out2.bin'
            tracemalloc.start()
            delivered = receive_verified(
                target2, seal, KEY, first=0, count=self.COUNT,
                packets=fresh_packets())
            _cur, receive_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            witness_fh2.close()
            self.assertEqual(delivered, delivered_total)
            self.assertLess(receive_peak, 8 * 1024 * 1024,
                            f'receive peak {receive_peak}')
            self.assertEqual(
                hashlib.sha256(target2.read_bytes()).digest(), expected_sha)
            rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            print(f'[seal3] receive peak={receive_peak / 1048576:.2f} MiB '
                  f'process_max_rss={rss_kb / 1024:.1f} MiB')


class CompactedStorageTests(unittest.TestCase):
    """Seal/prove/receive over a schema-v3 compacted shared-payload archive."""

    BLOCK = 65536
    PREFIX = 48 * 1024
    SIMILAR = 12

    def _build(self, root):
        rng = random.Random(77)
        prefix = rng.randbytes(self.PREFIX)
        blocks = [prefix + rng.randbytes(self.BLOCK - self.PREFIX)
                  for _ in range(self.SIMILAR)]
        unrelated = rng.randbytes(self.BLOCK)
        blocks.append(unrelated)
        db = root / 'compact.db'
        stream = PackedStream(db, self.BLOCK)
        stream.replace(io.BytesIO(b''.join(blocks)))
        stream.hold('night')
        size_after = stream.compact(max_file_bytes=8 * 1024 * 1024)
        self.assertGreater(size_after, 0)
        compacted = PackedStream(db, self.BLOCK)
        return compacted, blocks, unrelated, db

    def test_compacted_seal_prove_shared_unit_damage(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            stream, blocks, unrelated, db = self._build(root)
            night_witness = root / 'compact-night.witness'
            current_witness = root / 'compact-current.witness'
            seal_night = stream.seal_view('night', night_witness, key=KEY)
            seal_current = stream.seal_view(
                None, current_witness, key=KEY)
            self.assertLessEqual(os.path.getsize(night_witness),
                                 WITNESS_FILE_LIMIT)

            # Healthy proofs through the shared-payload decoder.
            p0 = prove(night_witness, stream, 'night', 0)
            self.assertEqual(p0[1], blocks[0])
            p_night_h = prove(night_witness, stream, 'night',
                              self.SIMILAR)
            self.assertEqual(p_night_h[1], unrelated)
            p_cur_h = prove(current_witness, stream, None,
                            self.SIMILAR)
            self.assertEqual(p_cur_h[1], unrelated)

            # Locate a real payload unit the first similar block depends on
            # and damage its persisted bytes.
            units = set(stream.payload_units('night', 0))
            self.assertTrue(units)
            shared_unit = sorted(units)[0]
            damage_payload_unit(db, shared_unit)

            # A re-seal of the damaged night view fails and leaves no file.
            reseal = root / 'compact-reseal.witness'
            with self.assertRaises(CorruptBlock):
                stream.seal_view('night', reseal, key=KEY)
            self.assertFalse(reseal.exists())

            # The dependent page cannot be proved ...
            with open(night_witness, 'rb') as wf:
                with self.assertRaises(CorruptBlock):
                    stream.prove_page('night', 0, wf)
            with open(current_witness, 'rb') as wf:
                with self.assertRaises(CorruptBlock):
                    stream.prove_page(None, 0, wf)

            # ... while the unrelated healthy block still serves and delivers.
            healthy = prove(night_witness, stream, 'night', self.SIMILAR)
            self.assertEqual(healthy[1], unrelated)
            target = root / 'compact-h.bin'
            verdict = remote_receive(
                root, target, seal_night, self.SIMILAR, 1, [healthy])
            self.assertEqual(verdict, ('ok', self.BLOCK))
            self.assertEqual(target.read_bytes(), unrelated)

            # The pre-damage healthy packet for block 0 still verifies against
            # the seal (the receiver never touches storage).
            target0 = root / 'compact-p0.bin'
            delivered = receive_verified(
                target0, seal_night, KEY, first=0, count=1, packets=[p0])
            self.assertEqual(delivered, self.BLOCK)
            self.assertEqual(target0.read_bytes(), blocks[0])
            # The current seal similarly accepts its pre-damage H packet.
            targeth = root / 'compact-h-cur.bin'
            self.assertEqual(receive_verified(
                targeth, seal_current, KEY, first=self.SIMILAR, count=1,
                packets=[p_cur_h]), self.BLOCK)
            self.assertEqual(targeth.read_bytes(), unrelated)


class SealContractTests(unittest.TestCase):
    """Direct contract checks for sealing parameters and empty views."""

    def test_key_and_path_contract(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'c.db'
            stream = PackedStream(db, 4)
            stream.replace(io.BytesIO(b'abcd'))
            wit = root / 'w.witness'

            with self.assertRaises(ValueError):
                stream.seal_view(None, wit, key=b'short')
            with self.assertRaises(ValueError):
                stream.seal_view(None, wit, key='x' * 32)
            with self.assertRaises(ValueError):
                stream.seal_view(None, root / 'missing-dir' / 'w', key=KEY)
            wit.write_bytes(b'existing')
            with self.assertRaises(ValueError):
                stream.seal_view(None, wit, key=KEY)
            self.assertEqual(wit.read_bytes(), b'existing')

    def test_view_resolution_errors(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'v.db'
            stream = PackedStream(db, 4)
            stream.replace(io.BytesIO(b'ABCD'))
            wit = root / 'v.witness'
            seal = stream.seal_view(None, wit, key=KEY)

            # Malformed view name -> ValueError (grammar checked first).
            with open(wit, 'rb') as wf:
                with self.assertRaises(ValueError):
                    stream.prove_page('bad name!', 0, wf)
            # Syntactically valid but unknown held view -> KeyError.
            with open(wit, 'rb') as wf:
                with self.assertRaises(KeyError):
                    stream.prove_page('does-not-exist', 0, wf)
            # Bad page numbers -> ValueError.
            with open(wit, 'rb') as wf:
                for bad_page in (-1, True, False, '0', 1, 100):
                    with self.subTest(bad_page=bad_page):
                        wf.seek(0)
                        with self.assertRaises(ValueError):
                            stream.prove_page(None, bad_page, wf)
            # seal_view with an unknown valid view name -> KeyError.
            with self.assertRaises(KeyError):
                stream.seal_view('ghost', root / 'g.witness', key=KEY)
            self.assertFalse((root / 'g.witness').exists())
            # The seal itself is well formed for the one-page view.
            self.assertEqual(len(seal), 106)

    def test_single_page_and_short_tail_tree_roundtrip(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Exactly one full page: Merkle depth 0 (empty proof path).
            db1 = root / 'one.db'
            one = PackedStream(db1, 4)
            one.replace(io.BytesIO(b'ABCD'))
            wit1 = root / 'one.witness'
            seal1 = one.seal_view(None, wit1, key=KEY)
            p = prove(wit1, one, None, 0)
            self.assertEqual(p[1], b'ABCD')
            self.assertEqual(len(p[2]), _PROOF_HEADER_STRUCT.size)
            target1 = root / 'one.bin'
            self.assertEqual(receive_verified(
                target1, seal1, KEY, first=0, count=1, packets=[p]), 4)
            self.assertEqual(target1.read_bytes(), b'ABCD')

            # Three pages with a short tail (ABCD|EFGH|IJK): the tree pads
            # to four leaves; a reversed selection of pages 1..2 is contiguous.
            db3 = root / 'three.db'
            three_data = b'ABCDEFGHIJK'  # ABCD|EFGH|IJK (11 bytes)
            three = PackedStream(db3, 4)
            three.replace(io.BytesIO(three_data))
            wit3 = root / 'three.witness'
            seal3 = three.seal_view(None, wit3, key=KEY)
            self.assertEqual(os.path.getsize(wit3),
                             96 + 3 * 40 + (2 * 4 + 1) * 32)
            p2 = prove(wit3, three, None, 2)   # short tail b'IJK' (len 3)
            p1 = prove(wit3, three, None, 1)   # b'EFGH'
            self.assertEqual(p2[1], b'IJK')
            target3 = root / 'three.bin'
            delivered = receive_verified(
                target3, seal3, KEY, first=1, count=2,
                packets=[p2, p1])  # reverse order
            self.assertEqual(delivered, 7)
            self.assertEqual(target3.read_bytes(), b'EFGHIJK')

    def test_empty_view_seal_and_receive(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'empty.db'
            stream = PackedStream(db, 4)
            stream.replace(io.BytesIO(b''))
            wit = root / 'empty.witness'
            seal = stream.seal_view(None, wit, key=KEY)
            self.assertTrue(seal)
            self.assertLessEqual(os.path.getsize(wit), WITNESS_FILE_LIMIT)
            with open(wit, 'rb') as wf:
                with self.assertRaises(ValueError):
                    stream.prove_page(None, 0, wf)
            target = root / 'empty-out.bin'
            self.assertEqual(receive_verified(
                target, seal, KEY, first=0, count=0, packets=[]), 0)
            self.assertEqual(target.read_bytes(), b'')

    def test_page_scale_limits(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 8193 pages at block size 4: over the 8192-page seal cap.
            db = root / 'many.db'
            stream = PackedStream(db, 4)
            stream.replace(io.BytesIO(b'x' * (4 * (MAX_SEAL_PAGES + 1))))
            with self.assertRaises(ValueError):
                stream.seal_view(None, root / 'many.witness', key=KEY)
            self.assertFalse((root / 'many.witness').exists())

            # Logical length over 128 MiB with few pages: falsify the size
            # column directly (no need to materialise 128 MiB of bodies).
            big_db = root / 'biglen.db'
            big = PackedStream(big_db, 65536)
            big.replace(io.BytesIO(b'ABCD'))
            with sqlite3.connect(big_db) as conn:
                conn.execute('UPDATE versions SET size=? WHERE is_current=1',
                             (128 * 1024 * 1024 + 1,))
                conn.commit()
            with self.assertRaises(ValueError):
                big.seal_view(None, root / 'biglen.witness', key=KEY)
            self.assertFalse((root / 'biglen.witness').exists())

    def test_seal_rejects_missing_or_bad_commitment_without_witness(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root

            # Delete night's page-1 commitment row -> CorruptBlock, no file.
            with sqlite3.connect(world.db) as conn:
                version_id = conn.execute(
                    'SELECT id FROM versions WHERE name=?', ('night',)
                ).fetchone()[0]
                conn.execute(
                    'DELETE FROM version_blocks WHERE version_id=? '
                    'AND number=1', (version_id,))
                conn.commit()
            missing_witness = root / 'missing-commit.witness'
            with self.assertRaises(CorruptBlock):
                world.stream.seal_view('night', missing_witness, key=KEY)
            self.assertFalse(missing_witness.exists())
            self.assertEqual(
                [n for n in os.listdir(root) if 'seal-tmp' in n], [])

            # Restore the row but corrupt its committed length geometry.
            with sqlite3.connect(world.db) as conn:
                conn.execute(
                    'INSERT INTO version_blocks(version_id, number, length, '
                    'digest) SELECT ?, 1, 99, digest FROM version_blocks '
                    'WHERE version_id=? AND number=0',
                    (version_id, version_id))
                conn.commit()
            bad_len_witness = root / 'bad-length.witness'
            with self.assertRaises(CorruptBlock):
                world.stream.seal_view('night', bad_len_witness, key=KEY)
            self.assertFalse(bad_len_witness.exists())

    def test_other_process_sees_old_target_during_pause(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            target = root / 'cross-process.bin'
            old_bytes = b'VISIBLE-OLD-FILE'
            target.write_bytes(old_bytes)
            p3 = prove(world.night_witness, world.stream, 'night', 3)
            gate = PausingPackets([p3], pause_at=0)
            thread, outcome = run_receive_thread(
                target=str(target), seal=world.seal_night, key=KEY,
                first=2, count=2, packets=gate)
            self.assertTrue(gate.resumed.wait(15))
            # An independent process reads the formal path mid-pause.
            proc = subprocess.run(
                [sys.executable, '-I', '-c',
                 f'import sys; sys.stdout.buffer.write(open({str(target)!r},'
                 f'"rb").read())'],
                capture_output=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, old_bytes)
            gate.release.set()
            thread.join(30)
            self.assertIsInstance(outcome.get('error'), VerifiedReceiveError)
            # Only page 3 arrived; page 2 is missing -> missing_pages.
            self.assertEqual(outcome['error'].reason, 'missing_pages')
            self.assertEqual(target.read_bytes(), old_bytes)

    def test_witness_tampering_structure_gives_mismatch_or_bad_proof(self):
        with TemporaryDirectory() as tmp:
            world = build_night_world(tmp)
            root = world.root
            # Truncated witness -> WitnessMismatch at prove time.
            truncated = root / 'trunc.witness'
            truncated.write_bytes(world.night_witness.read_bytes()[:20])
            with open(truncated, 'rb') as wf:
                with self.assertRaises(WitnessMismatch):
                    world.stream.prove_page('night', 0, wf)

            # Flip a byte in the witness header root -> the self-check fails.
            tampered = root / 'tampered.witness'
            blob = bytearray(world.night_witness.read_bytes())
            blob[42] ^= 0xFF  # root field starts at header offset 42
            tampered.write_bytes(bytes(blob))
            with open(tampered, 'rb') as wf:
                with self.assertRaises(WitnessMismatch):
                    world.stream.prove_page('night', 0, wf)

            # A structurally valid proof from a foreign witness cannot be
            # replayed under the night seal.
            foreign = prove(world.current_witness, world.stream, None, 0)
            target = root / 'foreign.bin'
            with self.assertRaises(VerifiedReceiveError) as cm:
                receive_verified(target, world.seal_night, KEY,
                                 first=0, count=1, packets=[foreign])
            self.assertEqual(cm.exception.reason, 'bad_proof')


if __name__ == '__main__':
    unittest.main(verbosity=2)
