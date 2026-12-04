"""SQLite-backed compressed streams with verified random access.

Storage model
-------------
* ``bodies`` is content addressed: one row per distinct compressed block
  content, keyed by the SHA-256 of the *uncompressed* block together with its
  exact uncompressed length.  Equal blocks at different offsets, versions or
  held views share one persistent body and one quota slot.
* ``versions`` rows are logical stream snapshots.  The single row with
  ``is_current = 1`` is the live stream used by ``read()`` without a view.
  ``hold(name)`` copies the current block commitments into a named snapshot
  row; ``release(name)`` drops that snapshot.
* ``version_blocks`` records the exact block number, committed length and
  committed SHA-256 for every block of every version.  These commitments stay
  available even when the shared body row is missing or corrupt.

``publish`` consumes the edit sequence once.  Fragments are streamed into a
SQLite temporary staging table so the source may pause (for example while a
remote patch is fetched) without holding a write transaction on the main
database; another process can read views and commit ``repair`` results in the
meantime.  Block assembly, quota accounting and the version switch happen in
one final transaction, so a failed publish leaves the previously published
version untouched (independently committed repairs are never rolled back).

``export_ranges`` freezes the current version into a private snapshot SQLite
database inside the caller's scratch directory before the first receiver
callback.  Block verification, the priority knapsack selection and every
delivered byte all read that snapshot, so another process may ``replace`` the
archive while a receiver is paused; the export keeps emitting the frozen
bytes while ordinary reads afterwards observe the new version.  No held view
is created or released by an export, and the scratch directory is always
empty again when the call returns or raises.

``compact`` rewrites an archive during a maintenance window into a smaller
schema-v3 database.  Logical identity stays the full uncompressed length plus
SHA-256, but distinct bodies may share real persisted bytes: full blocks with
a common leading prefix are stored as one self-contained zlib "leader" unit
plus one compressed XOR-delta unit per other member, all normalised through
``payload_units``/``body_codings``/``body_units``.  Every reference and body is
verified against its original commitments during compaction, unreferenced
bodies are dropped, and the result is one self-contained SQLite main file.
``payload_units(view, block)`` maps a logical block to the physical units its
decoding really needs, so an operator can see which blocks a single damaged
unit affects; point ``repair`` with a correct full block always restores that
identity even when every shared unit it used to depend on is gone.
"""

import base64
import hashlib
import hmac
import os
import re
import shutil
import sqlite3
import struct
import threading
import zlib
from contextlib import closing, contextmanager

MAX_BLOCK = 1024 * 1024
MAX_HOLDS = 8
MAX_EDIT_ITEMS = 16_384
MAX_PUBLISH_BLOCKS = 8_192
MAX_EXPORT_REQUESTS = 28
MAX_EXPORT_BLOCKS = 8_192
MAX_EXPORT_ORIGINAL_BYTES = 128 * 1024 * 1024
MAX_EXPORT_OUTPUT_BYTES = 1024 * 1024 * 1024
MAX_RELOCATE_REFS = 8_192
MAX_RELOCATE_ORIGINAL_BYTES = 128 * 1024 * 1024
MAX_CATCHUP_BYTES = 128 * 1024 * 1024

# Compaction limits (see PackedStream.compact).
COMPACT_MIN_BYTES = 4 * 1024
COMPACT_MAX_BYTES = 256 * 1024 * 1024
MAX_COMPACT_REFS = 8_192
MAX_COMPACT_ORIGINAL_BYTES = 128 * 1024 * 1024
MAX_PAYLOAD_UNITS_PER_BLOCK = 8
# Schema version marking the shared-payload storage produced by compact().
SCHEMA_VERSION_COMPACT = 3
NAME_RE = re.compile(r'[A-Za-z0-9._-]{1,64}\Z')

_RELOCATIONS_IN_PROGRESS = set()
_RELOCATION_LOCK = threading.Lock()

# Recovery pack limits (see PackedStream.make_recovery_pack).
RECOVERY_MEDIA_COUNT = 3
MAX_RECOVERY_GROUPS = 256
MAX_RECOVERY_GROUP_REFS = 2
MAX_RECOVERY_LOGICAL_REFS = 512
MAX_RECOVERY_BODIES = 256
MAX_RECOVERY_ORIGINAL_BYTES = 32 * 1024 * 1024
RECOVERY_SEAL_LIMIT = 256
RECOVERY_MEDIA_OVERHEAD = 24 * 1024
_RECOVERY_MAGIC = b'RP3REC01'
_RECOVERY_SEAL_PREFIX = 'RP3-'
_RECOVERY_CHUNK = 64 * 1024

# Trusted seal / position-bound per-page forensics / offline delivery.
#
# The sealer and the offline receiver share a 32-byte key out of band; the
# server that stores the witness and serves pages never sees it.  The seal is
# a fixed-size keyed credential (well under 256 bytes) carrying the view
# geometry and the root of a position-bound Merkle tree of page commitments.
# The witness file (at most 1 MiB) carries the ordered commitment records and
# the tree nodes needed to issue one <=1024-byte proof per requested page with
# only a few fixed-size seeks/reads (well under the 16 KiB read budget).
SEAL_KEY_LEN = 32
MAX_SEAL_PAGES = 8_192
MAX_SEAL_LOGICAL_BYTES = 128 * 1024 * 1024
SEAL_CREDENTIAL_LIMIT = 256
WITNESS_FILE_LIMIT = 1024 * 1024
PROOF_LIMIT = 1_024
WITNESS_READ_BUDGET = 16 * 1024
RECEIVE_PACKET_OVERHEAD = 16

_SEAL_MAGIC = b'PSSEAL01'          # 8 bytes
_SEAL_VERSION = 1
_SEAL_BODY_STRUCT = struct.Struct('>8sBB16sIQI32s')  # 74 bytes
_SEAL_MAC_LEN = 32
_SEAL_CREDENTIAL_LEN = _SEAL_BODY_STRUCT.size + _SEAL_MAC_LEN  # 106
_SEAL_MAC_DOMAIN = b'packed-stream-seal-v1'

_WITNESS_MAGIC = b'PSWIT001'       # 8 bytes
_WITNESS_VERSION = 1
_WITNESS_HEADER_STRUCT = _SEAL_BODY_STRUCT  # identical fixed header body
_WITNESS_HEADER_SIZE = 96         # fixed header region (reserved tail)
_WITNESS_RECORD_STRUCT = struct.Struct('>II32s')  # page, length, digest = 40
_WITNESS_RECORD_SIZE = _WITNESS_RECORD_STRUCT.size
_WITNESS_NODE_SIZE = 32

_PROOF_MAGIC = b'PSPRF001'        # 8 bytes
_PROOF_VERSION = 1
_PROOF_HEADER_STRUCT = struct.Struct('>8sBB16sII32sB')  # 67 bytes
_SEAL_LEAF_DOMAIN = b'PSLEAF01'
_SEAL_PAD_LEAF = hashlib.sha256(b'packed-stream-seal-padding-v1').digest()


class CorruptBlock(OSError):
    """A required block body is missing or fails its length/checksum check."""


class RecoveryUnavailable(Exception):
    """No valid reconstruction is possible; ``reason`` names the cause."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(f'recovery unavailable: {reason}')


class RecoveryMismatch(Exception):
    """The archive's content identity no longer matches the recovery pack."""


class CapacityExceeded(Exception):
    """The final versions need more distinct block bodies than ``max_bodies``."""

    def __init__(self, limit, needed):
        self.limit = limit
        self.needed = needed
        super().__init__(
            f'block body capacity exceeded: {needed} distinct bodies required, '
            f'limit is {limit}')


class CutoverLimit(Exception):
    """Cutover needs more catch-up bytes than ``max_catchup_bytes`` allows."""

    def __init__(self, needed, limit):
        self.needed = needed
        self.limit = limit
        super().__init__(
            f'cutover needs {needed} bytes of catch-up, limit is {limit}')


class CompactionLimit(Exception):
    """The compacted archive cannot fit inside ``max_file_bytes``."""

    def __init__(self, size, limit):
        self.size = size
        self.limit = limit
        super().__init__(
            f'compacted archive needs {size} bytes, limit is {limit}')


class ReadOnlyArchive(Exception):
    """The archive already surrendered write access to a relocated copy."""


class WitnessMismatch(Exception):
    """A healthy page does not match the position committed in the witness.

    Raised by :meth:`PackedStream.prove_page` when the archive view's geometry
    or the requested page's ``(length, SHA-256)`` commitment differs from the
    witness record at that position, or when the witness lacks a valid
    structure from which the page's proof can be issued.  It is distinct from
    :class:`CorruptBlock`, which reports a genuinely damaged/missing requested
    body or commitment.
    """


class VerifiedReceiveError(Exception):
    """Offline verified delivery rejected the packet stream.

    ``reason`` is one of ``bad_packet`` (over the packet cap, not a
    ``(page, data, proof)`` triple, or a field of the wrong type),
    ``out_of_range`` (a page number outside the requested interval),
    ``bad_proof`` (a packet is not bound to this seal's position, including
    wrong byte length, overlong/invalid proof or authentication failure) or
    ``missing_pages`` (the input ended without every requested page).
    """

    def __init__(self, reason, detail=None):
        self.reason = reason
        self.detail = detail
        message = f'verified receive rejected: {reason}'
        if detail:
            message = f'{message} ({detail})'
        super().__init__(message)


class PackedStream:
    def __init__(self, path, block_size=65536):
        if type(block_size) is not int or not 1 <= block_size <= MAX_BLOCK:
            raise ValueError('invalid block size')
        self.path = path
        self.block_size = block_size
        # Opening (and idempotently upgrading the schema of) a read-only
        # archive stays allowed: the handover flag only rejects the streaming
        # write entry points, not ordinary reads or reopens.
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")
            }
            self._create_tables(db)
            meta_columns = {
                row[1] for row in db.execute('PRAGMA table_info(meta)')}
            for column, definition in (
                    ('readonly', 'INTEGER NOT NULL DEFAULT 0'),
                    ('relocate_in_progress', 'INTEGER NOT NULL DEFAULT 0')):
                if column not in meta_columns:
                    db.execute(
                        f'ALTER TABLE meta ADD COLUMN {column} {definition}')
            if 'meta' in tables:
                row = db.execute(
                    'SELECT block_size FROM meta WHERE id=1').fetchone()
                if row is None or row[0] != block_size:
                    raise ValueError('block size differs from existing archive')
                if db.execute(
                        'SELECT COUNT(*) FROM versions WHERE is_current=1'
                ).fetchone()[0] == 0:
                    db.execute(
                        'INSERT INTO versions(name, size, is_current) '
                        'VALUES (NULL, 0, 1)')
            elif 'blocks' in tables and 'layout' in tables:
                self._migrate_legacy(db, block_size)
            else:
                db.execute(
                    'INSERT INTO meta(id, block_size, schema_version) '
                    'VALUES (1, ?, 2)', (block_size,))
                db.execute(
                    'INSERT INTO versions(name, size, is_current) '
                    'VALUES (NULL, 0, 1)')

    @staticmethod
    def _create_tables(db):
        db.execute('CREATE TABLE IF NOT EXISTS meta ('
                   'id INTEGER PRIMARY KEY CHECK (id=1), '
                   'block_size INTEGER NOT NULL, '
                   'schema_version INTEGER NOT NULL, '
                   'readonly INTEGER NOT NULL DEFAULT 0, '
                   'relocate_in_progress INTEGER NOT NULL DEFAULT 0)')
        db.execute('CREATE TABLE IF NOT EXISTS bodies ('
                   'digest BLOB PRIMARY KEY, '
                   'length INTEGER NOT NULL, '
                   'packed BLOB NOT NULL)')
        # The compacted (schema v3) physical layer.  Every payload unit is a
        # real, independently damageable piece of persisted payload data:
        # one BLOB row that one or more logical bodies depend on.
        db.execute('CREATE TABLE IF NOT EXISTS payload_units ('
                   'unit_id TEXT PRIMARY KEY, '
                   'payload BLOB NOT NULL)')
        # How one logical identity is reconstructed.  kind=0: plain zlib of the
        # whole block (one unit).  kind=1: ``base XOR delta`` reconstructs the
        # plaintext, where the base body is another committed identity and the
        # delta blob is stored as its own unit.
        db.execute('CREATE TABLE IF NOT EXISTS body_codings ('
                   'digest BLOB NOT NULL, '
                   'length INTEGER NOT NULL, '
                   'kind INTEGER NOT NULL, '
                   'base_digest BLOB, '
                   'base_length INTEGER, '
                   'PRIMARY KEY (digest, length))')
        db.execute('CREATE TABLE IF NOT EXISTS body_units ('
                   'digest BLOB NOT NULL, '
                   'length INTEGER NOT NULL, '
                   'unit_id TEXT NOT NULL, '
                   'PRIMARY KEY (digest, length, unit_id))')
        db.execute('CREATE INDEX IF NOT EXISTS body_units_unit '
                   'ON body_units(unit_id)')
        db.execute('CREATE TABLE IF NOT EXISTS versions ('
                   'id INTEGER PRIMARY KEY, '
                   'name TEXT, '
                   'size INTEGER NOT NULL, '
                   'is_current INTEGER NOT NULL DEFAULT 0)')
        db.execute('CREATE UNIQUE INDEX IF NOT EXISTS versions_name_unique '
                   'ON versions(name) WHERE name IS NOT NULL')
        db.execute('CREATE UNIQUE INDEX IF NOT EXISTS versions_current_unique '
                   'ON versions(is_current) WHERE is_current=1')
        db.execute('CREATE TABLE IF NOT EXISTS version_blocks ('
                   'version_id INTEGER NOT NULL, '
                   'number INTEGER NOT NULL, '
                   'length INTEGER NOT NULL, '
                   'digest BLOB NOT NULL, '
                   'PRIMARY KEY (version_id, number))')
        db.execute('CREATE INDEX IF NOT EXISTS version_blocks_digest '
                   'ON version_blocks(length, digest)')

    def _migrate_legacy(self, db, block_size):
        """Upgrade the original layout/blocks schema in place."""
        row = db.execute(
            'SELECT block_size, size FROM layout WHERE id=1').fetchone()
        if row is None:
            raise ValueError('invalid legacy archive layout')
        old_block_size, old_size = row
        if old_block_size != block_size:
            raise ValueError('block size differs from existing archive')
        db.execute('INSERT INTO meta(id, block_size, schema_version) '
                   'VALUES (1, ?, 2)', (old_block_size,))
        version_id = db.execute(
            'INSERT INTO versions(name, size, is_current) '
            'VALUES (NULL, ?, 1)', (old_size,)).lastrowid
        for number, digest, packed in db.execute(
                'SELECT number, digest, packed FROM blocks ORDER BY number'):
            expected = min(old_block_size, old_size - number * old_block_size)
            if expected < 0:
                expected = 0
            db.execute(
                'INSERT OR IGNORE INTO bodies(digest, length, packed) '
                'VALUES (?, ?, ?)', (digest, expected, packed))
            db.execute(
                'INSERT INTO version_blocks(version_id, number, length, '
                'digest) VALUES (?, ?, ?, ?)',
                (version_id, number, expected, digest))
        db.execute('DROP TABLE blocks')
        db.execute('DROP TABLE layout')

    @contextmanager
    def _db(self, *, write=False):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            if write:
                try:
                    readonly = db.execute(
                        'SELECT readonly FROM meta WHERE id=1').fetchone()
                except sqlite3.OperationalError:
                    readonly = None
                if readonly and readonly[0]:
                    raise ReadOnlyArchive(
                        'this archive already handed write access to a '
                        'relocated copy')
            yield db

    def _is_readonly(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            try:
                row = db.execute(
                    'SELECT readonly FROM meta WHERE id=1').fetchone()
            except sqlite3.OperationalError:
                return False
            return bool(row and row[0])

    @staticmethod
    def _check_name(name):
        if type(name) is not str or NAME_RE.fullmatch(name) is None:
            raise ValueError(
                'view name must be 1-64 ASCII letters, digits, dot, '
                'underscore or hyphen')

    @staticmethod
    def _resolve_view(db, view):
        """Return ``(version_id, size)`` for None (current) or a held name."""
        if view is None:
            row = db.execute(
                'SELECT id, size FROM versions WHERE is_current=1').fetchone()
            if row is None:
                raise CorruptBlock('current version is missing')
            return row
        PackedStream._check_name(view)
        row = db.execute(
            'SELECT id, size FROM versions WHERE name=?', (view,)).fetchone()
        if row is None:
            raise KeyError(view)
        return row

    # ------------------------------------------------------------------
    # Fixed read views
    # ------------------------------------------------------------------
    def hold(self, name):
        """Pin the current version under ``name`` (persisted across opens)."""
        self._check_name(name)
        with self._db(write=True) as db:
            current = db.execute(
                'SELECT id, size FROM versions WHERE is_current=1').fetchone()
            if current is None:
                raise CorruptBlock('current version is missing')
            held = db.execute(
                'SELECT COUNT(*) FROM versions WHERE name IS NOT NULL'
            ).fetchone()[0]
            if held >= MAX_HOLDS:
                raise ValueError(f'at most {MAX_HOLDS} held views are allowed')
            if db.execute('SELECT 1 FROM versions WHERE name=?',
                         (name,)).fetchone() is not None:
                raise ValueError(f'view {name!r} is already held')
            version_id = db.execute(
                'INSERT INTO versions(name, size, is_current) '
                'VALUES (?, ?, 0)', (name, current[1])).lastrowid
            db.execute(
                'INSERT INTO version_blocks(version_id, number, length, '
                'digest) SELECT ?, number, length, digest '
                'FROM version_blocks WHERE version_id=?',
                (version_id, current[0]))

    def release(self, name):
        """Release a held view; its snapshot and block references are dropped."""
        self._check_name(name)
        with self._db(write=True) as db:
            row = db.execute(
                'SELECT id FROM versions WHERE name=?', (name,)).fetchone()
            if row is None:
                raise KeyError(name)
            db.execute('DELETE FROM version_blocks WHERE version_id=?',
                       (row[0],))
            db.execute('DELETE FROM versions WHERE id=?', (row[0],))

    # ------------------------------------------------------------------
    # Full replacement (original entry point; atomic on source failure)
    # ------------------------------------------------------------------
    def replace(self, source):
        """Replace the stream using a buffered binary input with read(size)."""
        total = 0
        number = 0
        with self._db(write=True) as db:
            current = db.execute(
                'SELECT id FROM versions WHERE is_current=1').fetchone()
            if current is None:
                raise CorruptBlock('current version is missing')
            version_id = current[0]
            db.execute('DELETE FROM version_blocks WHERE version_id=?',
                       (version_id,))
            while True:
                data = bytearray()
                while len(data) < self.block_size:
                    needed = self.block_size - len(data)
                    part = source.read(needed)
                    if not isinstance(part, bytes) or len(part) > needed:
                        raise ValueError(
                            'expected binary source respecting read size')
                    if not part:
                        break
                    data.extend(part)
                if not data:
                    break
                data = bytes(data)
                if self._is_v3(db):
                    length, digest, _unit = self._write_plain_body(db, data)
                else:
                    digest = hashlib.sha256(data).digest()
                    length = len(data)
                    db.execute(
                        'INSERT INTO bodies(digest, length, packed) '
                        'VALUES (?, ?, ?) ON CONFLICT(digest) DO UPDATE SET '
                        'length=excluded.length, packed=excluded.packed',
                        (digest, length, zlib.compress(data)))
                db.execute(
                    'INSERT INTO version_blocks(version_id, number, length, '
                    'digest) VALUES (?, ?, ?, ?)',
                    (version_id, number, length, digest))
                total += len(data)
                number += 1
                if len(data) < self.block_size:
                    break
            db.execute('UPDATE versions SET size=? WHERE id=?',
                       (total, version_id))
        return total

    # ------------------------------------------------------------------
    # Verified block decoding (two physical representations)
    # ------------------------------------------------------------------
    # Schema v2: one self-contained zlib body per identity in ``bodies``.
    # Schema v3 (compacted): shared payload units plus per-identity codings in
    # ``payload_units``/``body_codings``/``body_units``; distinct logical
    # identities may share physical bytes and one block may need a few units.
    @staticmethod
    def _is_v3(db):
        row = db.execute(
            'SELECT schema_version FROM meta WHERE id=1').fetchone()
        return row is not None and row[0] >= SCHEMA_VERSION_COMPACT

    @staticmethod
    def _inflate_verify(packed, digest, expected, number):
        """Inflate one zlib blob and verify exact length and SHA-256."""
        if not isinstance(packed, bytes):
            raise CorruptBlock(f'invalid block {number}')
        inflater = zlib.decompressobj()
        try:
            data = inflater.decompress(packed, expected + 1)
        except zlib.error as error:
            raise CorruptBlock(f'invalid block {number}') from error
        if (len(data) != expected or not inflater.eof or inflater.unused_data
                or not isinstance(digest, bytes)
                or hashlib.sha256(data).digest() != digest):
            raise CorruptBlock(f'invalid block {number}')
        return data

    @classmethod
    def _unpack(cls, number, row, expected):
        """Verify a legacy ``bodies`` row (digest, packed) for ``expected``."""
        if row is None:
            raise CorruptBlock(f'missing block {number}')
        digest, packed = row
        return cls._inflate_verify(packed, digest, expected, number)

    def _load_block(self, db, number, commitment):
        """Return the verified plaintext of one committed block identity.

        Works for both the legacy per-block zlib layout and the compacted
        shared-payload layout, verifying every physical unit the block really
        needs.  Only this block's dependencies are touched.
        """
        expected, digest = commitment
        if self._is_v3(db):
            return self._load_coded_block(db, number, digest, expected)
        row = db.execute('SELECT packed FROM bodies WHERE digest=?',
                         (digest,)).fetchone()
        return self._unpack(number, (digest, row[0]) if row else None,
                            expected)

    def _fetch_payloads(self, db, unit_ids, number):
        """Fetch payload unit blobs by id; any missing unit is corruption."""
        payloads = {}
        for unit_id in unit_ids:
            row = db.execute(
                'SELECT payload FROM payload_units WHERE unit_id=?',
                (unit_id,)).fetchone()
            if row is None:
                raise CorruptBlock(
                    f'missing payload unit {unit_id} for block {number}')
            if not isinstance(row[0], bytes):
                raise CorruptBlock(f'invalid payload unit {unit_id}')
            payloads[unit_id] = row[0]
        return payloads

    def _load_coded_block(self, db, number, digest, expected, depth=0):
        """Decode one compacted identity, recursively resolving its base."""
        if depth > MAX_PAYLOAD_UNITS_PER_BLOCK:
            raise CorruptBlock(f'coding chain too deep for block {number}')
        coding = db.execute(
            'SELECT kind, base_digest, base_length FROM body_codings '
            'WHERE digest=? AND length=?', (digest, expected)).fetchone()
        if coding is None:
            raise CorruptBlock(f'missing block {number}')
        kind, base_digest, base_length = coding
        unit_rows = db.execute(
            'SELECT unit_id FROM body_units WHERE digest=? AND length=?',
            (digest, expected)).fetchall()
        if not unit_rows:
            raise CorruptBlock(f'missing block {number}')
        unit_ids = [row[0] for row in unit_rows]
        payloads = self._fetch_payloads(db, unit_ids, number)
        if kind == 0:
            # A solo coding owns exactly one zlib unit.
            if len(unit_ids) != 1:
                raise CorruptBlock(f'invalid block {number}')
            return self._inflate_verify(
                payloads[unit_ids[0]], digest, expected, number)
        if kind == 1:
            if (len(unit_ids) != 1 or not isinstance(base_digest, bytes)
                    or not isinstance(base_length, int)
                    or base_length != expected):
                raise CorruptBlock(f'invalid block {number}')
            base = self._load_coded_block(
                db, number, base_digest, base_length, depth + 1)
            delta_packed = payloads[unit_ids[0]]
            inflater = zlib.decompressobj()
            try:
                delta = inflater.decompress(delta_packed, expected + 1)
            except zlib.error as error:
                raise CorruptBlock(f'invalid block {number}') from error
            if (len(delta) != expected or not inflater.eof
                    or inflater.unused_data):
                raise CorruptBlock(f'invalid block {number}')
            data = bytes(a ^ b for a, b in zip(base, delta))
            if hashlib.sha256(data).digest() != digest:
                raise CorruptBlock(f'invalid block {number}')
            return data
        raise CorruptBlock(f'invalid block {number}')

    def _next_unit_id(self, db):
        """Mint a unique ASCII payload-unit id inside this database."""
        count = db.execute(
            'SELECT COUNT(*) FROM payload_units').fetchone()[0]
        return f'u{count + 1:08d}'

    def _write_plain_body(self, db, data):
        """Persist verified plaintext as a solo compacted identity.

        Returns ``(length, digest, unit_id)``.  An existing healthy or damaged
        identity keeps its primary key; the caller decides (e.g. in repair)
        whether a fresh solo coding must replace it, so here a present identity
        is left untouched and one of its units is returned.
        """
        digest = hashlib.sha256(data).digest()
        length = len(data)
        existing = db.execute(
            'SELECT unit_id FROM body_units WHERE digest=? AND length=? '
            'LIMIT 1', (digest, length)).fetchone()
        if existing is not None:
            return length, digest, existing[0]
        unit_id = self._next_unit_id(db)
        db.execute(
            'INSERT INTO payload_units(unit_id, payload) VALUES (?, ?)',
            (unit_id, zlib.compress(data)))
        db.execute(
            'INSERT INTO body_codings(digest, length, kind, base_digest, '
            'base_length) VALUES (?, ?, 0, NULL, NULL)', (digest, length))
        db.execute(
            'INSERT INTO body_units(digest, length, unit_id) VALUES (?, ?, ?)',
            (digest, length, unit_id))
        return length, digest, unit_id

    # ------------------------------------------------------------------
    # Random read against the current version or a fixed view
    # ------------------------------------------------------------------
    def read(self, offset, length, *, view=None):
        if type(offset) is not int or type(length) is not int or min(
                offset, length) < 0:
            raise ValueError('expected nonnegative byte range')
        with self._db() as db:
            version_id, size = self._resolve_view(db, view)
            if offset > size or length > size - offset:
                raise ValueError('range exceeds the logical stream')
            if length == 0:
                return b''
            first, skip = divmod(offset, self.block_size)
            last = (offset + length - 1) // self.block_size
            result = bytearray()
            for number in range(first, last + 1):
                commitment = db.execute(
                    'SELECT length, digest FROM version_blocks '
                    'WHERE version_id=? AND number=?',
                    (version_id, number)).fetchone()
                if commitment is None:
                    raise CorruptBlock(f'missing block {number}')
                data = self._load_block(db, number, commitment)
                start = skip if number == first else 0
                result.extend(data[start:start + length - len(result)])
            return bytes(result)

    # ------------------------------------------------------------------
    # Patch publish
    # ------------------------------------------------------------------
    def publish(self, size, edits, *, max_bodies):
        """Publish ``size`` bytes assembled from inherited bytes and edits.

        ``edits`` is consumed exactly once as a forward-only iterable of
        ``(offset, bytes)``.  Fragment bytes are staged in a temporary table
        while the source is iterated; the final block pass and version switch
        are atomic.  Raises ``CapacityExceeded`` when the final union of the
        new current version and every held view needs more than
        ``max_bodies`` distinct block bodies.
        """
        if type(size) is not int or size < 0:
            raise ValueError('size must be a nonnegative integer')
        if type(max_bodies) is not int or max_bodies <= 0:
            raise ValueError('max_bodies must be a positive integer')
        if self._is_readonly():
            raise ReadOnlyArchive(
                'this archive already handed write access to a relocated copy')
        block_count = (size + self.block_size - 1) // self.block_size
        if block_count > MAX_PUBLISH_BLOCKS:
            raise ValueError(
                f'publish supports at most {MAX_PUBLISH_BLOCKS} logical blocks')
        try:
            edit_iter = iter(edits)
        except TypeError as exc:
            raise ValueError(
                'edits must be an iterable of (offset, bytes) pairs') from exc

        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            conn.execute(
                'CREATE TEMP TABLE _edit_stage ('
                'seq INTEGER PRIMARY KEY, off INTEGER NOT NULL, '
                'data BLOB NOT NULL)')
            conn.execute(
                'CREATE INDEX _edit_stage_off ON _edit_stage(off)')

            # Stage all fragments in one transaction.  The table lives in the
            # private temp database, so an open staging transaction while the
            # source is paused holds no lock on the main archive database;
            # other processes may read views and commit repairs meanwhile.
            conn.execute('BEGIN')
            item_count = 0
            last_offset = -1
            previous_end = 0
            seq = 0
            for item in edit_iter:
                try:
                    offset, fragment = item
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        'each edit must be a (offset, bytes) pair') from exc
                if type(offset) is not int or offset < 0:
                    raise ValueError('edit offset must be a nonnegative integer')
                if not isinstance(fragment, bytes):
                    raise ValueError('edit fragment must be bytes')
                frag_len = len(fragment)
                if frag_len > self.block_size:
                    raise ValueError('edit fragment exceeds one block length')
                end = offset + frag_len
                if end > size:
                    raise ValueError('edit interval falls outside the new length')
                if offset <= last_offset:
                    raise ValueError('edit offsets must be strictly increasing')
                if offset < previous_end:
                    raise ValueError('edit intervals must not overlap')
                item_count += 1
                if item_count > MAX_EDIT_ITEMS:
                    raise ValueError(
                        f'at most {MAX_EDIT_ITEMS} edit items are allowed')
                last_offset = offset
                previous_end = end
                conn.execute(
                    'INSERT INTO _edit_stage(seq, off, data) VALUES (?, ?, ?)',
                    (seq, offset, fragment))
                seq += 1
            conn.execute('COMMIT')

            # The source is exhausted (or raised, in which case we never get
            # here).  From now on one transaction performs assembly, quota
            # accounting and the atomic version switch.
            conn.execute('BEGIN IMMEDIATE')
            try:
                if conn.execute(
                        'SELECT readonly FROM meta WHERE id=1').fetchone()[0]:
                    raise ReadOnlyArchive(
                        'this archive already handed write access to a '
                        'relocated copy')
                current = conn.execute(
                    'SELECT id, size FROM versions WHERE is_current=1'
                ).fetchone()
                if current is None:
                    raise CorruptBlock('current version is missing')
                old_version_id, old_size = current
                conn.execute(
                    'UPDATE versions SET is_current=0 WHERE id=?',
                    (old_version_id,))

                new_blocks = []
                for number in range(block_count):
                    lo = number * self.block_size
                    hi = min(size, lo + self.block_size)
                    block_len = hi - lo
                    staged = conn.execute(
                        'SELECT off, data FROM _edit_stage '
                        'WHERE off < ? AND off + length(data) > ? ORDER BY off',
                        (hi, lo)).fetchall()

                    old_commitment = conn.execute(
                        'SELECT length, digest FROM version_blocks '
                        'WHERE version_id=? AND number=?',
                        (old_version_id, number)).fetchone()

                    if not staged:
                        # A wholly untouched block keeps its reference when
                        # its committed length is unchanged: no scan or
                        # decompression of inherited blocks is needed.
                        if (old_commitment is not None
                                and old_commitment[0] == block_len):
                            new_blocks.append(
                                (number, block_len, old_commitment[1]))
                            continue
                        if number * self.block_size >= old_size:
                            raise ValueError(
                                'expansion leaves bytes without edit coverage')
                        if old_commitment is None:
                            raise CorruptBlock(f'missing block {number}')
                        old_len, old_digest = old_commitment
                        if block_len > old_len:
                            raise ValueError(
                                'expansion leaves bytes without edit coverage')
                        old_data = self._load_block(
                            conn, number, (old_len, old_digest))
                        block_data = old_data[:block_len]
                    else:
                        buffer = bytearray(block_len)
                        # Clipped coverage intervals in block coordinates.
                        # Edit intervals are globally ordered and disjoint, so
                        # the clipped intervals are too; apply the fragment
                        # bytes with C-level slice copies.
                        covered_runs = []
                        for offset, fragment in staged:
                            frag_end = offset + len(fragment)
                            copy_start = max(lo, offset)
                            copy_end = min(hi, frag_end)
                            dst_start = copy_start - lo
                            dst_end = copy_end - lo
                            src_start = copy_start - offset
                            buffer[dst_start:dst_end] = fragment[
                                src_start:src_start + (dst_end - dst_start)]
                            covered_runs.append((dst_start, dst_end))

                        # Derive the uncovered runs from the coverage intervals
                        # instead of scanning every byte in Python.
                        uncovered = []
                        cursor = 0
                        for run_start, run_end in covered_runs:
                            if run_start > cursor:
                                uncovered.append((cursor, run_start))
                            if run_end > cursor:
                                cursor = run_end
                        if cursor < block_len:
                            uncovered.append((cursor, block_len))

                        old_data = None
                        for run_start, run_end in uncovered:
                            abs_start = lo + run_start
                            abs_end = lo + run_end
                            if abs_end > old_size:
                                raise ValueError(
                                    'bytes beyond the old length must be '
                                    'provided by edit fragments')
                            if old_data is None:
                                if old_commitment is None:
                                    raise CorruptBlock(
                                        f'missing block {number}')
                                old_len, old_digest = old_commitment
                                old_data = self._load_block(
                                    conn, number, (old_len, old_digest))
                            src_lo = abs_start - number * self.block_size
                            src_hi = abs_end - number * self.block_size
                            buffer[run_start:run_end] = old_data[src_lo:src_hi]
                        block_data = bytes(buffer)

                    if self._is_v3(conn):
                        block_len, digest, _unit = self._write_plain_body(
                            conn, block_data)
                    else:
                        digest = hashlib.sha256(block_data).digest()
                        conn.execute(
                            'INSERT INTO bodies(digest, length, packed) '
                            'VALUES (?, ?, ?) ON CONFLICT(digest) DO UPDATE SET '
                            'length=excluded.length, packed=excluded.packed',
                            (digest, block_len, zlib.compress(block_data)))
                    new_blocks.append((number, block_len, digest))

                final_ids = {
                    (block_len, digest)
                    for _number, block_len, digest in new_blocks
                }
                final_ids.update(
                    (length, digest) for length, digest in conn.execute(
                        'SELECT vb.length, vb.digest FROM version_blocks vb '
                        'JOIN versions v ON v.id = vb.version_id '
                        'WHERE v.name IS NOT NULL'))
                if len(final_ids) > max_bodies:
                    raise CapacityExceeded(max_bodies, len(final_ids))

                new_version_id = conn.execute(
                    'INSERT INTO versions(name, size, is_current) '
                    'VALUES (NULL, ?, 1)', (size,)).lastrowid
                conn.executemany(
                    'INSERT INTO version_blocks(version_id, number, length, '
                    'digest) VALUES (?, ?, ?, ?)',
                    [(new_version_id, number, length, digest)
                     for number, length, digest in new_blocks])
                conn.execute('DELETE FROM version_blocks WHERE version_id=?',
                             (old_version_id,))
                conn.execute('DELETE FROM versions WHERE id=?',
                             (old_version_id,))
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        finally:
            conn.close()
        return size

    # ------------------------------------------------------------------
    # Point repair of one committed block
    # ------------------------------------------------------------------
    def repair(self, view, block, data):
        """Validate ``data`` against a view's committed block and store it.

        Returns ``False`` when the stored body was already healthy and the
        candidate matches; ``True`` when a corrupt or missing body was
        replaced.  All references to the same content share the repaired body.
        """
        if type(block) is not int or type(block) is bool or block < 0:
            raise ValueError('block number must be a nonnegative integer')
        if not isinstance(data, bytes):
            raise ValueError('block data must be complete uncompressed bytes')
        with self._db(write=True) as db:
            version_id, size = self._resolve_view(db, view)
            block_count = (size + self.block_size - 1) // self.block_size
            if block >= block_count:
                raise ValueError('block number is outside the view length')
            expected = min(self.block_size,
                           size - block * self.block_size)
            if len(data) != expected:
                raise ValueError(
                    f'candidate length {len(data)} does not match committed '
                    f'block length {expected}')
            digest = hashlib.sha256(data).digest()
            commitment = db.execute(
                'SELECT digest FROM version_blocks WHERE version_id=? '
                'AND number=?', (version_id, block)).fetchone()
            if commitment is None or commitment[0] != digest:
                raise ValueError(
                    'candidate does not match the committed block checksum')
            compacted = self._is_v3(db)
            healthy = False
            try:
                if compacted:
                    self._load_coded_block(db, block, digest, expected)
                else:
                    row = db.execute(
                        'SELECT packed FROM bodies WHERE digest=?',
                        (digest,)).fetchone()
                    self._unpack(
                        block, (digest, row[0]) if row else None, expected)
                healthy = True
            except CorruptBlock:
                healthy = False
            if healthy:
                return False
            if compacted:
                # Re-store this identity as a fresh self-contained solo unit.
                # This works even when every other physical unit it used to
                # share is gone: the candidate was validated against the
                # original commitment, so no unverified content is trusted.
                # Other identities' codings are never rewritten here.
                db.execute(
                    'DELETE FROM body_units WHERE digest=? AND length=?',
                    (digest, expected))
                db.execute(
                    'DELETE FROM body_codings WHERE digest=? AND length=?',
                    (digest, expected))
                self._write_plain_body(db, data)
            else:
                db.execute(
                    'INSERT INTO bodies(digest, length, packed) '
                    'VALUES (?, ?, ?) ON CONFLICT(digest) DO UPDATE SET '
                    'length=excluded.length, packed=excluded.packed',
                    (digest, expected, zlib.compress(data)))
            return True

    # ------------------------------------------------------------------
    # Trusted sealing and keyless per-page forensics
    # ------------------------------------------------------------------
    @staticmethod
    def _check_seal_key(key):
        if type(key) is not bytes or len(key) != SEAL_KEY_LEN:
            raise ValueError(
                f'seal key must be exactly {SEAL_KEY_LEN} bytes')

    @staticmethod
    def _check_witness_path(witness_path):
        if isinstance(witness_path, (bytes, bytearray)):
            raise ValueError('witness_path must be a str or path-like')
        try:
            path = os.fspath(witness_path)
        except TypeError as exc:
            raise ValueError('witness_path must be a file path') from exc
        if type(path) is not str or not path:
            raise ValueError('witness_path must be a non-empty path string')
        parent = os.path.dirname(path) or '.'
        if not os.path.isdir(parent):
            raise ValueError(
                f'witness parent directory does not exist: {parent}')
        if os.path.lexists(path):
            raise ValueError(f'witness path already exists: {path}')
        return path

    def seal_view(self, view, witness_path, *, key):
        """Seal a consistent snapshot of ``view`` and write its witness file.

        ``view=None`` seals the current version visible at call start; any
        other value follows the ordinary held-view resolution rules
        (malformed names raise ``ValueError``, unknown valid names raise
        ``KeyError``).  The whole selected view is checked: block size,
        logical length, the ordered per-page commitments and every page's
        real body through the standard full-block verifier.  The returned
        non-empty ``bytes`` seal (at most 256 bytes) is the keyed credential
        handed to the offline receiver; the witness file (at most 1 MiB,
        never containing archive bytes) is left with the serving side.  A
        fresh random seal identity is minted on every call, so two sealings
        of identical content can never be mixed.

        Scale: at most 8,192 pages and 128 MiB of logical bytes, empty views
        included.  Any corrupt/missing page, missing commitment or commitment
        geometry mismatch raises :class:`CorruptBlock` and leaves no witness
        file.  The archive is never modified.
        """
        self._check_seal_key(key)
        path = self._check_witness_path(witness_path)
        tmp_path = (f'{path}.seal-tmp-{os.getpid()}-'
                    f'{os.urandom(8).hex()}')
        try:
            with self._db() as db:
                version_id, size = self._resolve_view(db, view)
                if type(size) is not int or isinstance(size, bool) or size < 0:
                    raise CorruptBlock('invalid view logical length')
                if size > MAX_SEAL_LOGICAL_BYTES:
                    raise ValueError(
                        f'sealed view exceeds {MAX_SEAL_LOGICAL_BYTES} '
                        'logical bytes')
                page_count = (size + self.block_size - 1) // self.block_size
                if page_count > MAX_SEAL_PAGES:
                    raise ValueError(
                        f'sealed view supports at most {MAX_SEAL_PAGES} pages')

                rows = db.execute(
                    'SELECT number, length, digest FROM version_blocks '
                    'WHERE version_id=? ORDER BY number',
                    (version_id,)).fetchall()
                by_number = {row[0]: (row[1], row[2]) for row in rows}
                commitments = []
                for number in range(page_count):
                    record = by_number.get(number)
                    if record is None:
                        raise CorruptBlock(
                            f'missing commitment for sealed page {number}')
                    length, digest = record
                    expected_len = min(
                        self.block_size, size - number * self.block_size)
                    if (type(length) is not int
                            or isinstance(length, bool)
                            or length != expected_len):
                        raise CorruptBlock(
                            f'page {number} commitment length {length} does '
                            f'not match geometry length {expected_len}')
                    if not isinstance(digest, bytes) or len(digest) != 32:
                        raise CorruptBlock(
                            f'page {number} has an invalid commitment digest')
                    commitments.append((number, length, digest))

                seal_id = os.urandom(16)
                # Verify every real page body (and, for compacted archives,
                # every physical unit its decoding depends on).  Only one
                # block is decoded at a time; the stream is never buffered.
                for number, length, digest in commitments:
                    self._load_block(db, number, (length, digest))

                root, tree_blob = _build_seal_tree(seal_id, commitments)

            # Build the keyed credential before touching the witness path, so
            # every failure leaves no witness file at all.
            body = _SEAL_BODY_STRUCT.pack(
                _SEAL_MAGIC, _SEAL_VERSION, 0, seal_id,
                self.block_size, size, page_count, root)
            mac = hmac.new(
                key, _SEAL_MAC_DOMAIN + body, hashlib.sha256).digest()
            seal = body + mac
            if not seal or len(seal) > SEAL_CREDENTIAL_LIMIT:
                raise ValueError('seal credential exceeds the 256-byte limit')

            header = _WITNESS_HEADER_STRUCT.pack(
                _WITNESS_MAGIC, _WITNESS_VERSION, 0, seal_id,
                self.block_size, size, page_count, root)
            header += b'\x00' * (_WITNESS_HEADER_SIZE - len(header))
            record_blob = b''.join(
                _WITNESS_RECORD_STRUCT.pack(number, length, digest)
                for number, length, digest in commitments)
            witness_size = (
                _WITNESS_HEADER_SIZE + len(record_blob) + len(tree_blob))
            if witness_size > WITNESS_FILE_LIMIT:
                raise ValueError(
                    f'witness file would be {witness_size} bytes, exceeding '
                    f'the {WITNESS_FILE_LIMIT}-byte limit')

            # Materialize via a private temp file in the same directory and
            # atomically publish it only after every verification succeeded;
            # the contracted final path did not exist on entry.
            with open(tmp_path, 'wb') as handle:
                handle.write(header)
                handle.write(record_blob)
                handle.write(tree_blob)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
            return seal
        except BaseException:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            raise

    def prove_page(self, view, page, witness):
        """Serve one verified page proof for a seal's witness.

        The server holds the witness and has no key.  The archive's ordinary
        view resolution selects the version (``None`` = current); the request
        page's real body and its physical dependencies are verified through
        the standard loader, and the archive position is compared with the
        commitment the witness records for that position (including block
        size and view logical length, so a later version still serves a
        sealed page whenever that geometry and commitment match).

        Returns ``(page, data, proof)`` where ``data`` is the complete
        uncompressed page and ``proof`` is a non-empty bytes value of at
        most 1,024 bytes.  Only a few fixed-size ``seek``/``read`` calls hit
        the witness file (at most 16 KiB of returned bytes per request),
        independent of the file's current position.

        A damaged/missing requested body or bad commitment geometry raises
        :class:`CorruptBlock`; unrelated damaged pages never matter.  A
        healthy page whose commitment/geometry does not match the witness
        position, or a witness without valid proof structure, raises
        :class:`WitnessMismatch`.  Bad view names/ranges/parameters raise
        ``ValueError``; a syntactically valid but unknown held view raises
        ``KeyError``.
        """
        if type(page) is not int or isinstance(page, bool) or page < 0:
            raise ValueError(
                'page must be a nonnegative integer (booleans are not '
                'integers)')
        with self._db() as db:
            version_id, size = self._resolve_view(db, view)
            page_count = (size + self.block_size - 1) // self.block_size
            if page >= page_count:
                raise ValueError(
                    f'page {page} is outside the selected view '
                    f'({page_count} pages)')

            commitment = db.execute(
                'SELECT length, digest FROM version_blocks '
                'WHERE version_id=? AND number=?',
                (version_id, page)).fetchone()
            if commitment is None:
                raise CorruptBlock(f'missing commitment for page {page}')
            archive_len, archive_digest = commitment
            expected_len = min(
                self.block_size, size - page * self.block_size)
            if (type(archive_len) is not int
                    or isinstance(archive_len, bool)
                    or archive_len != expected_len
                    or not isinstance(archive_digest, bytes)
                    or len(archive_digest) != 32):
                raise CorruptBlock(
                    f'page {page} commitment geometry is invalid')

            seal_id, wit_block_size, wit_size, wit_page_count, wit_root = \
                _read_witness_header(witness)
            if (wit_block_size != self.block_size
                    or wit_size != size
                    or wit_page_count != page_count):
                raise WitnessMismatch(
                    'witness geometry does not match the selected view')

            wit_number, wit_len, wit_digest = _read_witness_record(
                witness, wit_page_count, page)
            if (wit_number != page or wit_len != archive_len
                    or wit_digest != archive_digest):
                raise WitnessMismatch(
                    f'page {page} commitment does not match the witness '
                    'position')

            # Authorization and commitment alignment established; now verify
            # the requested page's real persisted body and dependencies.
            data = self._load_block(
                db, page, (archive_len, archive_digest))

            proof = _build_page_proof(
                witness, seal_id, wit_page_count, wit_root,
                page, archive_len, archive_digest)
            return page, data, proof

    # ------------------------------------------------------------------
    # Maintenance compaction with shared physical payload units
    # ------------------------------------------------------------------
    def compact(self, *, max_file_bytes):
        """Rewrite the archive into a smaller shared-payload database.

        Every current/held-view reference and every retained body is verified
        against its original full-block length and SHA-256; bodies no version
        references are dropped.  Similar but distinct blocks may share real
        physical bytes through XOR-delta codings while keeping separate logical
        commitments.  On success returns the actual byte size of the new SQLite
        main file, which never exceeds ``max_file_bytes``; otherwise raises
        ``CompactionLimit`` and leaves the original archive untouched.
        """
        if (type(max_file_bytes) is not int or type(max_file_bytes) is bool
                or not COMPACT_MIN_BYTES <= max_file_bytes
                <= COMPACT_MAX_BYTES):
            raise ValueError(
                'max_file_bytes must be an integer in [4 KiB, 256 MiB] '
                '(booleans are not integers)')
        if self._is_readonly():
            raise ReadOnlyArchive(
                'this archive already handed write access to a relocated copy')

        source_path = os.path.abspath(self.path)
        directory = os.path.dirname(source_path)
        token = hashlib.sha256(os.urandom(16)).hexdigest()[:12]
        tmp_path = os.path.join(
            directory, f'.compact-{os.getpid()}-{token}.db')
        tmp_sidecars = (tmp_path, tmp_path + '-journal', tmp_path + '-wal',
                        tmp_path + '-shm')

        def cleanup_tmp():
            for path in tmp_sidecars:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass

        cleanup_tmp()
        tmp_db = None
        try:
            # One read transaction pins the whole source state while the
            # compacted copy is assembled in a separate database file.
            with closing(sqlite3.connect(source_path, timeout=30)) as src:
                src.execute('BEGIN')
                current = src.execute(
                    'SELECT id, size FROM versions '
                    'WHERE is_current=1').fetchone()
                if current is None:
                    raise CorruptBlock('current version is missing')
                held = src.execute(
                    'SELECT id, name, size FROM versions '
                    'WHERE name IS NOT NULL ORDER BY name ASC').fetchall()
                order = [(current[0], None, current[1])] + [
                    (vid, name, size) for vid, name, size in held]
                versions_out = [(None, current[1], 1)] + [
                    (name, size, 0) for _vid, name, size in held]

                # Geometry + commitment validation, identical in spirit to the
                # relocation/recovery full checks.
                all_refs = 0
                identities = {}
                version_rows = []
                for version_id, name, size in order:
                    expected_count = (
                        (size + self.block_size - 1) // self.block_size)
                    block_rows = src.execute(
                        'SELECT number, length, digest FROM version_blocks '
                        'WHERE version_id=? ORDER BY number',
                        (version_id,)).fetchall()
                    by_number = {number: (length, digest)
                                 for number, length, digest in block_rows}
                    blocks = []
                    for number in range(expected_count):
                        commitment = by_number.get(number)
                        if commitment is None:
                            raise CorruptBlock(
                                f'missing block commitment for version '
                                f'{name or "<current>"} block {number}')
                        length, digest = commitment
                        expected_len = min(
                            self.block_size, size - number * self.block_size)
                        if length != expected_len:
                            raise CorruptBlock(
                                f'block {number} commitment length {length} '
                                f'does not match geometry length '
                                f'{expected_len}')
                        if not isinstance(digest, bytes) or len(digest) != 32:
                            raise CorruptBlock(
                                f'block {number} has an invalid commitment '
                                'digest')
                        blocks.append((number, length, digest))
                        identities[(length, digest)] = length
                    all_refs += len(blocks)
                    version_rows.append((version_id, blocks))
                if all_refs > MAX_COMPACT_REFS:
                    raise ValueError(
                        f'compaction supports at most {MAX_COMPACT_REFS} '
                        'logical block references')
                if sum(identities.values()) > MAX_COMPACT_ORIGINAL_BYTES:
                    raise ValueError(
                        'compaction supports at most 128 MiB of distinct '
                        'original body bytes')

                # Verify every distinct identity against its real persisted
                # body, using whichever physical representation the source has.
                for length, digest in identities:
                    self._load_block(src, 0, (length, digest))

                # Group same-length full blocks by the SHA-256 of their shared
                # leading prefix (three quarters of the block).  The prefix
                # bytes are compared again before sharing, so a hash collision
                # never merges different content.
                prefix_len = max(1, (self.block_size * 3) // 4)
                groups_by_prefix = {}
                solo_keys = []
                for (length, digest) in identities:
                    if length != self.block_size:
                        solo_keys.append((length, digest))
                        continue
                    plaintext = self._load_block(
                        src, 0, (length, digest))
                    prefix = plaintext[:prefix_len]
                    groups_by_prefix.setdefault(
                        hashlib.sha256(prefix).digest(), []).append(
                        (length, digest, prefix))

                tmp_db = sqlite3.connect(tmp_path)
                tmp_db.execute('PRAGMA journal_mode=DELETE')
                tmp_db.execute('PRAGMA synchronous=OFF')
                tmp_db.execute('PRAGMA temp_store=MEMORY')
                self._create_tables(tmp_db)
                tmp_db.execute('BEGIN IMMEDIATE')
                tmp_db.execute(
                    'INSERT INTO meta(id, block_size, schema_version, '
                    'readonly, relocate_in_progress) VALUES (1, ?, ?, 0, 0)',
                    (self.block_size, SCHEMA_VERSION_COMPACT))

                def write_solo(length, digest, plaintext):
                    unit_id = self._next_unit_id(tmp_db)
                    tmp_db.execute(
                        'INSERT INTO payload_units(unit_id, payload) '
                        'VALUES (?, ?)',
                        (unit_id, zlib.compress(plaintext)))
                    tmp_db.execute(
                        'INSERT INTO body_codings(digest, length, kind, '
                        'base_digest, base_length) '
                        'VALUES (?, ?, 0, NULL, NULL)', (digest, length))
                    tmp_db.execute(
                        'INSERT INTO body_units(digest, length, unit_id) '
                        'VALUES (?, ?, ?)', (digest, length, unit_id))
                    return unit_id

                def write_cluster(members):
                    """members: list of (length, digest, prefix)."""
                    leader_len, leader_digest, leader_prefix = members[0]
                    leader = self._load_block(
                        src, 0, (leader_len, leader_digest))
                    # The leader is a self-contained solo identity; every other
                    # member stores only ``member XOR leader`` as its unit.
                    leader_unit = write_solo(
                        leader_len, leader_digest, leader)
                    for length, digest, prefix in members[1:]:
                        if prefix != leader_prefix:  # hash collision guard
                            plaintext = self._load_block(
                                src, 0, (length, digest))
                            write_solo(length, digest, plaintext)
                            continue
                        member = self._load_block(
                            src, 0, (length, digest))
                        delta = bytes(a ^ b for a, b in zip(leader, member))
                        delta_packed = zlib.compress(delta)
                        # Keep solo when the delta unit would not save bytes
                        # versus a standalone zlib body.
                        if len(delta_packed) >= len(
                                zlib.compress(member)):
                            write_solo(length, digest, member)
                            continue
                        delta_unit = self._next_unit_id(tmp_db)
                        tmp_db.execute(
                            'INSERT INTO payload_units(unit_id, payload) '
                            'VALUES (?, ?)', (delta_unit, delta_packed))
                        tmp_db.execute(
                            'INSERT INTO body_codings(digest, length, kind, '
                            'base_digest, base_length) VALUES (?, ?, 1, ?, ?)',
                            (digest, length, leader_digest, leader_len))
                        tmp_db.execute(
                            'INSERT INTO body_units(digest, length, unit_id) '
                            'VALUES (?, ?, ?)',
                            (digest, length, delta_unit))
                    return leader_unit

                # Short tails and every other non-full block stay solo.
                for length, digest in solo_keys:
                    plaintext = self._load_block(src, 0, (length, digest))
                    write_solo(length, digest, plaintext)

                for bucket in groups_by_prefix.values():
                    if len(bucket) == 1:
                        length, digest, _prefix = bucket[0]
                        plaintext = self._load_block(
                            src, 0, (length, digest))
                        write_solo(length, digest, plaintext)
                    else:
                        write_cluster(bucket)

                # Recreate every version with exactly its old commitments.
                for (name, size, is_current), (_version_id, blocks) in zip(
                        versions_out, version_rows):
                    target_id = tmp_db.execute(
                        'INSERT INTO versions(name, size, is_current) '
                        'VALUES (?, ?, ?)', (name, size, is_current)).lastrowid
                    tmp_db.executemany(
                        'INSERT INTO version_blocks(version_id, number, '
                        'length, digest) VALUES (?, ?, ?, ?)',
                        [(target_id, number, length, digest)
                         for number, length, digest in blocks])

                # The legacy table must not survive in a compacted database:
                # all payload bytes live in payload_units.
                tmp_db.execute('DROP TABLE IF EXISTS bodies')
                tmp_db.execute('COMMIT')
                tmp_db.execute('VACUUM')
                tmp_db.close()
                tmp_db = None
            src.close()

            final_size = os.path.getsize(tmp_path)
            if final_size > max_file_bytes:
                raise CompactionLimit(final_size, max_file_bytes)
            os.replace(tmp_path, source_path)
            return os.path.getsize(source_path)
        finally:
            if tmp_db is not None:
                try:
                    tmp_db.close()
                except sqlite3.Error:
                    pass
            cleanup_tmp()

    def payload_units(self, view, block):
        """Return the distinct physical payload units one logical block needs.

        Read-only fault-localisation: each returned id names a real,
        independently damageable persisted payload unit.  Two logical blocks
        may share a unit; damaging that unit's bytes fails exactly the blocks
        depending on it.  View/block selection and error semantics follow
        ``repair`` (a missing commitment raises ``CorruptBlock``).
        """
        if type(block) is not int or type(block) is bool or block < 0:
            raise ValueError('block number must be a nonnegative integer')
        with self._db() as db:
            version_id, size = self._resolve_view(db, view)
            block_count = (size + self.block_size - 1) // self.block_size
            if block >= block_count:
                raise ValueError('block number is outside the view length')
            commitment = db.execute(
                'SELECT length, digest FROM version_blocks '
                'WHERE version_id=? AND number=?',
                (version_id, block)).fetchone()
            if commitment is None:
                raise CorruptBlock(f'missing block {block}')
            length, digest = commitment
            if not self._is_v3(db):
                # Legacy layout: one self-contained zlib body per identity.
                row = db.execute(
                    'SELECT 1 FROM bodies WHERE digest=?',
                    (digest,)).fetchone()
                if row is None:
                    raise CorruptBlock(f'missing block {block}')
                unit_id = 'legacy-' + digest.hex()
                if not 1 <= len(unit_id) <= 128:  # pragma: no cover - 39 chars
                    raise CorruptBlock(f'invalid block {block}')
                return (unit_id,)
            return tuple(sorted(self._collect_units(db, digest, length, set())))

    def _collect_units(self, db, digest, length, seen):
        key = (digest, length)
        if key in seen:
            return set()
        seen.add(key)
        coding = db.execute(
            'SELECT kind, base_digest, base_length FROM body_codings '
            'WHERE digest=? AND length=?', key).fetchone()
        if coding is None:
            raise CorruptBlock('missing block coding metadata')
        kind, base_digest, base_length = coding
        rows = db.execute(
            'SELECT unit_id FROM body_units WHERE digest=? AND length=?',
            key).fetchall()
        if not rows:
            raise CorruptBlock('missing block payload units')
        units = {row[0] for row in rows}
        if kind == 1:
            units.update(self._collect_units(
                db, base_digest, base_length, seen))
        return units

    # ------------------------------------------------------------------
    # Relocation to a new archive file
    # ------------------------------------------------------------------
    def relocate(self, target, *, max_catchup_bytes, on_body=None):
        """Prepare a writable copy of this archive and optionally cut over.

        The archive stays writable while the copy is prepared from the version
        current when the call starts and every fixed view then held.  Each
        distinct body identity is verified against the source and copied once,
        reporting ``on_body('prepare', length, digest_hex, state)`` as it is
        handled.  A consistent state is then read from the source, the bodies
        that still need catching up are charged against
        ``max_catchup_bytes``, and on success the source loses write access
        before ``target`` becomes visible.  Raises ``CutoverLimit`` when the
        catch-up exceeds the quota, and returns the catch-up byte count.
        """
        if (type(max_catchup_bytes) is not int
                or not 0 <= max_catchup_bytes <= MAX_CATCHUP_BYTES):
            raise ValueError(
                'max_catchup_bytes must be an integer in [0, 128 MiB]')
        if on_body is not None and not callable(on_body):
            raise ValueError('on_body must be callable or None')
        if isinstance(target, (bytes, bytearray)):
            raise ValueError('target must be a file path')
        try:
            target_path = os.fspath(target)
        except TypeError as exc:
            raise ValueError('target must be a file path') from exc
        if type(target_path) is not str or not target_path:
            raise ValueError('target must be a non-empty string path')
        target_path = os.path.abspath(target_path)
        source_path = os.path.abspath(self.path)
        parent = os.path.dirname(target_path)
        if not os.path.isdir(parent):
            raise ValueError('target parent directory does not exist')
        if os.path.exists(target_path):
            raise ValueError('target path already exists')
        if target_path == source_path:
            raise ValueError('target must not be the source archive')
        for suffix in ('', '-journal', '-wal', '-shm'):
            if os.path.lexists(target_path + suffix):
                raise ValueError('target archive files already exist')
        if self._is_readonly():
            raise ReadOnlyArchive(
                'this archive already handed write access to a relocated copy')

        key = (os.path.realpath(source_path))
        with _RELOCATION_LOCK:
            if key in _RELOCATIONS_IN_PROGRESS:
                raise ValueError(
                    'a relocation from this source archive is already '
                    'scheduled')
            _RELOCATIONS_IN_PROGRESS.add(key)
        try:
            return self._relocate(
                source_path, target_path, max_catchup_bytes, on_body)
        finally:
            with _RELOCATION_LOCK:
                _RELOCATIONS_IN_PROGRESS.discard(key)

    def _start_snapshot(self):
        """Pin the source's blocks in WAL mode and return (db, version info).

        Writer frames live in the ``-wal`` sidecar, so a long read transaction
        never blocks the running capture process.  The preparation phase keeps
        this transaction open and resolves bodies through it.
        """
        conn = sqlite3.connect(self.path, timeout=2)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA wal_autocheckpoint=1')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.execute('BEGIN')
        try:
            snapshot = self._relocate_snapshot(conn)
            rows = self._relocate_version_rows(conn, snapshot)
            self._relocate_check_scale(snapshot, rows)
        except BaseException:
            conn.close()
            raise
        return conn, snapshot, rows

    def _relocate_recheck(self, damaged, health):
        """After a callback returns, re-verify bodies reported damaged.

        A repair committed by another process during the callback (or just
        after it) shows up here.  Each identity is checked at most until it
        is seen healthy; bodies are opened read-only and the connection is
        closed immediately so the running capture may keep writing.
        """
        pending = [identity for identity in damaged
                   if not health.get(identity, False)]
        if not pending:
            return
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            for length, digest in pending:
                try:
                    self._load_block(db, 0, (length, digest))
                except CorruptBlock:
                    continue
                health[(length, digest)] = True

    def _relocate(self, source_path, target_path, max_catchup_bytes, on_body):
        # A private destination database is created next to the final path.
        # It stays invisible at the final path until cutover succeeds.
        tmp_path = (f'{target_path}.relocate-tmp-{os.getpid()}'
                    f'-{hashlib.sha256(os.urandom(8)).hexdigest()[:8]}')
        dest = None

        def cleanup_tmp():
            for suffix in ('', '-journal', '-wal', '-shm'):
                try:
                    os.unlink(tmp_path + suffix)
                except FileNotFoundError:
                    pass

        cleanup_tmp()

        def emit(kind, length, digest, state):
            if on_body is not None:
                on_body(kind, length, digest.hex(), state)

        try:
            source, snapshot, rows = self._start_snapshot()
            try:
                dest = sqlite3.connect(tmp_path)
                dest.execute('PRAGMA journal_mode=DELETE')
                dest.execute('PRAGMA synchronous=OFF')
                dest.execute('BEGIN IMMEDIATE')
                self._create_tables(dest)
                dest.execute(
                    'INSERT INTO meta(id, block_size, schema_version, '
                    'readonly, relocate_in_progress) VALUES (1, ?, 2, 0, 0)',
                    (self.block_size,))

                # ---------- prepare from the start snapshot ----------
                # The callback runs after the body was verified and, for a
                # healthy body, staged; the next identity is not touched until
                # it returns.
                reported = set()
                prepared = set()
                damaged = set()
                health = {}  # identity -> health as last observed
                for _version_id, blocks in rows:
                    for number, length, digest in blocks:
                        identity = (length, digest)
                        if identity in reported:
                            continue
                        reported.add(identity)
                        data = self._relocate_read_body(
                            source, number, length, digest)
                        if data is None:
                            damaged.add(identity)
                            health[identity] = False
                            emit('prepare', length, digest, 'damaged')
                            self._relocate_recheck(damaged, health)
                            continue
                        prepared.add(identity)
                        health[identity] = True
                        dest.execute(
                            'INSERT OR IGNORE INTO bodies(digest, length, '
                            'packed) VALUES (?, ?, ?)',
                            (digest, length, zlib.compress(data)))
                        emit('prepare', length, digest, 'ready')
                        self._relocate_recheck(damaged, health)
            finally:
                try:
                    source.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
                source.close()

            # ---------- freeze and decide the cutover ----------
            # A fresh read transaction on the *same* WAL database sees every
            # write that committed before its BEGIN, including the ones a
            # preparation callback just made, while still allowing the
            # capture to keep writing.
            finish, rows = self._relocate_freeze()
            try:
                needed, pending = self._relocate_measure(
                    finish, rows, prepared, health)
            except BaseException:
                finish['conn'].close()
                raise
            if needed > max_catchup_bytes:
                finish['conn'].close()
                raise CutoverLimit(needed, max_catchup_bytes)

            # ---------- catch-up, quota already decided ----------
            # Every pending identity is read exactly once here from the
            # frozen cutover state; nothing already healthy in the prepared
            # copy is touched again.
            catchup_conn = finish['conn']
            try:
                for identity, position in pending:
                    number, length, digest = position
                    emit('catchup', length, digest, 'ready')
                    data = self._relocate_read_body(
                        catchup_conn, number, length, digest)
                    if data is None:  # pragma: no cover - frozen twice
                        continue
                    dest.execute(
                        'INSERT OR IGNORE INTO bodies(digest, length, '
                        'packed) VALUES (?, ?, ?)',
                        (digest, length, zlib.compress(data)))
            finally:
                catchup_conn.close()

            # Persist the final versions, commitments and held views.  The
            # prepared/caught-up bodies staged above commit first.
            dest.execute('COMMIT')
            dest.execute('BEGIN IMMEDIATE')
            dest.executemany(
                'INSERT INTO versions(name, size, is_current) '
                'VALUES (?, ?, ?)',
                [(None, finish['current_size'], 1)]
                + [(name, size, 0) for name, size in finish['held']])
            dest_versions = dest.execute(
                'SELECT id, name FROM versions WHERE name IS NOT NULL '
                'ORDER BY name ASC').fetchall()
            by_source = {finish['current_id']: 1}
            for target_id, name in dest_versions:
                by_source[finish['held_ids'][name]] = target_id
            for source_id, blocks in rows:
                target_id = by_source.get(source_id)
                if target_id is None:
                    continue  # Released during the cutover window.
                dest.executemany(
                    'INSERT INTO version_blocks(version_id, number, '
                    'length, digest) VALUES (?, ?, ?, ?)',
                    [(target_id, number, length, digest)
                     for number, length, digest in blocks])
            # Drop bodies that no final version references any more (views
            # released during preparation or the cutover window).
            dest.execute(
                'DELETE FROM bodies WHERE digest NOT IN '
                '(SELECT digest FROM version_blocks)')
            dest.execute('COMMIT')
            dest.close()
            dest = None
            # Fold the finished copy into one compact file, so only the
            # retained bodies remain physically stored.
            with closing(sqlite3.connect(tmp_path, timeout=2)) as check:
                check.execute('PRAGMA journal_mode=DELETE')
                check.execute('VACUUM')

            # ---------- hand over write access ----------
            # The source becomes read-only *before* the destination path
            # becomes visible, so a writer through the old path can never
            # commit into it after the new archive is published.
            self._relocate_revoke()
            if not self._is_readonly():  # pragma: no cover - defensive
                raise ReadOnlyArchive(
                    'archive write access could not be revoked')
            try:
                os.replace(tmp_path, target_path)
            except BaseException:
                # Publishing the visible path failed: give write access back
                # so the source archive stays exactly as usable as before.
                self._relocate_restore_writable()
                raise
            return needed
        finally:
            if dest is not None:
                try:
                    dest.close()
                except sqlite3.Error:
                    pass
            cleanup_tmp()

    def _relocate_freeze(self):
        """Take the one consistent cutover state from the source."""
        conn = sqlite3.connect(self.path, timeout=2)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.execute('BEGIN')
        try:
            snapshot = self._relocate_snapshot(conn)
            rows = self._relocate_version_rows(conn, snapshot)
            self._relocate_check_scale(snapshot, rows)
        except BaseException:
            conn.close()
            raise
        snapshot['conn'] = conn
        return snapshot, rows

    def _relocate_measure(self, snapshot, rows, prepared, health):
        """Sum the healthy, still-referenced identities missing from prepare.

        The quota decision must not read any cutover body.  Health comes from
        what the preparation phase verified in the start snapshot plus the
        post-callback rechecks, so a body fixed during preparation counts
        (its bytes are needed) and a body still damaged at cutover does not
        (the commitment is kept and reads stay ``CorruptBlock``).  Returns
        the byte total and the ordered ``(identity, position)`` list to
        catch up, each identity named once.
        """
        needed = []
        seen = set()
        for _version_id, blocks in rows:
            for number, length, digest in blocks:
                identity = (length, digest)
                if identity in prepared or identity in seen:
                    continue
                seen.add(identity)
                if not health.get(identity, True):
                    # Last observed damaged during preparation and not fixed
                    # by any callback: its commitment is still carried, so the
                    # destination keeps the reference and reads fail exactly
                    # as before.  Identities never seen at all (added by a
                    # later committed write) are charged and checked by the
                    # catch-up read itself.
                    continue
                    # Damaged when last checked during preparation: it still
                    # carries a commitment, so the destination keeps the
                    # reference and its reads fail the same way.
                    continue
                needed.append((identity, (number, length, digest)))
        return sum(identity[0] for identity, _position in needed), needed

    def _relocate_restore_writable(self):
        """Undo a failed handover: the source stays writable."""
        conn = sqlite3.connect(self.path, timeout=2)
        try:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('BEGIN IMMEDIATE')
            conn.execute(
                'UPDATE meta SET readonly=0, relocate_in_progress=0 WHERE id=1')
            conn.execute('COMMIT')
        finally:
            conn.close()

    def _relocate_revoke(self):
        """Atomically make the source read-only unless it already is."""
        conn = sqlite3.connect(self.path, timeout=2)
        try:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('BEGIN IMMEDIATE')
            readonly = conn.execute(
                'SELECT readonly FROM meta WHERE id=1').fetchone()[0]
            if not readonly:
                conn.execute(
                    'UPDATE meta SET readonly=1, relocate_in_progress=0 '
                    'WHERE id=1')
                conn.execute('COMMIT')
            else:  # pragma: no cover - serialized by the in-progress guard
                conn.execute('ROLLBACK')
        except BaseException:
            try:
                conn.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _relocate_snapshot(self, db):
        """Read the source's current version and every still-held view."""
        current = db.execute(
            'SELECT id, size FROM versions WHERE is_current=1').fetchone()
        if current is None:
            raise CorruptBlock('current version is missing')
        held = db.execute(
            'SELECT id, name, size FROM versions WHERE name IS NOT NULL '
            'ORDER BY name ASC').fetchall()
        return {
            'current_id': current[0],
            'current_size': current[1],
            'held': [(name, size) for _id, name, size in held],
            'held_ids': {name: version_id for version_id, name, _size in held},
            'order': [(current[0], None)] + [(vid, name)
                                             for vid, name, _size in held],
        }

    def _relocate_version_rows(self, db, snapshot):
        """Validate geometry/commitments and return ordered block rows."""
        rows = []
        for version_id, name in snapshot['order']:
            size = (snapshot['current_size'] if version_id ==
                    snapshot['current_id'] else
                    dict(snapshot['held'])[name])
            expected_count = (size + self.block_size - 1) // self.block_size
            block_rows = db.execute(
                'SELECT number, length, digest FROM version_blocks '
                'WHERE version_id=? ORDER BY number', (version_id,)).fetchall()
            by_number = {number: (length, digest)
                         for number, length, digest in block_rows}
            blocks = []
            for number in range(expected_count):
                commitment = by_number.get(number)
                if commitment is None:
                    raise CorruptBlock(
                        f'missing block commitment for version '
                        f'{name or "<current>"} block {number}')
                length, digest = commitment
                expected_len = min(self.block_size,
                                   size - number * self.block_size)
                if length != expected_len:
                    raise CorruptBlock(
                        f'block {number} commitment length {length} does not '
                        f'match geometry length {expected_len}')
                if not isinstance(digest, bytes) or len(digest) != 32:
                    raise CorruptBlock(
                        f'block {number} has an invalid commitment digest')
                blocks.append((number, length, digest))
            rows.append((version_id, blocks))
        return rows

    def _relocate_check_scale(self, snapshot, rows):
        total_refs = sum(len(blocks) for _vid, blocks in rows)
        identities = {}
        for _vid, blocks in rows:
            for _number, length, digest in blocks:
                identities[(length, digest)] = length
        if total_refs > MAX_RELOCATE_REFS:
            raise ValueError(
                f'relocation supports at most {MAX_RELOCATE_REFS} logical '
                'block references')
        if sum(identities.values()) > MAX_RELOCATE_ORIGINAL_BYTES:
            raise ValueError(
                'relocation supports at most 128 MiB of distinct original '
                'body bytes')

    def _relocate_read_body(self, db, number, length, digest):
        """Return verified plaintext, or None for a missing/corrupt body."""
        try:
            return self._load_block(db, number, (length, digest))
        except CorruptBlock:
            return None


    @staticmethod
    def _check_media_paths(media, *, must_not_exist):
        if type(media) is not list and type(media) is not tuple:
            raise ValueError('media must be a list or tuple of three paths')
        if len(media) != RECOVERY_MEDIA_COUNT:
            raise ValueError('media must contain exactly three paths')
        paths = []
        seen = set()
        for index, item in enumerate(media):
            if isinstance(item, (bytes, bytearray)):
                raise ValueError('media paths must be strings or path-like')
            try:
                path = os.fspath(item)
            except TypeError as exc:
                raise ValueError('media paths must be file paths') from exc
            if type(path) is not str or not path:
                raise ValueError('media paths must be non-empty strings')
            if path in seen:
                raise ValueError('the three media paths must be distinct')
            seen.add(path)
            paths.append(path)
        for path in paths:
            parent = os.path.dirname(os.path.abspath(path))
            if not os.path.isdir(parent):
                raise ValueError(f'media parent directory does not exist: {parent}')
            if must_not_exist and os.path.lexists(path):
                raise ValueError(f'media path already exists: {path}')
        return paths

    @staticmethod
    def _check_seal_shape(seal):
        if type(seal) is not str or not seal:
            raise ValueError('seal must be a non-empty ASCII string')
        if len(seal) > RECOVERY_SEAL_LIMIT:
            raise ValueError(
                f'seal must be at most {RECOVERY_SEAL_LIMIT} characters')
        try:
            seal.encode('ascii')
        except UnicodeEncodeError as exc:
            raise ValueError('seal must be ASCII') from exc
        return seal

    @staticmethod
    def _encode_manifest(descriptor, groups):
        """Canonical binary manifest: archive identity plus fault map."""
        out = bytearray()
        out += struct.pack('>BI', 1, descriptor['block_size'])
        versions = descriptor['versions']
        out += struct.pack('>H', len(versions))
        for version in versions:
            name = version['name'] or ''
            name_bytes = name.encode('ascii')
            out += struct.pack('>BH', 1 if version['current'] else 0,
                               len(name_bytes))
            out += name_bytes
            out += struct.pack('>Q', version['size'])
            blocks = version['blocks']
            out += struct.pack('>I', len(blocks))
            for number, length, digest in blocks:
                out += struct.pack('>II', number, length)
                out += digest
        out += struct.pack('>H', len(groups))
        for group in groups:
            out += struct.pack('>B', len(group))
            for length, digest in group:
                out += struct.pack('>I', length)
                out += digest
        return bytes(out)

    @staticmethod
    def _decode_manifest(data):
        try:
            pos = 0

            def take(fmt):
                nonlocal pos
                size = struct.calcsize(fmt)
                if pos + size > len(data):
                    raise ValueError('truncated manifest')
                values = struct.unpack_from(fmt, data, pos)
                pos += size
                return values

            version, block_size = take('>BI')
            if version != 1:
                raise ValueError('unsupported manifest version')
            (version_count,) = take('>H')
            versions = []
            for _ in range(version_count):
                current_flag, name_len = take('>BH')
                if pos + name_len > len(data):
                    raise ValueError('truncated view name')
                name_bytes = data[pos:pos + name_len]
                pos += name_len
                name = name_bytes.decode('ascii')
                (size,) = take('>Q')
                (block_count,) = take('>I')
                blocks = []
                for _ in range(block_count):
                    number, length = take('>II')
                    if pos + 32 > len(data):
                        raise ValueError('truncated commitment digest')
                    digest = data[pos:pos + 32]
                    pos += 32
                    blocks.append((number, length, digest))
                versions.append({
                    'current': bool(current_flag),
                    'name': None if current_flag else name,
                    'size': size,
                    'blocks': blocks,
                })
            (group_count,) = take('>H')
            groups = []
            for _ in range(group_count):
                (ref_count,) = take('>B')
                if not 1 <= ref_count <= MAX_RECOVERY_GROUP_REFS:
                    raise ValueError('bad group cardinality')
                group = []
                for _ in range(ref_count):
                    (length,) = take('>I')
                    if pos + 32 > len(data):
                        raise ValueError('truncated group identity')
                    digest = data[pos:pos + 32]
                    pos += 32
                    group.append((length, digest))
                groups.append(group)
            if pos != len(data):
                raise ValueError('trailing manifest bytes')
            return {'block_size': block_size, 'versions': versions,
                    'groups': groups}
        except (struct.error, UnicodeDecodeError) as exc:
            raise ValueError(f'invalid recovery manifest: {exc}') from exc

    def _archive_descriptor(self, db):
        """Build the canonical content identity of the live archive."""
        current = db.execute(
            'SELECT id, size FROM versions WHERE is_current=1').fetchone()
        if current is None:
            raise CorruptBlock('current version is missing')
        versions = []
        rows = db.execute(
            'SELECT id, name, size, is_current FROM versions '
            'ORDER BY is_current DESC, name ASC, id ASC').fetchall()
        total_refs = 0
        identities = {}
        for version_id, name, size, is_current in rows:
            expected_count = (size + self.block_size - 1) // self.block_size
            block_rows = db.execute(
                'SELECT number, length, digest FROM version_blocks '
                'WHERE version_id=? ORDER BY number', (version_id,)).fetchall()
            by_number = {number: (length, digest)
                         for number, length, digest in block_rows}
            blocks = []
            for number in range(expected_count):
                commitment = by_number.get(number)
                if commitment is None:
                    raise CorruptBlock(
                        f'missing block commitment for version {name or "<current>"} '
                        f'block {number}')
                length, digest = commitment
                expected_len = min(self.block_size,
                                  size - number * self.block_size)
                if length != expected_len:
                    raise CorruptBlock(
                        f'block {number} commitment length {length} does not '
                        f'match geometry length {expected_len}')
                blocks.append((number, length, digest))
                identities[(length, digest)] = length
            total_refs += len(blocks)
            versions.append({
                'current': bool(is_current),
                'name': None if is_current else name,
                'size': size,
                'blocks': blocks,
            })
        total_original = sum(identities.values())
        if total_refs > MAX_RECOVERY_LOGICAL_REFS:
            raise ValueError(
                f'recovery pack supports at most {MAX_RECOVERY_LOGICAL_REFS} '
                'logical block references')
        if len(identities) > MAX_RECOVERY_BODIES:
            raise ValueError(
                f'recovery pack supports at most {MAX_RECOVERY_BODIES} '
                'distinct bodies')
        if total_original > MAX_RECOVERY_ORIGINAL_BYTES:
            raise ValueError(
                'recovery pack supports at most 32 MiB of distinct body bytes')
        return {
            'block_size': self.block_size,
            'versions': versions,
            'identities': identities,
            'total_refs': total_refs,
            'total_original': total_original,
        }

    def _parse_fault_groups(self, db, fault_groups, descriptor):
        """Validate the group partition and return canonical group keys."""
        if type(fault_groups) is not list and type(fault_groups) is not tuple:
            raise ValueError('fault_groups must be a list or tuple')
        if len(fault_groups) > MAX_RECOVERY_GROUPS:
            raise ValueError(
                f'at most {MAX_RECOVERY_GROUPS} fault groups are allowed')
        current_id = db.execute(
            'SELECT id FROM versions WHERE is_current=1').fetchone()[0]
        held_names = {
            row[0] for row in db.execute(
                'SELECT name FROM versions WHERE name IS NOT NULL')}
        groups = []
        seen_identities = set()
        for group in fault_groups:
            if type(group) is not list and type(group) is not tuple:
                raise ValueError('each fault group must be a list or tuple')
            if not 1 <= len(group) <= MAX_RECOVERY_GROUP_REFS:
                raise ValueError(
                    'each fault group must contain one or two references')
            canonical_group = []
            for ref in group:
                if type(ref) is not tuple and type(ref) is not list \
                        or len(ref) != 2:
                    raise ValueError(
                        'each group reference must be a (view, block) pair')
                view, block = ref
                if view is not None:
                    if type(view) is not str:
                        raise ValueError('view must be None or a view name string')
                    self._check_name(view)
                    if view not in held_names:
                        raise ValueError(f'held view {view!r} does not exist')
                    version_row = db.execute(
                        'SELECT id, size FROM versions WHERE name=?',
                        (view,)).fetchone()
                    version_id, size = version_row
                else:
                    version_id = current_id
                    size = db.execute(
                        'SELECT size FROM versions WHERE id=?',
                        (current_id,)).fetchone()[0]
                if type(block) is not int or isinstance(block, bool) \
                        or block < 0:
                    raise ValueError(
                        'block number must be a nonnegative integer '
                        '(booleans are not integers)')
                commitment = db.execute(
                    'SELECT length, digest FROM version_blocks '
                    'WHERE version_id=? AND number=?',
                    (version_id, block)).fetchone()
                if commitment is None:
                    raise ValueError(
                        f'block {block} is outside the referenced version length')
                length, digest = commitment
                key = (length, digest)
                if key in seen_identities:
                    raise ValueError(
                        'each distinct body identity must appear exactly once '
                        'in fault_groups; a duplicate reference was given')
                seen_identities.add(key)
                canonical_group.append(key)
            groups.append(canonical_group)
        archive_identities = set(descriptor['identities'])
        grouped = set()
        for group in groups:
            grouped.update(group)
        missing = archive_identities - grouped
        extra = grouped - archive_identities
        if missing or extra:
            raise ValueError(
                'fault_groups must cover every distinct identity of the '
                'current version and all held views exactly once '
                f'(missing={len(missing)}, unexpected={len(extra)})')
        return groups

    def _verify_all_bodies(self, db, descriptor):
        """Verify every distinct committed body against length + SHA-256."""
        for version in descriptor['versions']:
            for number, length, digest in version['blocks']:
                self._load_block(db, number, (length, digest))

    @staticmethod
    def _xor_shards(payload):
        """Split a group payload into the three 2-of-3 XOR shares.

        ``s0`` is the first half, ``s1`` the second half and ``s2`` is the
        zero-padded XOR parity.  Any two shares reconstruct the payload.
        """
        half = (len(payload) + 1) // 2
        first = payload[:half]
        second = payload[half:]
        width = max(len(first), len(second))
        padded_second = second + b'\x00' * (width - len(second))
        parity = bytes(a ^ b for a, b in zip(first, padded_second))
        return first, second, parity

    @staticmethod
    def _reconstruct_group(shard_by_slot, group_lengths):
        """Reconstruct one group payload from two available slot shards."""
        available = sorted(shard_by_slot)
        if len(available) < 2:
            raise RecoveryUnavailable('invalid_reconstruction')
        slot_a, slot_b = available[0], available[1]
        shard_a = shard_by_slot[slot_a]
        shard_b = shard_by_slot[slot_b]
        total = sum(group_len for group_len, _digest in group_lengths)
        half = (total + 1) // 2
        # Role layout: slot 0 -> first half (len half), slot 1 -> second
        # half (len total-half), slot 2 -> parity (len half).
        if {slot_a, slot_b} == {0, 1}:
            first = shard_a if slot_a == 0 else shard_b
            second = shard_b if slot_b == 1 else shard_a
            if len(first) != half or len(second) != total - half:
                raise RecoveryUnavailable('invalid_reconstruction')
            payload = first + second
        elif 0 in (slot_a, slot_b) and 2 in (slot_a, slot_b):
            first = shard_a if slot_a == 0 else shard_b
            parity = shard_b if slot_b == 2 else shard_a
            if len(first) != half or len(parity) != half:
                raise RecoveryUnavailable('invalid_reconstruction')
            padded_second = bytes(a ^ b for a, b in zip(first, parity))
            second = padded_second[:total - half]
            payload = first + second
        elif 1 in (slot_a, slot_b) and 2 in (slot_a, slot_b):
            second = shard_a if slot_a == 1 else shard_b
            parity = shard_b if slot_b == 2 else shard_a
            if len(second) != total - half or len(parity) != half:
                raise RecoveryUnavailable('invalid_reconstruction')
            padded_second = second + b'\x00' * (half - len(second))
            first = bytes(a ^ b for a, b in zip(parity, padded_second))
            payload = first + second
        else:  # pragma: no cover - guarded by available slots
            raise RecoveryUnavailable('invalid_reconstruction')
        if len(payload) != total:
            raise RecoveryUnavailable('invalid_reconstruction')
        # Split back into member bodies using the committed lengths and
        # verify every candidate against its original commitment.
        bodies = []
        offset = 0
        for length, digest in group_lengths:
            data = payload[offset:offset + length]
            offset += length
            if len(data) != length or hashlib.sha256(data).digest() != digest:
                raise RecoveryUnavailable('invalid_reconstruction')
            bodies.append(data)
        if offset != len(payload):
            raise RecoveryUnavailable('invalid_reconstruction')
        return bodies

    def _medium_temp_paths(self, path):
        return f'{path}.rp-tmp-{os.getpid()}'

    def _open_medium_writers(self, paths, pack_id, manifest):
        """Open the three slot temp files and write headers + manifest."""
        handles = []
        tmp_paths = []
        try:
            for slot, path in enumerate(paths):
                tmp_path = self._medium_temp_paths(path) + f'-{slot}'
                handle = open(tmp_path, 'wb')
                handle.write(_RECOVERY_MAGIC + struct.pack('>B', slot)
                             + pack_id)
                handle.write(struct.pack('>I', len(manifest)) + manifest)
                handles.append(handle)
                tmp_paths.append(tmp_path)
            return handles, tmp_paths
        except BaseException:
            for handle in handles:
                try:
                    handle.close()
                except OSError:
                    pass
            for tmp_path in tmp_paths:
                try:
                    os.unlink(tmp_path)
                except FileNotFoundError:
                    pass
            raise

    @staticmethod
    def _write_capsule_record(handle, group_index, shard):
        handle.write(struct.pack('>II', group_index, len(shard)))
        handle.write(shard)

    def _finalize_medium_writers(self, handles, tmp_paths, paths):
        for handle in handles:
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
        for tmp_path, path in zip(tmp_paths, paths):
            os.replace(tmp_path, path)

    def make_recovery_pack(self, media, fault_groups):
        """Create three capped recovery media and return the ASCII ``seal``.

        See the module/feature contract: ``fault_groups`` partitions every
        distinct body identity of the current version and all held views
        into domains of one or two references.  The archive is verified
        but never modified; on any failure no media path is left behind.
        """
        paths = self._check_media_paths(media, must_not_exist=True)
        # Validate the group shape before touching the database.
        if type(fault_groups) is not list and type(fault_groups) is not tuple:
            raise ValueError('fault_groups must be a list or tuple')
        if len(fault_groups) > MAX_RECOVERY_GROUPS:
            raise ValueError(
                f'at most {MAX_RECOVERY_GROUPS} fault groups are allowed')
        for group in fault_groups:
            if type(group) is not list and type(group) is not tuple:
                raise ValueError('each fault group must be a list or tuple')
            if not 1 <= len(group) <= MAX_RECOVERY_GROUP_REFS:
                raise ValueError(
                    'each fault group must contain one or two references')
            for ref in group:
                if (type(ref) is not tuple and type(ref) is not list) \
                        or len(ref) != 2:
                    raise ValueError(
                        'each group reference must be a (view, block) pair')
                view, block = ref
                if view is not None and type(view) is not str:
                    raise ValueError('view must be None or a view name string')
                if type(block) is not int or isinstance(block, bool) \
                        or block < 0:
                    raise ValueError(
                        'block number must be a nonnegative integer '
                        '(booleans are not integers)')

        pack_id = os.urandom(16)
        handles = []
        tmp_paths = []
        try:
            with self._db() as db:
                descriptor = self._archive_descriptor(db)
                groups = self._parse_fault_groups(
                    db, fault_groups, descriptor)
                # Full commitment + real-body verification of the whole
                # archive before any recovery byte is written.
                self._verify_all_bodies(db, descriptor)

                manifest = self._encode_manifest(descriptor, groups)
                cap = self.block_size + RECOVERY_MEDIA_OVERHEAD
                handles, tmp_paths = self._open_medium_writers(
                    paths, pack_id, manifest)

                # Stream one domain at a time: a group has at most two blocks,
                # so Python allocation stays bounded by the largest block.
                # Each medium is a capped physical file.  Under the cap the
                # smallest domains are packed first (the incident shape is one
                # full block plus a short tail), with self-describing records
                # carrying their original group index; the same group set is
                # written to every slot so any two media reconstruct a stored
                # domain.  The manifest always carries the complete fault map
                # for identity and cross-domain classification; a domain
                # without capsule material is reported as
                # invalid_reconstruction by restore.
                def group_total(group):
                    return sum(group_len for group_len, _digest in group)

                packing_order = sorted(
                    range(len(groups)),
                    key=lambda gi: (group_total(groups[gi]), gi))
                positions = [handle.tell() for handle in handles]
                for group_index in packing_order:
                    group = groups[group_index]
                    total = group_total(group)
                    half = (total + 1) // 2
                    record_sizes = [
                        8 + (half if slot in (0, 2) else total - half)
                        for slot in range(3)]
                    if any(positions[slot] + record_sizes[slot] > cap
                           for slot in range(3)):
                        break  # later groups are at least as large
                    payload_chunks = []
                    for length, digest in group:
                        payload_chunks.append(
                            self._load_block(db, 0, (length, digest)))
                    payload = b''.join(payload_chunks)
                    shards = self._xor_shards(payload)
                    for slot, handle in enumerate(handles):
                        self._write_capsule_record(
                            handle, group_index, shards[slot])
                        positions[slot] = handle.tell()

            self._finalize_medium_writers(handles, tmp_paths, paths)
            handles = []

            # The seal carries only identification and per-medium checksums.
            slot_hashes = []
            for path in paths:
                hasher = hashlib.sha256()
                with open(path, 'rb') as handle:
                    while True:
                        chunk = handle.read(_RECOVERY_CHUNK)
                        if not chunk:
                            break
                        hasher.update(chunk)
                slot_hashes.append(hasher.digest())
            seal_blob = b'\x01' + pack_id + b''.join(slot_hashes)
            seal = _RECOVERY_SEAL_PREFIX + base64.b64encode(seal_blob).decode(
                'ascii')
            if len(seal) > RECOVERY_SEAL_LIMIT:  # pragma: no cover
                raise ValueError('seal exceeds the 256-byte limit')

            # The capped writer keeps every finished medium within the
            # contracted logical-length limit; verify the invariant here.
            cap = self.block_size + RECOVERY_MEDIA_OVERHEAD
            for path in paths:
                if os.path.getsize(path) > cap:
                    raise ValueError(
                        f'recovery medium {path} exceeds the size cap '
                        f'{cap} bytes')
            return seal
        except BaseException:
            for handle in handles:
                try:
                    handle.close()
                except OSError:
                    pass
            # A failed preparation must leave the input paths as they were
            # (the contract guarantees they did not exist before the call).
            for path in paths:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
                for slot in range(RECOVERY_MEDIA_COUNT):
                    try:
                        os.unlink(self._medium_temp_paths(path) + f'-{slot}')
                    except FileNotFoundError:
                        pass
            raise

    @staticmethod
    def _parse_seal(seal):
        if type(seal) is not str or not seal or len(seal) > RECOVERY_SEAL_LIMIT:
            raise ValueError('seal must be the non-empty ASCII string returned '
                             'by make_recovery_pack (at most 256 chars)')
        try:
            seal.encode('ascii')
        except UnicodeEncodeError as exc:
            raise ValueError('seal must be ASCII') from exc
        if not seal.startswith(_RECOVERY_SEAL_PREFIX):
            return None
        try:
            blob = base64.b64decode(
                seal[len(_RECOVERY_SEAL_PREFIX):], validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            return None
        if len(blob) != 1 + 16 + 3 * 32 or blob[0] != 1:
            return None
        pack_id = blob[1:17]
        hashes = [blob[17 + i * 32:17 + (i + 1) * 32] for i in range(3)]
        return pack_id, hashes

    def _read_authenticated_medium(self, path, slot, seal_info):
        """Read and authenticate one medium.

        Returns ``(manifest, shard_index)`` where ``shard_index`` maps group
        index to ``(shard_bytes)`` for this slot, or ``None`` when the
        medium is missing/unreadable/corrupt/foreign.  Media are opened
        read-only.
        """
        pack_id, expected_hashes = seal_info
        try:
            hasher = hashlib.sha256()
            with open(path, 'rb') as handle:
                header = handle.read(len(_RECOVERY_MAGIC) + 1 + 16)
                if len(header) != len(_RECOVERY_MAGIC) + 1 + 16 \
                        or header[:len(_RECOVERY_MAGIC)] != _RECOVERY_MAGIC:
                    return None
                file_slot = header[len(_RECOVERY_MAGIC)]
                file_pack_id = header[len(_RECOVERY_MAGIC) + 1:]
                hasher.update(header)
                if file_slot != slot or file_pack_id != pack_id:
                    return None
                length_bytes = handle.read(4)
                if len(length_bytes) != 4:
                    return None
                (manifest_len,) = struct.unpack('>I', length_bytes)
                hasher.update(length_bytes)
                if manifest_len <= 0 or manifest_len > RECOVERY_MEDIA_OVERHEAD \
                        + 64 * 1024:
                    return None
                manifest_bytes = handle.read(manifest_len)
                if len(manifest_bytes) != manifest_len:
                    return None
                hasher.update(manifest_bytes)
                manifest = self._decode_manifest(manifest_bytes)

                # Hash the remaining capsule region in bounded chunks.
                while True:
                    chunk = handle.read(_RECOVERY_CHUNK)
                    if not chunk:
                        break
                    hasher.update(chunk)
            if hasher.digest() != expected_hashes[slot]:
                return None
            return manifest
        except (OSError, ValueError, struct.error):
            return None

    @staticmethod
    def _read_group_shard(path, target_group):
        """Read one medium's capsule shard for ``target_group``.

        Records are self-describing (group index + shard length) and may be
        packed in size-priority order and/or be a subset of the manifest's
        groups, so the capsule region is scanned rather than index-walked.
        """
        with open(path, 'rb') as handle:
            header_size = len(_RECOVERY_MAGIC) + 1 + 16
            handle.seek(header_size)
            length_bytes = handle.read(4)
            if len(length_bytes) != 4:
                raise RecoveryUnavailable('invalid_reconstruction')
            (manifest_len,) = struct.unpack('>I', length_bytes)
            handle.seek(header_size + 4 + manifest_len)
            while True:
                record_header = handle.read(8)
                if not record_header:
                    break
                if len(record_header) != 8:
                    raise RecoveryUnavailable('invalid_reconstruction')
                recorded_index, recorded_len = struct.unpack(
                    '>II', record_header)
                if recorded_index == target_group:
                    shard = handle.read(recorded_len)
                    if len(shard) != recorded_len:
                        raise RecoveryUnavailable('invalid_reconstruction')
                    return shard
                handle.seek(recorded_len, os.SEEK_CUR)
        raise RecoveryUnavailable('invalid_reconstruction')

    def restore_recovery_pack(self, media, seal):
        """Restore every damaged body of one same-domain fault group.

        Returns the number of distinct bodies repaired (``0`` when the
        archive is already healthy).  Raises ``ValueError`` for bad input
        shapes, ``RecoveryUnavailable`` (with ``reason``) when recovery is
        impossible and ``RecoveryMismatch`` when the archive identity does
        not match the pack.  The media files are only ever read.
        """
        paths = self._check_media_paths(media, must_not_exist=False)
        seal_text = self._check_seal_shape(seal)
        seal_info = self._parse_seal(seal_text)
        if seal_info is None:
            # A syntactically valid but unrecognised seal matches no medium.
            raise RecoveryUnavailable('insufficient_media')

        # Authenticate every position independently; unavailable slots are
        # simply absent.  A foreign pack's file fails its position hash.
        manifests = {}
        available_slots = []
        for slot, path in enumerate(paths):
            manifest = self._read_authenticated_medium(path, slot, seal_info)
            if manifest is not None:
                manifests[slot] = manifest
                available_slots.append(slot)
        if len(available_slots) < RECOVERY_MEDIA_COUNT - 1:
            raise RecoveryUnavailable('insufficient_media')

        # All authentic media carry the same canonical manifest.
        manifest = manifests[available_slots[0]]
        for slot in available_slots[1:]:
            if self._encode_manifest(manifests[slot], manifests[slot]['groups']) \
                    != self._encode_manifest(manifest, manifest['groups']):
                # Should be impossible for seal-authenticated files.
                raise RecoveryUnavailable('insufficient_media')
        if manifest['block_size'] != self.block_size:
            raise RecoveryMismatch('block size differs from the recovery pack')

        # Step 1: verify the archive's content identity against the pack.
        # A missing or unreadable commitment means the archive identity no
        # longer matches the sealed pack -> RecoveryMismatch (never repair or
        # rewrite commitments in this path).
        with self._db() as db:
            try:
                current_descriptor = self._archive_descriptor(db)
            except CorruptBlock as exc:
                raise RecoveryMismatch(
                    f'archive commitment is missing or invalid: {exc}') from exc
        if self._descriptor_identity(current_descriptor) != \
                self._manifest_identity(manifest):
            raise RecoveryMismatch(
                'archive content identity does not match the recovery pack')

        # Step 2: find the identities whose real bodies are missing or fail
        # the committed length/SHA-256 check.
        pending = []
        with self._db() as db:
            for version in current_descriptor['versions']:
                for number, length, digest in version['blocks']:
                    key = (length, digest)
                    if key in {item[0] for item in pending}:
                        continue
                    try:
                        self._load_block(db, number, (length, digest))
                    except CorruptBlock:
                        pending.append((key, number))
        if not pending:
            return 0

        # Step 3: every pending identity must belong to one fault domain.
        key_to_group = {}
        for group_index, group in enumerate(manifest['groups']):
            for key in group:
                key_to_group[key] = group_index
        pending_groups = set()
        for key, _number in pending:
            group_index = key_to_group.get(key)
            if group_index is None:
                # A damaged identity unknown to the pack cannot be classified
                # or reconstructed; identity matching above should prevent
                # this, but treat it as a cross-domain/impossible case.
                raise RecoveryMismatch(
                    'damaged identity is not covered by the recovery pack')
            pending_groups.add(group_index)
        if len(pending_groups) > 1:
            raise RecoveryUnavailable('cross_domain_damage')
        target_group = next(iter(pending_groups))
        target_group_keys = manifest['groups'][target_group]
        pending_keys = {key for key, _n in pending}
        if not pending_keys.issubset(set(target_group_keys)):
            # The damaged set is within one group by construction; this is
            # a defensive guard.
            raise RecoveryUnavailable('cross_domain_damage')

        # Step 4: read the target group's shards from the available media and
        # reconstruct every member body; all candidates must pass the
        # original commitments before anything is written.
        shard_by_slot = {}
        for slot in available_slots:
            try:
                shard = self._read_group_shard(paths[slot], target_group)
            except (OSError, ValueError, RecoveryUnavailable):
                continue
            shard_by_slot[slot] = shard
        try:
            reconstructed = self._reconstruct_group(
                shard_by_slot, target_group_keys)
        except RecoveryUnavailable:
            raise RecoveryUnavailable('invalid_reconstruction')
        candidate_by_key = {
            key: data for key, data in zip(target_group_keys, reconstructed)
        }
        repairs = []
        for key, _number in pending:
            data = candidate_by_key.get(key)
            if data is None:
                raise RecoveryUnavailable('invalid_reconstruction')
            length, digest = key
            if len(data) != length or hashlib.sha256(data).digest() != digest:
                raise RecoveryUnavailable('invalid_reconstruction')
            repairs.append((length, digest, data))

        # Step 5: commit all body repairs in one atomic transaction.  Only
        # the content-addressed bodies table is touched; commitments and
        # versions are never modified.
        with self._db(write=True) as db:
            # A restore is a write-back of recovery material: it must obey the
            # same revocation as the ordinary write entry points.
            if db.execute(
                    'SELECT readonly FROM meta WHERE id=1').fetchone()[0]:
                raise ReadOnlyArchive(
                    'this archive already handed write access to a '
                    'relocated copy')
            compacted = self._is_v3(db)
            for length, digest, data in repairs:
                if compacted:
                    db.execute(
                        'DELETE FROM body_units WHERE digest=? AND length=?',
                        (digest, length))
                    db.execute(
                        'DELETE FROM body_codings WHERE digest=? AND length=?',
                        (digest, length))
                    self._write_plain_body(db, data)
                else:
                    db.execute(
                        'INSERT INTO bodies(digest, length, packed) '
                        'VALUES (?, ?, ?) ON CONFLICT(digest) DO UPDATE SET '
                        'length=excluded.length, packed=excluded.packed',
                        (digest, length, zlib.compress(data)))
        return len(repairs)

    @staticmethod
    def _descriptor_identity(descriptor):
        return [
            (v['current'], v['name'], v['size'],
             tuple((n, l, d) for n, l, d in v['blocks']))
            for v in descriptor['versions']
        ]

    @staticmethod
    def _manifest_identity(manifest):
        return [
            (v['current'], v['name'], v['size'],
             tuple((n, l, d) for n, l, d in v['blocks']))
            for v in manifest['versions']
        ]

    # ------------------------------------------------------------------
    # Priority range export with a frozen, self-contained snapshot
    # ------------------------------------------------------------------
    @staticmethod
    def _export_mask_preferred(mask_a, mask_b):
        """Return True when ``mask_a`` wins the input-order tie-break.

        The first differing *input position* (lowest bit position) decides
        and inclusion beats exclusion there: take the lowest bit where the
        masks differ as the pivot and prefer whichever mask contains it.
        """
        pivot = (mask_a ^ mask_b) & ~((mask_a ^ mask_b) - 1)
        return bool(mask_a & pivot)

    @classmethod
    def _export_choose(cls, lengths, priorities, capacity):
        """Solve the 0/1 knapsack with the task's three-way tie-break.

        Returns the selected bit mask (bit 0 = first request).  Among all
        selections fitting ``capacity``: maximise total priority, then
        minimise total bytes, then prefer inclusion at the earliest input
        position where two plans differ.

        A meet-in-the-middle split (at most 14 items per half for 28
        requests) keeps subset enumeration at 2 * 2**(n/2).  The right half
        is sorted by bytes and reduced, per distinct byte total, to its best
        plan under the full ordering; each left plan then finds its exact
        right-hand partner through a binary search on the byte budget.
        """
        n = len(lengths)
        split = n // 2

        def enumerate_half(start, count):
            subsets = [(0, 0, 0)]  # global-bit mask, total bytes, priority
            for j in range(count):
                item = start + j
                bit = 1 << item
                additions = []
                for mask, total, value in subsets:
                    new_total = total + lengths[item]
                    if new_total <= capacity:
                        additions.append(
                            (mask | bit, new_total,
                             value + priorities[item]))
                subsets.extend(additions)
            return subsets

        left = enumerate_half(0, split)
        right_entries = enumerate_half(split, n - split)

        def half_order_key(mask):
            # Fixed-width reversal of the right-half bits turns the
            # "earliest differing position, inclusion wins" order into an
            # ordinary integer order.
            width = n - split
            reversed_bits = 0
            for j in range(width):
                reversed_bits = (
                    (reversed_bits << 1)
                    | (1 if mask & (1 << (split + j)) else 0))
            return reversed_bits

        # Sort right plans so that, within each byte total, the best plan
        # (priority, then half mask order) comes first.
        right_entries.sort(
            key=lambda entry: (entry[1], -entry[2],
                               -half_order_key(entry[0])))
        right_bytes_by_mask = {
            mask: total for mask, total, _value in right_entries}

        # One record per distinct right byte total.  Running champions across
        # increasing totals can only improve on priority (their bytes never
        # shrink); equal priority keeps the champion with the smaller byte
        # total and, failing that, the better half mask.
        prefix_best = []
        champion_value = -1
        champion_bytes = 0
        champion_mask = 0
        for mask, total, value in right_entries:
            if prefix_best and prefix_best[-1][0] == total:
                continue
            if champion_value < 0:
                better = True
            elif value != champion_value:
                better = value > champion_value
            elif total != champion_bytes:
                better = total < champion_bytes
            else:
                better = cls._export_mask_preferred(mask, champion_mask)
            if better:
                champion_value, champion_bytes, champion_mask = (
                    value, total, mask)
            prefix_best.append((total, champion_value, champion_mask))

        def better_plan(mask, total, value, best):
            if best is None:
                return True
            best_mask, best_bytes, best_value = best
            if value != best_value:
                return value > best_value
            if total != best_bytes:
                return total < best_bytes
            return cls._export_mask_preferred(mask, best_mask)

        chosen = None
        for left_mask, left_bytes, left_value in left:
            budget = capacity - left_bytes
            lo, hi = 0, len(prefix_best)
            while lo < hi:
                mid = (lo + hi) // 2
                if prefix_best[mid][0] <= budget:
                    lo = mid + 1
                else:
                    hi = mid
            if lo == 0:
                continue
            _tier, right_value, right_mask = prefix_best[lo - 1]
            mask = left_mask | right_mask
            total = left_bytes + right_bytes_by_mask[right_mask]
            value = left_value + right_value
            candidate = (mask, total, value)
            if better_plan(mask, total, value, chosen):
                chosen = candidate
        return 0 if chosen is None else chosen[0]

    @staticmethod
    def _export_clean_scratch(scratch):
        """Restore the caller-provided scratch directory to empty."""
        for entry in os.listdir(scratch):
            path = os.path.join(scratch, entry)
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass

    def export_ranges(self, requests, emit, *, max_output_bytes, scratch_dir):
        """Select and deliver the highest-priority healthy byte ranges.

        The current version visible when the call starts is frozen into a
        private snapshot database inside ``scratch_dir`` before the first
        ``emit`` callback: validation, selection and every delivered byte use
        that snapshot, so another process may ``replace`` the archive while a
        receiver is paused.  The scratch directory is always empty again once
        the call returns or raises.
        """
        if type(requests) is not list and type(requests) is not tuple:
            raise ValueError('requests must be a finite list or tuple')
        if len(requests) > MAX_EXPORT_REQUESTS:
            raise ValueError(
                f'at most {MAX_EXPORT_REQUESTS} export requests per call')
        if not callable(emit):
            raise ValueError('emit must be callable')
        if (type(max_output_bytes) is not int
                or type(max_output_bytes) is bool
                or not 0 <= max_output_bytes <= MAX_EXPORT_OUTPUT_BYTES):
            raise ValueError(
                'max_output_bytes must be an integer in [0, 1 GiB]')
        if isinstance(scratch_dir, (bytes, bytearray)):
            raise ValueError('scratch_dir must be a directory path')
        try:
            scratch = os.fspath(scratch_dir)
        except TypeError as exc:
            raise ValueError('scratch_dir must be a directory path') from exc
        if type(scratch) is not str or not os.path.isdir(scratch):
            raise ValueError('scratch_dir must be an existing directory')
        try:
            if os.listdir(scratch):
                raise ValueError('scratch_dir must be empty')
        except OSError as exc:
            raise ValueError('scratch_dir is not usable') from exc

        parsed = []
        seen_ids = set()
        for request in requests:
            if type(request) is not tuple or len(request) != 4:
                raise ValueError(
                    'each request must be (request_id, offset, length, '
                    'priority)')
            request_id, offset, length, priority = request
            if type(request_id) is not str or NAME_RE.fullmatch(
                    request_id) is None:
                raise ValueError(
                    'request_id must use 1-64 ASCII letters, digits, dot, '
                    'underscore or hyphen')
            if request_id in seen_ids:
                raise ValueError(f'duplicate request_id {request_id!r}')
            if (type(offset) is not int or type(offset) is bool
                    or offset < 0):
                raise ValueError('offset must be a nonnegative integer')
            if (type(length) is not int or type(length) is bool
                    or length < 0):
                raise ValueError('length must be a nonnegative integer')
            if (type(priority) is not int or type(priority) is bool
                    or not 1 <= priority <= 10 ** 9):
                raise ValueError('priority must be an integer in [1, 1e9]')
            seen_ids.add(request_id)
            parsed.append((request_id, offset, length, priority))

        snapshot_path = os.path.join(scratch, 'export_snapshot.db')
        snapshot = None
        try:
            # One read transaction pins the current version's commitments and
            # bodies while the private snapshot is assembled.  It ends (and
            # releases every archive lock) before the first emit callback.
            with self._db() as db:
                current = db.execute(
                    'SELECT id, size FROM versions WHERE is_current=1'
                ).fetchone()
                if current is None:
                    raise CorruptBlock('current version is missing')
                version_id, stream_size = current
                for request_id, offset, length, _priority in parsed:
                    if offset > stream_size or length > stream_size - offset:
                        raise ValueError(
                            f'request {request_id!r} exceeds the logical '
                            'stream length')

                requested_blocks = set()
                for _request_id, offset, length, _priority in parsed:
                    if length == 0:
                        continue
                    first = offset // self.block_size
                    last = (offset + length - 1) // self.block_size
                    requested_blocks.update(range(first, last + 1))

                if len(requested_blocks) > MAX_EXPORT_BLOCKS:
                    raise ValueError(
                        f'an export touches at most {MAX_EXPORT_BLOCKS} '
                        'distinct logical blocks')

                commitments = {}
                for number, block_len, digest in db.execute(
                        'SELECT number, length, digest FROM version_blocks '
                        'WHERE version_id=? ORDER BY number',
                        (version_id,)):
                    if number in requested_blocks:
                        commitments[number] = (block_len, digest)
                missing_commitments = requested_blocks.difference(commitments)
                if missing_commitments:
                    # A missing commitment is itself a broken block; the
                    # request-level first-bad-block reporting happens below.
                    for number in missing_commitments:
                        commitments[number] = None

                # The cap uses each distinct block's original full-block
                # length from the stream geometry, short tail included, so it
                # is defined even when a commitment row is missing.
                original_total = sum(
                    min(self.block_size, stream_size - number * self.block_size)
                    for number in requested_blocks)
                if original_total > MAX_EXPORT_ORIGINAL_BYTES:
                    raise ValueError(
                        'the distinct blocks of an export may total at most '
                        '128 MiB of original bytes')

                # Verify every distinct touched block against the archive's
                # original full-block commitments, and copy the healthy bodies
                # (re-stored as self-contained zlib blobs) into the private
                # snapshot.  Missing commitments, missing payload units and
                # checksum failures all make every intersecting request
                # ineligible.  Both physical representations decode through
                # the same verified loader, so the snapshot stays independent
                # of the source layout.
                snapshot = sqlite3.connect(snapshot_path)
                snapshot.execute('PRAGMA journal_mode=DELETE')
                snapshot.execute('PRAGMA synchronous=OFF')
                snapshot.execute('PRAGMA temp_store=MEMORY')
                snapshot.execute(
                    'CREATE TABLE snapshot_blocks (number INTEGER PRIMARY '
                    'KEY, length INTEGER NOT NULL, digest BLOB NOT NULL)')
                snapshot.execute(
                    'CREATE TABLE snapshot_bodies (digest BLOB PRIMARY KEY, '
                    'length INTEGER NOT NULL, packed BLOB NOT NULL)')
                snapshot.execute('BEGIN')
                snapshot.executemany(
                    'INSERT INTO snapshot_blocks(number, length, digest) '
                    'VALUES (?, ?, ?)',
                    [(number, commitment[0], commitment[1])
                     for number, commitment in commitments.items()
                     if commitment is not None])
                healthy_digests = set()
                bad_blocks = set()
                for number in sorted(requested_blocks):
                    commitment = commitments[number]
                    if commitment is None:
                        bad_blocks.add(number)
                        continue
                    block_len, digest = commitment
                    try:
                        plaintext = self._load_block(
                            db, number, (block_len, digest))
                    except CorruptBlock:
                        bad_blocks.add(number)
                        continue
                    healthy_digests.add((block_len, digest))
                    snapshot.execute(
                        'INSERT OR IGNORE INTO snapshot_bodies(digest, '
                        'length, packed) VALUES (?, ?, ?)',
                        (digest, block_len, zlib.compress(plaintext)))
                snapshot.execute('COMMIT')
                snapshot.execute('VACUUM')
            # The archive read transaction is now closed; archive writes may
            # proceed during any receiver pause from here on.

            request_bad = []
            eligible_global = []
            lengths = []
            priorities = []
            for global_index, (request_id, offset, length,
                               priority) in enumerate(parsed):
                first_bad = None
                if length:
                    first = offset // self.block_size
                    last = (offset + length - 1) // self.block_size
                    for number in range(first, last + 1):
                        if number in bad_blocks:
                            first_bad = number
                            break
                request_bad.append(first_bad)
                if first_bad is None:
                    # Position in the healthy-only knapsack inputs maps back
                    # to this global request index.
                    eligible_global.append(global_index)
                    lengths.append(length)
                    priorities.append(priority)

            local_mask = self._export_choose(
                lengths, priorities, max_output_bytes)
            selected_local = {
                eligible_global[position]
                for position in range(len(eligible_global))
                if local_mask & (1 << position)
            }

            results = []
            for index, (request_id, offset, length, _priority) in enumerate(
                    parsed):
                if request_bad[index] is not None:
                    results.append((request_id, 'corrupt', request_bad[index]))
                elif index not in selected_local:
                    results.append((request_id, 'unselected', None))
                else:
                    results.append((request_id, 'sent', length))

            # Deliver from the frozen snapshot only.  Each fragment is at most
            # one archive block long; nothing is buffered beyond the block in
            # flight, so the archive may be replaced concurrently.
            for index, (request_id, offset, length, _priority) in enumerate(
                    parsed):
                if index not in selected_local:
                    continue
                if length == 0:
                    emit(request_id, b'', True)
                    continue
                cursor = offset
                remaining = length
                while remaining:
                    number, skip = divmod(cursor, self.block_size)
                    block_len, digest = snapshot.execute(
                        'SELECT length, digest FROM snapshot_blocks '
                        'WHERE number=?', (number,)).fetchone()
                    packed = snapshot.execute(
                        'SELECT packed FROM snapshot_bodies WHERE digest=?',
                        (digest,)).fetchone()[0]
                    block = self._unpack(number, (digest, packed), block_len)
                    chunk = block[skip:skip + remaining]
                    cursor += len(chunk)
                    remaining -= len(chunk)
                    emit(request_id, chunk, remaining == 0)
            return results
        finally:
            if snapshot is not None:
                snapshot.close()
            self._export_clean_scratch(scratch)


# ---------------------------------------------------------------------------
# Seal/witness/proof binary protocol and the offline verified receiver
# ---------------------------------------------------------------------------
def _seal_leaf_hash(seal_id, number, length, digest):
    """Position-bound Merkle leaf: identity + exact position + commitment."""
    return hashlib.sha256(
        _SEAL_LEAF_DOMAIN + seal_id
        + struct.pack('>II', number, length) + digest).digest()


def _seal_tree_depth(page_count):
    """Power-of-two leaf count and Merkle depth for ``page_count`` pages."""
    leaf_count = 1 << (page_count - 1).bit_length() if page_count else 1
    return leaf_count, leaf_count.bit_length() - 1


def _build_seal_tree(seal_id, commitments):
    """Build the heap-indexed Merkle tree blob and return ``(root, blob)``.

    Node ``i`` (1-based) occupies 32 bytes at ``i * 32`` in the blob; leaf
    ``p`` lives at index ``leaf_count + p``.  Unused padding leaves carry a
    fixed domain constant.  The blob is also the tree region persisted in the
    witness, so proof extraction is a handful of fixed-size seeks.
    """
    page_count = len(commitments)
    leaf_count, _depth = _seal_tree_depth(page_count)
    blob = bytearray((2 * leaf_count + 1) * _WITNESS_NODE_SIZE)
    for number, length, digest in commitments:
        leaf = _seal_leaf_hash(seal_id, number, length, digest)
        start = (leaf_count + number) * _WITNESS_NODE_SIZE
        blob[start:start + _WITNESS_NODE_SIZE] = leaf
    pad_start = (leaf_count + page_count) * _WITNESS_NODE_SIZE
    pad_end = (leaf_count + leaf_count) * _WITNESS_NODE_SIZE
    blob[pad_start:pad_end] = _SEAL_PAD_LEAF * (leaf_count - page_count)
    for index in range(leaf_count - 1, 0, -1):
        left = bytes(blob[(2 * index) * 32:(2 * index + 1) * 32])
        right = bytes(blob[(2 * index + 1) * 32:(2 * index + 2) * 32])
        node = hashlib.sha256(left + right).digest()
        start = index * _WITNESS_NODE_SIZE
        blob[start:start + _WITNESS_NODE_SIZE] = node
    root = bytes(blob[_WITNESS_NODE_SIZE:2 * _WITNESS_NODE_SIZE])
    return root, bytes(blob)


def _witness_read_exact(witness, size):
    """Read exactly ``size`` bytes from a caller-provided binary file."""
    try:
        chunk = witness.read(size)
    except OSError as exc:
        raise WitnessMismatch('witness read failed') from exc
    if not isinstance(chunk, (bytes, bytearray)) or len(chunk) != size:
        raise WitnessMismatch('witness is truncated or unreadable')
    return bytes(chunk)


def _read_witness_header(witness):
    """Seek to the witness start and parse/validate its fixed header."""
    try:
        witness.seek(0, os.SEEK_SET)
    except (OSError, ValueError, AttributeError) as exc:
        raise WitnessMismatch('witness does not support seek') from exc
    raw = _witness_read_exact(witness, _WITNESS_HEADER_SIZE)
    try:
        (magic, version, flags, seal_id, block_size, logical_size,
         page_count, root) = _WITNESS_HEADER_STRUCT.unpack(
            raw[:_WITNESS_HEADER_STRUCT.size])
    except struct.error as exc:
        raise WitnessMismatch('invalid witness header') from exc
    if magic != _WITNESS_MAGIC or version != _WITNESS_VERSION \
            or flags != 0 or len(seal_id) != 16 or len(root) != 32:
        raise WitnessMismatch('invalid witness header')
    if (not 1 <= block_size <= MAX_BLOCK
            or logical_size > MAX_SEAL_LOGICAL_BYTES
            or page_count > MAX_SEAL_PAGES):
        raise WitnessMismatch('witness geometry is outside the supported limits')
    expected_pages = (
        0 if logical_size == 0
        else (logical_size + block_size - 1) // block_size)
    if page_count != expected_pages:
        raise WitnessMismatch('inconsistent witness geometry')
    return seal_id, block_size, logical_size, page_count, root


def _read_witness_record(witness, page_count, page):
    """Seek to one fixed-stride commitment record and parse it."""
    offset = (_WITNESS_HEADER_SIZE
              + page * _WITNESS_RECORD_SIZE)
    try:
        witness.seek(offset, os.SEEK_SET)
    except (OSError, ValueError, AttributeError) as exc:
        raise WitnessMismatch('witness does not support seek') from exc
    raw = _witness_read_exact(witness, _WITNESS_RECORD_SIZE)
    try:
        number, length, digest = _WITNESS_RECORD_STRUCT.unpack(raw)
    except struct.error as exc:
        raise WitnessMismatch('invalid witness commitment record') from exc
    if number != page or len(digest) != 32:
        raise WitnessMismatch('witness commitment record is inconsistent')
    if length < 0 or length > MAX_BLOCK:
        raise WitnessMismatch('witness commitment length is invalid')
    return number, length, digest


def _build_page_proof(witness, seal_id, page_count, root, page,
                       length, digest):
    """Extract the Merkle path for one page and encode its proof bytes."""
    leaf_count, depth = _seal_tree_depth(page_count)
    tree_offset = (_WITNESS_HEADER_SIZE
                    + page_count * _WITNESS_RECORD_SIZE)
    index = leaf_count + page
    accumulator = _seal_leaf_hash(seal_id, page, length, digest)
    siblings = []
    for _level in range(depth):
        sibling_index = index ^ 1
        offset = tree_offset + sibling_index * _WITNESS_NODE_SIZE
        try:
            witness.seek(offset, os.SEEK_SET)
        except (OSError, ValueError, AttributeError) as exc:
            raise WitnessMismatch('witness does not support seek') from exc
        sibling = _witness_read_exact(witness, _WITNESS_NODE_SIZE)
        siblings.append(sibling)
        if index & 1:
            accumulator = hashlib.sha256(sibling + accumulator).digest()
        else:
            accumulator = hashlib.sha256(accumulator + sibling).digest()
        index >>= 1
    if not hmac.compare_digest(accumulator, root):
        raise WitnessMismatch(
            'witness Merkle tree does not authenticate its header root')
    proof = _PROOF_HEADER_STRUCT.pack(
        _PROOF_MAGIC, _PROOF_VERSION, 0, seal_id,
        page, length, digest, len(siblings))
    proof += b''.join(siblings)
    if not proof or len(proof) > PROOF_LIMIT:
        raise WitnessMismatch('issued proof is empty or too long')
    # The witness read budget counts every payload byte returned by read();
    # this path uses at most header + one record + depth * 32 bytes.
    return proof


def _parse_receive_seal(seal, key):
    """Authenticate and parse the receiver's seal credential.

    Returns ``(seal_id, block_size, logical_size, page_count, root)`` or
    raises ``ValueError`` for any shape/authentication/geometry problem.
    """
    if type(seal) is not bytes or not seal:
        raise ValueError(
            'seal must be the non-empty bytes credential returned by '
            'PackedStream.seal_view')
    if len(seal) != _SEAL_CREDENTIAL_LEN:
        raise ValueError('seal has an invalid length')
    body = seal[:-_SEAL_MAC_LEN]
    mac = seal[-_SEAL_MAC_LEN:]
    expected_mac = hmac.new(
        key, _SEAL_MAC_DOMAIN + body, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError('seal could not be authenticated with key')
    try:
        (magic, version, flags, seal_id, block_size, logical_size,
         page_count, root) = _SEAL_BODY_STRUCT.unpack(body)
    except struct.error as exc:
        raise ValueError('invalid seal structure') from exc
    if magic != _SEAL_MAGIC or version != _SEAL_VERSION or flags != 0:
        raise ValueError('unsupported seal format version')
    if (len(seal_id) != 16 or len(root) != 32
            or not 1 <= block_size <= MAX_BLOCK
            or logical_size > MAX_SEAL_LOGICAL_BYTES
            or page_count > MAX_SEAL_PAGES):
        raise ValueError('seal geometry is outside the supported limits')
    expected_pages = (
        0 if logical_size == 0
        else (logical_size + block_size - 1) // block_size)
    if page_count != expected_pages:
        raise ValueError('seal geometry is internally inconsistent')
    return seal_id, block_size, logical_size, page_count, root


def _verify_receive_proof(seal_info, packet_page, data, proof):
    """Independently verify one packet against the authenticated seal.

    Raises :class:`VerifiedReceiveError` with ``reason='bad_proof'`` on any
    binding, length, digest, proof-shape or Merkle-root failure.
    """
    seal_id, block_size, logical_size, page_count, seal_root = seal_info
    header_size = _PROOF_HEADER_STRUCT.size
    if type(proof) is not bytes or len(proof) == 0 \
            or len(proof) > PROOF_LIMIT or len(proof) < header_size:
        raise VerifiedReceiveError('bad_proof', 'proof has an invalid length')
    try:
        (magic, version, flags, proof_seal_id, proof_page, proof_len,
         proof_digest, path_len) = _PROOF_HEADER_STRUCT.unpack_from(proof, 0)
    except struct.error as exc:
        raise VerifiedReceiveError('bad_proof', 'malformed proof') from exc
    if magic != _PROOF_MAGIC or version != _PROOF_VERSION or flags != 0:
        raise VerifiedReceiveError('bad_proof', 'unsupported proof format')
    if proof_seal_id != seal_id:
        raise VerifiedReceiveError(
            'bad_proof', 'proof belongs to a different sealing identity')
    if proof_page != packet_page:
        raise VerifiedReceiveError(
            'bad_proof', 'proof position does not match the packet page')
    if not isinstance(proof_digest, bytes) or len(proof_digest) != 32:
        raise VerifiedReceiveError('bad_proof', 'invalid proof commitment')
    geometry_len = (
        min(block_size, logical_size - packet_page * block_size)
        if packet_page < page_count else -1)
    if proof_len != geometry_len:
        raise VerifiedReceiveError(
            'bad_proof', 'proof page length disagrees with seal geometry')
    if type(data) is not bytes or len(data) != proof_len:
        raise VerifiedReceiveError(
            'bad_proof', 'packet data length does not match the sealed page')
    if hashlib.sha256(data).digest() != proof_digest:
        raise VerifiedReceiveError('bad_proof', 'page body digest mismatch')

    leaf_count, depth = _seal_tree_depth(page_count)
    if path_len != depth or len(proof) != header_size + depth * _WITNESS_NODE_SIZE:
        raise VerifiedReceiveError('bad_proof', 'Merkle path length mismatch')

    accumulator = _seal_leaf_hash(
        proof_seal_id, proof_page, proof_len, proof_digest)
    position = leaf_count + packet_page
    cursor = header_size
    for _level in range(depth):
        sibling = proof[cursor:cursor + _WITNESS_NODE_SIZE]
        cursor += _WITNESS_NODE_SIZE
        if len(sibling) != _WITNESS_NODE_SIZE:
            raise VerifiedReceiveError('bad_proof', 'truncated Merkle path')
        if position & 1:
            accumulator = hashlib.sha256(sibling + accumulator).digest()
        else:
            accumulator = hashlib.sha256(accumulator + sibling).digest()
        position >>= 1
    if not hmac.compare_digest(accumulator, seal_root):
        raise VerifiedReceiveError('bad_proof', 'proof does not bind to the seal root')


def _pwrite_all(fd, data, offset):
    """Write all of ``data`` at ``offset`` on a regular file descriptor."""
    view = memoryview(data)
    written_total = 0
    while written_total < len(data):
        written = os.pwrite(fd, view[written_total:], offset + written_total)
        if written <= 0:
            raise OSError('short write to receive staging file')
        written_total += written
    view.release()


def receive_verified(target, seal, key, *, first, count, packets):
    """Verify an out-of-order/retransmitted page batch and deliver one file.

    The receiver needs only the key, the key-authenticated ``seal`` returned
    by :meth:`PackedStream.seal_view` and the forward-only iterable of
    ``(page, data, proof)`` packets produced by
    :meth:`PackedStream.prove_page`; it opens no archive and no witness.

    ``[first, first + count)`` is a consecutive range of seal pages inside
    the sealed page count (``count=0`` delivers an empty file).  At most
    ``2 * count + 16`` packets are consumed, and *every* yielded packet is
    independently verified even after all required pages have arrived; the
    iterator is drained to normal completion.  Valid out-of-order delivery
    and retransmissions succeed; pages are laid out by sealed geometry in a
    single staging file in the target directory and atomically renamed into
    place only after the complete set is verified.  While paused, other
    processes keep seeing the old target (or absence).  Any rejection or
    iterator failure leaves the formal target untouched and removes every
    staging file.

    Returns the number of delivered bytes.  Contract/seal/key/range problems
    raise ``ValueError`` before any packet is fetched; packet-level failures
    raise :class:`VerifiedReceiveError` with ``reason`` in
    ``bad_packet``/``out_of_range``/``bad_proof``/``missing_pages``; an
    exception raised by the input iterator propagates unchanged.
    """
    PackedStream._check_seal_key(key)
    if type(first) is not int or isinstance(first, bool) or first < 0:
        raise ValueError(
            'first must be a nonnegative integer (booleans are not '
            'integers)')
    if type(count) is not int or isinstance(count, bool) or count < 0:
        raise ValueError(
            'count must be a nonnegative integer (booleans are not '
            'integers)')
    # Authenticate the seal before touching the packet iterable.
    seal_info = _parse_receive_seal(seal, key)
    _seal_id, block_size, logical_size, page_count, _root = seal_info
    if first + count > page_count:
        raise ValueError(
            f'requested page interval [{first}, {first + count}) is outside '
            f'the sealed {page_count} pages')

    if isinstance(target, (bytes, bytearray)):
        raise ValueError('target must be a str or path-like')
    try:
        target_path = os.fspath(target)
    except TypeError as exc:
        raise ValueError('target must be a file path') from exc
    if type(target_path) is not str or not target_path:
        raise ValueError('target path must be a non-empty path string')
    target_parent = os.path.dirname(os.path.abspath(target_path))
    if not os.path.isdir(target_parent):
        raise ValueError(
            f'target parent directory does not exist: {target_parent}')

    try:
        packet_iter = iter(packets)
    except TypeError as exc:
        raise ValueError('packets must be a forward-only iterable') from exc

    def sealed_page_length(page):
        return min(block_size, logical_size - page * block_size)

    delivered_bytes = sum(
        sealed_page_length(page)
        for page in range(first, first + count))
    packet_cap = 2 * count + RECEIVE_PACKET_OVERHEAD
    staging_path = os.path.join(
        target_parent,
        f'.{os.path.basename(target_path)}.recv-'
        f'{os.getpid()}-{os.urandom(8).hex()}.tmp')

    fd = None
    committed = False
    received = set()
    seen = 0
    try:
        fd = os.open(staging_path, os.O_RDWR | os.O_CREAT | os.O_EXCL,
                     0o600)
        for packet in packet_iter:
            seen += 1
            if seen > packet_cap:
                raise VerifiedReceiveError(
                    'bad_packet',
                    f'more than {packet_cap} packets for count={count}')
            if type(packet) is not tuple or len(packet) != 3:
                raise VerifiedReceiveError(
                    'bad_packet',
                    'each packet must be a (page, data, proof) triple')
            page, data, proof = packet
            if type(page) is not int or isinstance(page, bool):
                raise VerifiedReceiveError(
                    'bad_packet', 'packet page number must be an integer')
            if not isinstance(data, bytes):
                raise VerifiedReceiveError(
                    'bad_packet', 'packet data must be bytes')
            if not isinstance(proof, bytes):
                raise VerifiedReceiveError(
                    'bad_packet', 'packet proof must be bytes')
            if not (first <= page < first + count):
                raise VerifiedReceiveError(
                    'out_of_range',
                    f'page {page} is outside [{first}, {first + count})')
            # Every binding/length/digest/root check is independently done.
            _verify_receive_proof(seal_info, page, data, proof)
            offset = (page - first) * block_size
            _pwrite_all(fd, data, offset)
            received.add(page)

        missing = [page for page in range(first, first + count)
                   if page not in received]
        if missing:
            preview = missing[:8]
            raise VerifiedReceiveError(
                'missing_pages',
                f'{len(missing)} requested page(s) absent, e.g. {preview}')

        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(staging_path, target_path)
        committed = True
        return delivered_bytes
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if not committed:
            try:
                os.unlink(staging_path)
            except FileNotFoundError:
                pass
