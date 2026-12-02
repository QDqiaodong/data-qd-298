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
"""

import hashlib
import re
import sqlite3
import zlib
from contextlib import closing, contextmanager

MAX_BLOCK = 1024 * 1024
MAX_HOLDS = 8
MAX_EDIT_ITEMS = 16_384
MAX_PUBLISH_BLOCKS = 8_192
NAME_RE = re.compile(r'[A-Za-z0-9._-]{1,64}\Z')


class CorruptBlock(OSError):
    """A required block body is missing or fails its length/checksum check."""


class CapacityExceeded(Exception):
    """The final versions need more distinct block bodies than ``max_bodies``."""

    def __init__(self, limit, needed):
        self.limit = limit
        self.needed = needed
        super().__init__(
            f'block body capacity exceeded: {needed} distinct bodies required, '
            f'limit is {limit}')


class PackedStream:
    def __init__(self, path, block_size=65536):
        if type(block_size) is not int or not 1 <= block_size <= MAX_BLOCK:
            raise ValueError('invalid block size')
        self.path = path
        self.block_size = block_size
        with self._db(write=True) as db:
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")
            }
            self._create_tables(db)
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
                   'schema_version INTEGER NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS bodies ('
                   'digest BLOB PRIMARY KEY, '
                   'length INTEGER NOT NULL, '
                   'packed BLOB NOT NULL)')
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
            yield db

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
                digest = hashlib.sha256(data).digest()
                db.execute(
                    'INSERT INTO bodies(digest, length, packed) '
                    'VALUES (?, ?, ?) ON CONFLICT(digest) DO UPDATE SET '
                    'length=excluded.length, packed=excluded.packed',
                    (digest, len(data), zlib.compress(data)))
                db.execute(
                    'INSERT INTO version_blocks(version_id, number, length, '
                    'digest) VALUES (?, ?, ?, ?)',
                    (version_id, number, len(data), digest))
                total += len(data)
                number += 1
                if len(data) < self.block_size:
                    break
            db.execute('UPDATE versions SET size=? WHERE id=?',
                       (total, version_id))
        return total

    # ------------------------------------------------------------------
    # Verified block decoding
    # ------------------------------------------------------------------
    @staticmethod
    def _unpack(number, row, expected):
        if row is None:
            raise CorruptBlock(f'missing block {number}')
        digest, packed = row
        if not isinstance(digest, bytes) or not isinstance(packed, bytes):
            raise CorruptBlock(f'invalid block {number}')
        inflater = zlib.decompressobj()
        try:
            data = inflater.decompress(packed, expected + 1)
        except zlib.error as error:
            raise CorruptBlock(f'invalid block {number}') from error
        if (len(data) != expected or not inflater.eof or inflater.unused_data
                or hashlib.sha256(data).digest() != digest):
            raise CorruptBlock(f'invalid block {number}')
        return data

    def _load_block(self, db, number, commitment):
        expected, digest = commitment
        row = db.execute('SELECT packed FROM bodies WHERE digest=?',
                         (digest,)).fetchone()
        return self._unpack(number, (digest, row[0]) if row else None,
                            expected)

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
                        row = conn.execute(
                            'SELECT packed FROM bodies WHERE digest=?',
                            (old_digest,)).fetchone()
                        old_data = self._unpack(
                            number, (old_digest, row[0]) if row else None,
                            old_len)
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
                                row = conn.execute(
                                    'SELECT packed FROM bodies WHERE digest=?',
                                    (old_digest,)).fetchone()
                                old_data = self._unpack(
                                    number,
                                    (old_digest, row[0]) if row else None,
                                    old_len)
                            src_lo = abs_start - number * self.block_size
                            src_hi = abs_end - number * self.block_size
                            buffer[run_start:run_end] = old_data[src_lo:src_hi]
                        block_data = bytes(buffer)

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
            row = db.execute(
                'SELECT packed FROM bodies WHERE digest=?',
                (digest,)).fetchone()
            healthy = False
            if row is not None:
                try:
                    self._unpack(block, (digest, row[0]), expected)
                    healthy = True
                except CorruptBlock:
                    healthy = False
            if healthy:
                return False
            db.execute(
                'INSERT INTO bodies(digest, length, packed) '
                'VALUES (?, ?, ?) ON CONFLICT(digest) DO UPDATE SET '
                'length=excluded.length, packed=excluded.packed',
                (digest, expected, zlib.compress(data)))
            return True
