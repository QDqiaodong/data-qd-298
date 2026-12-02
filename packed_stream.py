"""SQLite-backed compressed streams with verified random access."""
import hashlib
import sqlite3
import zlib
from contextlib import closing, contextmanager


MAX_BLOCK = 1024 * 1024


class CorruptBlock(OSError):
    pass


class PackedStream:
    def __init__(self, path, block_size=65536):
        if type(block_size) is not int or not 1 <= block_size <= MAX_BLOCK:
            raise ValueError('invalid block size')
        self.path, self.block_size = path, block_size
        with self._db(write=True) as db:
            db.execute('CREATE TABLE IF NOT EXISTS layout (id INTEGER PRIMARY KEY CHECK(id=1), '
                       'block_size INTEGER NOT NULL, size INTEGER NOT NULL)')
            db.execute('INSERT OR IGNORE INTO layout VALUES (1,?,0)', (block_size,))
            if db.execute('SELECT block_size FROM layout').fetchone() != (block_size,):
                raise ValueError('block size differs from existing archive')
            db.execute('CREATE TABLE IF NOT EXISTS blocks (number INTEGER PRIMARY KEY, '
                       'digest BLOB NOT NULL, packed BLOB NOT NULL)')

    @contextmanager
    def _db(self, *, write=False):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    def replace(self, source):
        """Replace the stream using a buffered binary input with read(size)."""
        total = 0
        number = 0
        with self._db(write=True) as db:
            db.execute('DELETE FROM blocks')
            while True:
                data = bytearray()
                while len(data) < self.block_size:
                    needed = self.block_size - len(data)
                    part = source.read(needed)
                    if not isinstance(part, bytes) or len(part) > needed:
                        raise ValueError('expected binary source respecting read size')
                    if not part:
                        break
                    data.extend(part)
                if not data:
                    break
                db.execute('INSERT INTO blocks VALUES (?,?,?)',
                           (number, hashlib.sha256(data).digest(), zlib.compress(data)))
                total += len(data)
                number += 1
                if len(data) < self.block_size:
                    break
            db.execute('UPDATE layout SET size=? WHERE id=1', (total,))
        return total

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

    def read(self, offset, length):
        if type(offset) is not int or type(length) is not int or min(offset, length) < 0:
            raise ValueError('expected nonnegative byte range')
        with self._db() as db:
            size = db.execute('SELECT size FROM layout').fetchone()[0]
            if offset > size or length > size - offset:
                raise ValueError('range exceeds the logical stream')
            if length == 0:
                return b''
            first, skip = divmod(offset, self.block_size)
            last = (offset + length - 1) // self.block_size
            result = bytearray()
            for number in range(first, last + 1):
                row = db.execute('SELECT digest,packed FROM blocks WHERE number=?', (number,)).fetchone()
                expected = min(self.block_size, size - number * self.block_size)
                data = self._unpack(number, row, expected)
                start = skip if number == first else 0
                result.extend(data[start:start + length - len(result)])
            return bytes(result)
