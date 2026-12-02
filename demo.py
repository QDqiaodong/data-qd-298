import io
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from packed_stream import CorruptBlock, PackedStream


def _corrupt_block_body(path, number, payload):
    """Overwrite the real persisted body backing current block ``number``."""
    with closing(sqlite3.connect(path)) as db, db:
        tables = {
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")
        }
        if 'bodies' in tables:
            db.execute(
                'UPDATE bodies SET packed=? WHERE digest=('
                'SELECT vb.digest FROM version_blocks vb '
                'JOIN versions v ON v.id = vb.version_id '
                'WHERE v.is_current = 1 AND vb.number = ?)',
                (payload, number))
        else:  # original baseline layout
            db.execute('UPDATE blocks SET packed=? WHERE number=?',
                       (payload, number))


def exercise(path):
    archive = PackedStream(path, 4)
    assert archive.replace(io.BytesIO(b'abcdefghijk')) == 11
    archive = PackedStream(path, 4)
    cross_block = archive.read(2, 7)
    _corrupt_block_body(path, 1, b'bad compressed data')
    try:
        archive.read(2, 7)
    except CorruptBlock as error:
        return cross_block, str(error), archive.read(8, 3)
    raise AssertionError('damaged block was returned as readable')


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        assert exercise(Path(tmp) / 'stream.db') == (b'cdefghi', 'invalid block 1', b'ijk')
        print('cross_block=cdefghi damaged_block=1 unaffected_range=ijk')
