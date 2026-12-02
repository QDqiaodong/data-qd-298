import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import exercise
from packed_stream import PackedStream


class PackedStreamTests(unittest.TestCase):
    def test_requested_blocks_are_checked_and_other_ranges_remain_readable(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp) / 'stream.db'), (b'cdefghi', 'invalid block 1', b'ijk'))

    def test_failed_replacement_retains_the_prior_stream(self):
        class InterruptedInput(io.BytesIO):
            def read(self, size):
                if self.tell() == 4:
                    raise OSError('synthetic source disconnected')
                return super().read(size)

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'stream.db'
            archive = PackedStream(path, 4)
            archive.replace(io.BytesIO(b'original'))
            with self.assertRaisesRegex(OSError, 'disconnected'):
                archive.replace(InterruptedInput(b'replacement'))
            archive = PackedStream(path, 4)
            self.assertEqual(archive.read(0, 8), b'original')
            self.assertEqual(archive.read(8, 0), b'')
            with self.assertRaises(ValueError):
                archive.read(8, 1)

    def test_short_reads_are_assembled_into_full_blocks(self):
        class ShortInput(io.BytesIO):
            def read(self, size):
                return super().read(min(size, 1))

        with TemporaryDirectory() as tmp:
            archive = PackedStream(Path(tmp) / 'stream.db', 4)
            self.assertEqual(archive.replace(ShortInput(b'12345')), 5)
            self.assertEqual(archive.read(1, 4), b'2345')
