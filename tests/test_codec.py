import io
import os
import select
from pathlib import Path
import struct
import sys
import zlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from qr_symbol_packets import Decoder, FormatError, decode_symbol, encode_packet, encode_symbol
from qr_symbol_packets.cli import execute
import reference as ref

GOLD = bytes.fromhex('51535031150001000100000001003c0001000000fe73fc13506eaabb75b5dba0aec16907faafe0070047d613e53da9dccb19d8882a8e803e2bfab3f05264baa70dd03daea4cb0558afe28f80226ee5a715249cd1')


def encoded(records):
    sink = io.BytesIO()
    encode_packet(records, sink)
    return sink.getvalue()


class Symbols(unittest.TestCase):
    def test_gold(self):
        self.assertEqual(ref.message(b'A').hex(), '401410ec11ec11ec11ec11ec11ec11ec11ec11ec')
        self.assertEqual(ref.parity(ref.message(b'A')).hex(), '4236621fb975610c')
        scores, reference = ref.canonical(b'A')
        self.assertEqual(scores, [291, 304, 340, 299, 361, 295, 334, 316])
        bits = f'{int.from_bytes(GOLD[20:76], "big"):0448b}'
        frozen = tuple(tuple(map(int, bits[i:i+21])) for i in range(0, 441, 21))
        self.assertEqual(reference, frozen)
        self.assertEqual(encode_symbol(b'A'), frozen)
        self.assertEqual(encoded([(1, b'A')]), GOLD)
        self.assertEqual(ref.frame([(1, b'A')]), GOLD)
        parser = Decoder()
        parser.feed(GOLD)
        self.assertEqual(parser.finish(), ((1, frozen, b'A'),))

    def test_reference_and_ties(self):
        masks = set()
        tied = False
        samples = [b'', bytes(range(240, 256))+b'\0\xff'] + [bytes([i]) for i in range(64)]
        for raw in samples:
            scores, grid = ref.canonical(raw)
            masks.add(scores.index(min(scores)))
            tied |= scores.count(min(scores)) > 1
            self.assertEqual(encode_symbol(raw), grid)
            self.assertEqual(decode_symbol(grid), raw)
        self.assertTrue(tied)
        self.assertGreater(len(masks), 4)

    def test_every_single_bit(self):
        _, grid = ref.canonical(b'A')
        broken = list(map(list, grid))
        for i in range(441):
            y, x = divmod(i, 21)
            broken[y][x] ^= 1
            with self.assertRaises(FormatError):
                decode_symbol(broken)
            broken[y][x] ^= 1

    def test_rechecks_after_rs(self):
        clean = ref.message(b'A')
        for index, value, category in [(0, 0x42, 'length'), (0, 0x50, 'mode'),
                                       (2, 0x11, 'terminator'), (3, 0x11, 'padding')]:
            altered = bytearray(clean)
            altered[index] = value
            with self.assertRaisesRegex(FormatError, category):
                decode_symbol(ref.candidate(altered, 0))
        with self.assertRaisesRegex(FormatError, 'noncanonical_mask'):
            decode_symbol(ref.candidate(clean, 1))
        bad = list(map(list, encode_symbol(b'')))
        bad[0][0] = True
        with self.assertRaisesRegex(FormatError, 'matrix_bit'):
            decode_symbol(bad)
        with self.assertRaisesRegex(FormatError, 'matrix_shape'):
            decode_symbol([bad[0]]*22)


class Packets(unittest.TestCase):
    def test_all_cuts_and_prefixes(self):
        for cut in range(len(GOLD)+1):
            a, b = Decoder(), Decoder()
            a.feed(GOLD[:cut])
            for chunk in GOLD:
                self.assertIsNone(b.feed(bytes([chunk])))
            a.feed(GOLD[cut:])
            self.assertEqual(a.finish(), b.finish())
            with self.assertRaisesRegex(FormatError, 'terminal'):
                a.feed(b'')
            if cut < len(GOLD):
                a.reset()
                a.feed(GOLD[:cut])
                with self.assertRaisesRegex(FormatError, f'^truncated at {cut}$'):
                    a.finish()

    def test_blocks_and_short_write(self):
        class Short(io.BytesIO):
            def write(self, part):
                return super().write(part[:3])

        for records in ([], [(i+1, bytes([i])) for i in range(19)]):
            sink = Short()
            encode_packet(records, sink)
            self.assertEqual(sink.getvalue(), ref.frame(records))
            decoder = Decoder()
            decoder.feed(sink.getvalue())
            self.assertEqual([(r.id, r.payload) for r in decoder.finish()], records)
        with patch.object(Short, 'write', return_value=0):
            with self.assertRaises(OSError):
                encode_packet([], Short())
        with patch('qr_symbol_packets.packet.encode_symbol', side_effect=AssertionError):
            with self.assertRaisesRegex(FormatError, 'record_id'):
                encode_packet([(1, b'A'), (True, b'B')], Short())
            with self.assertRaisesRegex(FormatError, 'record_count'):
                encode_packet([(1, b'A')]*257, Short())

    def test_malformed_and_reset(self):
        cases = []
        for at, val, category in [(0, 0, 'magic'), (4, 255, 'width'), (5, 1, 'reserved'),
                                  (7, 2, 'record_count at 6'), (8, 2, 'block_total'),
                                  (10, 1, 'reserved'), (12, 2, 'block_count'),
                                  (14, 59, 'block_size'), (16, 0, 'record_id'),
                                  (20, GOLD[20]^128, 'fixed_pattern'),
                                  (75, GOLD[75]|1, 'tail_bits')]:
            altered = bytearray(GOLD)
            altered[at] = val
            cases.append((ref.repair_single_block(altered), category))
        for second_id in (1, 2):
            altered = bytearray(ref.frame([(2, b'A'), (3, b'B')]))
            altered[76] = second_id
            cases.append((ref.repair_single_block(altered), 'record_id at 76'))
        bad_crc = bytearray(GOLD)
        bad_crc[76] ^= 1
        bad_crc[-4:] = struct.pack('<I', zlib.crc32(bad_crc[:-4]))
        cases.extend([(bad_crc, 'block_crc at 76'), (GOLD[:-1]+b'\0', 'package_crc at 80'),
                      (GOLD+b'junk', 'trailing_data at 84')])
        decoder = Decoder()
        for wire, category in cases:
            with self.subTest(category=category):
                with self.assertRaisesRegex(FormatError, category):
                    decoder.feed(wire)
                with self.assertRaisesRegex(FormatError, 'terminal'):
                    decoder.finish()
                decoder.reset()
                decoder.feed(GOLD)
                self.assertEqual(decoder.finish()[0].payload, b'A')
                decoder.reset()


class EntryPoints(unittest.TestCase):
    def test_cli_stdin_short_read(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)/'result.raw'
            reader, writer = os.pipe()
            wrapper = """import os, sys
from qr_symbol_packets import cli
read = cli.StandardInput.read
fd = int(sys.argv.pop(1))
def observe(self, size):
    result = read(self, size)
    if result:
        if len(result) != 1:
            raise AssertionError('pipe input was not a short read')
        os.write(fd, b'R')
    return result
cli.StandardInput.read = observe
raise SystemExit(cli.main())
"""
            python = sys.executable or os.readlink('/proc/self/exe')
            try:
                with subprocess.Popen([python, '-B', '-c', wrapper, str(writer),
                                       'decode', '-', '-o', str(target)], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      pass_fds=(writer,), bufsize=0) as process:
                    try:
                        for value in GOLD:
                            self.assertEqual(process.stdin.write(bytes([value])), 1)
                            self.assertTrue(select.select([reader], [], [], 2)[0])
                            self.assertEqual(os.read(reader, 1), b'R')
                        self.assertFalse(target.exists())  # CRC complete, but stdin still open.
                        process.stdin.close()
                        process.stdin = None
                        stdout, stderr = process.communicate(timeout=10)
                    finally:
                        if process.poll() is None:
                            process.kill()
            finally:
                os.close(reader)
                os.close(writer)
            self.assertEqual(process.returncode, 0, stderr)
            self.assertIn(b'raw_sha256', stdout)
            self.assertEqual(target.read_bytes(), b'\x01\0\x01\0\0\0\x01A')

    def test_bad_input_and_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target, link = (Path(directory)/name for name in ('source', 'target', 'link'))
            target.write_bytes(b'old')
            source.write_bytes(GOLD[:-1])
            with self.assertRaisesRegex(FormatError, 'truncated at 83'):
                execute('decode', str(source), str(target))
            self.assertEqual(target.read_bytes(), b'old')
            source.write_bytes(GOLD)
            link.symlink_to(target)
            with self.assertRaisesRegex(FormatError, 'target_type'):
                execute('decode', str(source), str(link))
            with self.assertRaisesRegex(FormatError, 'target_type'):
                execute('decode', str(source), directory)
            link.unlink()
            os.link(source, link)
            with self.assertRaisesRegex(FormatError, 'same_file'):
                execute('decode', str(source), str(link))

    def test_publish_after_directory_sync_failure(self):
        import errno
        from qr_symbol_packets import cli
        with tempfile.TemporaryDirectory() as directory:
            source, target = (Path(directory)/name for name in ('source', 'target'))
            source.write_bytes(GOLD)
            with patch.object(cli.os, 'fsync', side_effect=[None, OSError(errno.EIO, 'sync')]):
                with self.assertRaisesRegex(FormatError, 'publication_unconfirmed'):
                    execute('decode', str(source), str(target))
            self.assertEqual(target.read_bytes(), b'\x01\0\x01\0\0\0\x01A')

    def test_stalled_stdin_deadline_and_raw_bounds(self):
        from qr_symbol_packets import cli
        with patch.object(cli.select, 'select', return_value=([], [], [])):
            with self.assertRaisesRegex(FormatError, 'input_timeout'):
                cli.StandardInput().read(1)
        for data, diagnosis in ((b'\x01', 'truncated at 1'),
                                (b'\x01\x01', 'record_count at 0'),
                                (b'\x01\0\x01\0\0\0\x13', 'length at 6'),
                                (b'\0\0x', 'trailing_data at 2')):
            with self.assertRaisesRegex(FormatError, diagnosis):
                cli.read_raw(io.BytesIO(data))

    def test_max_size(self):
        records = [(i+1, bytes([i])*18) for i in range(256)]
        wire = encoded(records)
        self.assertEqual(len(wire), 15504)
        parser = Decoder()
        parser.feed(memoryview(wire))
        self.assertEqual([(r.id, r.payload) for r in parser.finish()], records)
        parser.reset()
        with self.assertRaisesRegex(FormatError, 'trailing_data at 15504'):
            parser.feed(wire + bytes(65536))
