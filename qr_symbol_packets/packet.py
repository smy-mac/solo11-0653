"""Bounded QSP1 framing shared by all entry points."""
import struct
import zlib
from collections.abc import Sequence
from typing import NamedTuple

from .symbol import FormatError, decode_symbol, encode_symbol


class Record(NamedTuple):
    id: int
    matrix: tuple
    payload: bytes


def valid_id(identifier, previous):
    return type(identifier) is int and previous < identifier <= 0xffffffff


def write_all(sink, data):
    remaining = memoryview(data)
    while remaining:
        chunk = remaining[:16384]
        count = sink.write(chunk)
        if type(count) is not int or not 0 < count <= len(chunk):
            raise OSError('invalid write progress')
        remaining = remaining[count:]


def encode_packet(records, sink):
    """Write QSP1 from a sequence of (id, bytes) pairs."""
    if not isinstance(records, Sequence):
        raise FormatError('record_count')
    count = len(records)
    if count > 256:
        raise FormatError('record_count')
    checked = []
    previous = 0
    for index in range(count):
        item = records[index]
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise FormatError('record_shape')
        identifier, payload = item
        if not valid_id(identifier, previous):
            raise FormatError('record_id')
        if not isinstance(payload, bytes) or len(payload) > 18:
            raise FormatError('payload')
        checked.append((identifier, payload))
        previous = identifier
    count = len(checked)
    head = struct.pack('<4sBBHHH', b'QSP1', 21, 0, count, (count+15)//16, 0)
    write_all(sink, head)
    total_crc = zlib.crc32(head)
    for base in range(0, count, 16):
        block = checked[base:base+16]
        body = bytearray(struct.pack('<HH', len(block), 60*len(block)))
        for identifier, payload in block:
            matrix = encode_symbol(payload)
            packed = 0
            for row in matrix:
                for bit in row:
                    packed = packed << 1 | bit
            body.extend(struct.pack('<I', identifier))
            body.extend((packed << 7).to_bytes(56, 'big'))
        body.extend(struct.pack('<I', zlib.crc32(body)))
        write_all(sink, body)
        total_crc = zlib.crc32(body, total_crc)
    write_all(sink, struct.pack('<I', total_crc))


class Decoder:
    """Single-use incremental parser. finish() is the caller's EOF assertion."""
    def __init__(self):
        self.reset()

    def reset(self):
        self._state = 'magic'
        self._needed = 4
        self._pending = bytearray()
        self._records = []
        self._offset = self._pack_crc = self._block_crc = 0
        self._count = self._left = self._previous = self._id = 0

    def _next(self, state, size):
        self._state, self._needed = state, size

    def _terminal(self):
        self.reset()
        self._state = 'terminal'

    def _active(self):
        if self._state == 'terminal':
            raise FormatError('terminal')

    def feed(self, data):
        self._active()
        try:
            view = memoryview(data).cast('B')
            while view:
                if self._state == 'eof':
                    raise FormatError('trailing_data', self._offset)
                take = min(len(view), self._needed - len(self._pending))
                self._pending.extend(view[:take])
                view = view[take:]
                if len(self._pending) == self._needed:
                    field = self._pending
                    self._pending = bytearray()
                    self._consume(field)
                    self._offset += len(field)
        except Exception:
            self._terminal()
            raise

    def _consume(self, data):
        state, offset = self._state, self._offset
        value = int.from_bytes(data, 'little') if len(data) <= 4 else None
        if state != 'package_crc':
            self._pack_crc = zlib.crc32(data, self._pack_crc)
        if state in ('block_count', 'block_size', 'id', 'matrix'):
            self._block_crc = zlib.crc32(data, self._block_crc)
        if state == 'magic':
            if data != b'QSP1':
                raise FormatError('magic', offset)
            self._next('width', 1)
        elif state == 'width':
            if value != 21:
                raise FormatError('width', offset)
            self._next('reserved_byte', 1)
        elif state == 'reserved_byte':
            if value:
                raise FormatError('reserved', offset)
            self._next('count', 2)
        elif state == 'count':
            if value > 256:
                raise FormatError('record_count', offset)
            self._count = value
            self._next('blocks', 2)
        elif state == 'blocks':
            if value != (self._count + 15) // 16:
                raise FormatError('block_total', offset)
            self._next('reserved_word', 2)
        elif state == 'reserved_word':
            if value:
                raise FormatError('reserved', offset)
            self._after_block()
        elif state == 'block_count':
            if value != min(16, self._count - len(self._records)):
                raise FormatError('block_count', offset)
            self._left = value
            self._next('block_size', 2)
        elif state == 'block_size':
            if value != self._left * 60:
                raise FormatError('block_size', offset)
            self._next('id', 4)
        elif state == 'id':
            if not valid_id(value, self._previous):
                raise FormatError('record_id', offset)
            self._previous = self._id = value
            self._next('matrix', 56)
        elif state == 'matrix':
            if data[-1] & 127:
                raise FormatError('tail_bits', offset)
            bits = tuple(byte >> shift & 1 for byte in data for shift in range(7, -1, -1))
            matrix = tuple(bits[i:i+21] for i in range(0, 441, 21))
            try:
                payload = decode_symbol(matrix)
            except FormatError as error:
                raise FormatError(error.category, offset, error.detail) from None
            self._records.append(Record(self._id, matrix, payload))
            self._left -= 1
            self._next('id', 4) if self._left else self._next('block_crc', 4)
        elif state == 'block_crc':
            if value != self._block_crc:
                raise FormatError('block_crc', offset)
            self._after_block()
        elif state == 'package_crc':
            if value != self._pack_crc:
                raise FormatError('package_crc', offset)
            self._next('eof', 0)

    def _after_block(self):
        self._block_crc = 0
        if len(self._records) < self._count:
            self._next('block_count', 2)
        else:
            self._next('package_crc', 4)

    def finish(self):
        self._active()
        if self._state != 'eof':
            offset = self._offset + len(self._pending)
            self._terminal()
            raise FormatError('truncated', offset)
        records = tuple(self._records)
        self._terminal()
        return records
