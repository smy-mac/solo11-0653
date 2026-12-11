"""RAW framing, streaming CLI and local atomic publication."""
import argparse
import fcntl
import hashlib
import json
import os
import select
import stat
import struct
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from .packet import Decoder, encode_packet, valid_id, write_all
from .symbol import FormatError


class Reader:
    def __init__(self, source):
        self.source = source
        self.offset = 0

    def take(self, size):
        result = bytearray()
        while len(result) < size:
            part = self.source.read(size - len(result))
            if not part:
                raise FormatError('truncated', self.offset)
            result.extend(part)
            self.offset += len(part)
        return result

    def integer(self, size):
        return int.from_bytes(self.take(size), 'little')


def read_raw(source):
    reader = Reader(source)
    count = reader.integer(2)
    if count > 256:
        raise FormatError('record_count', 0)
    previous = 0
    records = []
    for _ in range(count):
        offset = reader.offset
        identifier = reader.integer(4)
        if not valid_id(identifier, previous):
            raise FormatError('record_id', offset)
        length = reader.integer(1)
        if length > 18:
            raise FormatError('length', offset + 4)
        records.append((identifier, bytes(reader.take(length))))
        previous = identifier
    if source.read(1):
        raise FormatError('trailing_data', reader.offset)
    return records


def raw_chunks(records):
    yield struct.pack('<H', len(records))
    for identifier, payload in records:
        yield struct.pack('<IB', identifier, len(payload)) + payload


def read_packet(source):
    decoder = Decoder()
    while chunk := source.read(4096):
        decoder.feed(chunk)
    return [(record.id, record.payload) for record in decoder.finish()]


class StandardInput:
    def __init__(self):
        self.fd = sys.stdin.fileno()
        self.deadline = time.monotonic() + 60

    def read(self, size):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
            raise FormatError('input_timeout')
        return os.read(self.fd, size)

    def fileno(self):
        return self.fd


@contextmanager
def open_input(name):
    if name == '-':
        yield StandardInput()
    else:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb', buffering=0) as source:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise FormatError('input_type')
            yield source


def inspect_target(directory, name, identity):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise FormatError('target_type')
    if (info.st_dev, info.st_ino) == identity:
        raise FormatError('same_file')


def clear_staging(directory, name, identity):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    # The exact name is reserved, and only our private regular-file shape is removed.
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o077
            or (info.st_dev, info.st_ino) == identity):
        raise FormatError('staging_conflict')
    os.unlink(name, dir_fd=directory)


def publish(destination, source, produce, *, after_write=None):
    path = Path(destination)
    if path.name.startswith('.qsp1-') or not path.name:
        raise FormatError('target_name')
    tag = hashlib.sha256(os.fsencode(path.name)).hexdigest()
    stem = '.qsp1-' + tag
    staging = stem + '.part'
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        lock = os.open(stem + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=directory)
        try:
            info = os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise FormatError('lock_type')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise FormatError('busy') from None
            info = os.fstat(source.fileno())
            identity = (info.st_dev, info.st_ino)
            inspect_target(directory, path.name, identity)
            clear_staging(directory, staging, identity)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            fd = os.open(staging, flags, 0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, 'wb', buffering=0) as sink:
                    result = produce(sink)
                    if after_write is not None:
                        after_write()
                    os.fsync(sink.fileno())
                inspect_target(directory, path.name, identity)
                os.replace(staging, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            except BaseException:
                os.unlink(staging, dir_fd=directory)
                raise
            try:
                os.fsync(directory)
            except OSError as error:
                raise FormatError('publication_unconfirmed', detail=str(error)) from error
            return result
        finally:
            os.close(lock)
    finally:
        os.close(directory)


def execute(operation, input_name, destination=None, *, after_write=None):
    with open_input(input_name) as source:
        def run(sink):
            records = read_raw(source) if operation == 'encode' else read_packet(source)
            if operation == 'encode':
                encode_packet(records, sink)
            checksum = hashlib.sha256()
            for chunk in raw_chunks(records):
                checksum.update(chunk)
                if operation == 'decode':
                    write_all(sink, chunk)
            return {'records': len(records), 'raw_sha256': checksum.hexdigest()}

        if operation == 'verify':
            return run(None)
        return publish(destination, source, run, after_write=after_write)


def main():
    parser = argparse.ArgumentParser(description='QSP1 offline symbol packets')
    commands = parser.add_subparsers(dest='operation', required=True)
    for operation in ('encode', 'decode', 'verify'):
        command = commands.add_parser(operation)
        command.add_argument('input')
        if operation != 'verify':
            command.add_argument('-o', required=True)
    args = parser.parse_args()
    try:
        result = execute(args.operation, args.input, getattr(args, 'o', None))
    except FormatError as error:
        print(error, file=sys.stderr)
        return 1
    except OSError as error:
        print(f'io_error: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0
