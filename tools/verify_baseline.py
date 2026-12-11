"""Offline correctness, SIGKILL recovery and per-worker resource measurement."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import py_compile
import random
import select
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / 'tests'))
import qr_symbol_packets
from qr_symbol_packets import FormatError
from qr_symbol_packets.cli import execute
import reference

PYTHON = sys.executable or os.readlink('/proc/self/exe')
CLI = [PYTHON, '-B', '-m', 'qr_symbol_packets']
SEED = 74531


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False)


def cgroup(name):
    try:
        return (Path('/sys/fs/cgroup') / name).read_text().strip()
    except OSError:
        return 'unknown'


def environment():
    return {'node': platform.node(), 'architecture': platform.machine(),
            'execution_platform': platform.platform(), 'kernel': sys.platform,
            'host_platform': os.environ.get('BASELINE_HOST_PLATFORM', 'unknown'),
            'image_id': os.environ.get('BASELINE_IMAGE_ID', 'unknown'),
            'python': platform.python_version(), 'python_executable': PYTHON,
            'cpu_max': cgroup('cpu.max'), 'memory_max_bytes': cgroup('memory.max'),
            'pids_max': cgroup('pids.max'),
            'network_disabled': os.environ.get('CODEX_SANDBOX_NETWORK_DISABLED', 'unknown'),
            'network_interfaces': sorted(os.listdir('/sys/class/net'))
            if Path('/sys/class/net').is_dir() else 'unknown',
            'module_path': str(Path(qr_symbol_packets.__file__).resolve())}


class Baseline:
    def __init__(self, directory):
        self.directory = directory
        self.deadline = time.monotonic() + 600
        self.logs = []

    def log(self, record):
        self.logs.append(record)
        line = dump(record)
        with (self.directory / 'capture.jsonl').open('a') as sink:
            print(line, file=sink)
        print(line, flush=True)

    def remaining(self, limit):
        remaining = min(limit, self.deadline - time.monotonic())
        require(remaining > 0, 'suite timeout')
        return remaining

    def command(self, args, *, expected=0):
        try:
            result = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=self.remaining(90))
        except subprocess.TimeoutExpired as error:
            self.log({'command': args, 'status': 'timeout',
                      'stdout': (error.stdout or b'').decode(errors='replace'),
                      'stderr': (error.stderr or b'').decode(errors='replace')})
            raise
        self.log({'command': args, 'status': result.returncode,
                  'stdout': result.stdout.decode(), 'stderr': result.stderr.decode()})
        require(result.returncode == expected, f'command failed: {args}')
        return result

    def build_and_test(self):
        compiled = []
        for subtree in ('qr_symbol_packets', 'tests', 'tools'):
            for script in sorted((ROOT / subtree).glob('*.py')):
                relative = script.relative_to(ROOT)
                py_compile.compile(str(script), str(self.directory / (str(relative)+ 'c')),
                                   doraise=True)
                compiled.append(str(relative))
        self.log({'compiled': compiled})
        self.command([PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests'])

    def recover(self, operation):
        path = self.directory / ('recovery-' + operation)
        path.mkdir()
        original = b'\x01\0\x01\0\0\0\x01A'
        packet = reference.frame([(1, b'A')])
        before, after = (original, packet) if operation == 'encode' else (packet, original)
        source, target = path / 'input', path / 'target'
        source.write_bytes(before)
        target.write_bytes(b'previous published output')
        read_end, write_end = os.pipe()
        code = '''import os, select, sys
from qr_symbol_packets.cli import execute
fd = int(sys.argv[4])
def pause_after_write():
    os.write(fd, b'W')
    select.select([], [], [], 45)
    raise RuntimeError('controller did not kill worker')
execute(*sys.argv[1:4], after_write=pause_after_write)
'''
        args = [PYTHON, '-B', '-c', code, operation, str(source), str(target), str(write_end)]
        process = None
        try:
            process = subprocess.Popen(args, cwd=ROOT, pass_fds=(write_end,),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            require(select.select([read_end], [], [], self.remaining(10))[0]
                    and os.read(read_end, 1) == b'W', 'no staging write barrier')
            parts = list(path.glob('.qsp1-*.part'))
            require(len(parts) == 1 and parts[0].read_bytes() == after, 'staging bytes')
            require(target.read_bytes() == b'previous published output', 'early publication')
            busy = self.command(CLI + [operation, str(source), '-o', str(target)], expected=1)
            require(busy.stderr == b'busy\n', 'wrong contention error')
        finally:
            os.close(read_end)
            os.close(write_end)
            if process is not None:
                process.kill()
                out, err = process.communicate(timeout=10)
                self.log({'command': args, 'pid': process.pid, 'status': process.returncode,
                          'stdout': out.decode(), 'stderr': err.decode()})
        require(process.returncode == -signal.SIGKILL, 'missing SIGKILL status')
        require(target.read_bytes() == b'previous published output', 'old output changed')
        require(parts[0].exists(), 'missing orphan stage')
        result = self.command(CLI + [operation, str(source), '-o', str(target)])
        require(json.loads(result.stdout) == {'records': 1, 'raw_sha256': sha(original)}, 'CLI summary')
        require(not parts[0].exists() and target.read_bytes() == after, 'recovery publication')
        self.log({'recovery': operation, 'verified_staging_sha256': sha(after),
                  'retained_old_bytes': True, 'orphan_reclaimed': True})

    def round(self, number, inputs):
        begin_read, begin_write = os.pipe()
        ready_read, ready_write = os.pipe()
        pids = {}
        outstanding = set()
        results = {}
        try:
            for worker, cases in enumerate(inputs):
                directory = self.directory / f'round-{number}-worker-{worker}'
                directory.mkdir()
                for index, case in enumerate(cases):
                    (directory / f'{index}.in').write_bytes(case['raw'])
                pid = os.fork()
                if pid == 0:
                    os.close(begin_write)
                    os.close(ready_read)
                    worker_entry(directory, begin_read, ready_write)
                pids[pid] = (worker, directory)
                outstanding.add(pid)
            os.close(ready_write)
            ready_write = None
            end = time.monotonic() + self.remaining(90)
            ready = b''
            while len(ready) != len(inputs):
                require(select.select([ready_read], [], [], max(0, end-time.monotonic()))[0],
                        'workers did not reach start barrier')
                data = os.read(ready_read, len(inputs)-len(ready))
                require(data, 'worker failed before barrier')
                ready += data
            start = time.monotonic()
            os.close(begin_write)
            begin_write = None
            while outstanding:
                require(time.monotonic() < end, 'round timeout')
                for pid in tuple(outstanding):
                    exited, status, usage = os.wait4(pid, os.WNOHANG)
                    if exited:
                        outstanding.remove(pid)
                        results[pid] = {'status': os.waitstatus_to_exitcode(status),
                                        'ru_maxrss': usage.ru_maxrss}
                if outstanding:
                    time.sleep(0.005)
        finally:
            for fd in (begin_read, begin_write, ready_read, ready_write):
                if fd is not None:
                    os.close(fd)
            for pid in outstanding:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            for pid in outstanding:
                _, status, usage = os.wait4(pid, 0)
                results[pid] = {'status': os.waitstatus_to_exitcode(status),
                                'ru_maxrss': usage.ru_maxrss}
            for pid, (worker, directory) in pids.items():
                streams = {}
                for stream in ('stdout', 'stderr'):
                    path = directory / stream
                    streams[stream] = path.read_text() if path.exists() else ''
                self.log({'round': number, 'worker': worker, 'pid': pid,
                          **results[pid], **streams})
        intervals = []
        for pid, (worker, directory) in pids.items():
            require(results[pid]['status'] == 0, 'worker failed')
            intervals.append(json.loads((directory / 'timing.json').read_text()))
            for i, case in enumerate(inputs[worker]):
                require((directory / f'{i}.raw').read_bytes() == case['raw'], 'RAW differs')
                require((directory / f'{i}.qsp').read_bytes() == case['packet'], 'QSP differs')
                require((directory / f'{i}.bad').read_bytes() == case['bad'], 'mutation differs')
        require(max(pair[0] for pair in intervals) < min(pair[1] for pair in intervals),
                'worker intervals do not overlap')
        seconds = max(pair[1] for pair in intervals) - start
        maximum = max(result['ru_maxrss'] for result in results.values())
        self.log({'round': number, 'release': start, 'intervals': intervals,
                  'seconds': seconds, 'max_raw_rss': maximum})
        return seconds, maximum


def mutate(packet, index):
    # Top-left is a finder cell, bottom-right is the first data cell.
    x, y = (0, 0) if index % 2 == 0 else (20, 20)
    bit = y * 21 + x
    changed = bytearray(packet)
    changed[20 + bit // 8] ^= 128 >> (bit % 8)
    return bytes(reference.repair_single_block(changed)), [x, y]


def make_inputs():
    rng = random.Random(SEED)
    groups = []
    for _ in range(2):
        group = []
        for index in range(4):
            records = []
            raw = bytearray(b'\x10\0')
            for i in range(16):
                length = (0, 1, 9, 18)[i % 4]
                payload = (b'\x80' * length, bytes(range(length)), rng.randbytes(length))[i % 3]
                records.append((i+1, payload))
                raw.extend(struct.pack('<IB', i+1, length) + payload)
            packet = reference.frame(records)
            bad, location = mutate(packet, index)
            group.append({'raw': bytes(raw), 'packet': packet, 'bad': bad, 'location': location})
        groups.append(group)
    return groups


def worker_entry(directory, gate, ready):
    import traceback
    with (directory / 'stdout').open('w') as out, (directory / 'stderr').open('w') as err:
        try:
            os.dup2(out.fileno(), 1)
            os.dup2(err.fileno(), 2)
            os.write(ready, b'R')
            os.close(ready)
            require(select.select([gate], [], [], 90)[0] and os.read(gate, 1) == b'',
                    'invalid start gate')
            os.close(gate)
            start = time.monotonic()
            for i in range(4):
                raw, packet, decoded, bad = (directory / f'{i}.{ext}'
                                             for ext in ('in', 'qsp', 'raw', 'bad'))
                encoded = execute('encode', str(raw), str(packet))
                restored = execute('decode', str(packet), str(decoded))
                require(encoded == restored and encoded['records'] == 16, 'worker summaries')
                modified, location = mutate(packet.read_bytes(), i)
                bad.write_bytes(modified)
                try:
                    execute('verify', str(bad))
                except FormatError as error:
                    expected = 'fixed_pattern' if i % 2 == 0 else 'reed_solomon'
                    require(error.category == expected and error.offset == 20, 'wrong mutation rejection')
                    print(dump({'packet': i, 'mutation': location, 'rejection': str(error), **encoded}),
                          file=out, flush=True)
                else:
                    raise RuntimeError('damaged object accepted')
            end = time.monotonic()
            (directory / 'timing.json').write_text(dump([start, end]))
        except BaseException:
            traceback.print_exc(file=err)
            err.flush()
            os._exit(1)
        os._exit(0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    # Retain captures even on failure, and stream them to the caller as they occur.
    directory = args.report_dir or Path(tempfile.mkdtemp(prefix='qsp-baseline-'))
    directory = directory.resolve()
    require(not directory.is_relative_to(ROOT), 'report directory must be outside source')
    directory.mkdir(parents=True, exist_ok=True)
    require(not any(directory.iterdir()), 'report directory must be empty')
    baseline = Baseline(directory)
    env = environment()
    baseline.log({'environment': env, 'invocation': [PYTHON, '-B', *sys.argv]})
    require(Path(env['module_path']).parent == ROOT / 'qr_symbol_packets', 'foreign import')
    require(sys.platform in ('linux', 'darwin'), 'unknown wait4 RSS units')
    baseline.build_and_test()
    baseline.recover('encode')
    baseline.recover('decode')
    inputs = make_inputs()
    sample = [[{'raw_bytes': len(c['raw']), 'raw_sha256': sha(c['raw']),
                'packet_sha256': sha(c['packet']), 'mutated_sha256': sha(c['bad']),
                'mutation': c['location']} for c in group] for group in inputs]
    readings = [baseline.round(i, inputs) for i in range(4)]
    seconds = [pair[0] for pair in readings[1:]]
    rss = max(pair[1] for pair in readings[1:]) / (1024 if sys.platform == 'darwin' else 1)
    require(all(math.isfinite(n) and n > 0 for n in [rss, *seconds]) and
            all(pair[1] > 0 for pair in readings[1:]), 'missing measurement')
    baseline.remaining(600)
    report = {'kind': 'systems-baseline-v1', 'environment': env,
              'workload': {'records': 128, 'concurrency': 2, 'warmup': 1, 'repetitions': 3, 'seed': SEED,
                           'packets_per_worker': 4, 'symbols_per_packet': 16,
                           'length_cycle': [0, 1, 9, 18],
                           'payload_cycle': ['0x80 repeats', 'ascending bytes', 'seeded randbytes'],
                           'inputs': sample},
              'checks': [{'name': name, 'passed': True} for name in (
                  'compiled source and full independent unittest suite',
                  'two parallel workers overlap and match independent outputs',
                  'CRC-repaired finder and data flips rejected',
                  'encode and decode SIGKILL preserve output, contention and restart verified')],
              'measurements': [{'name': 'throughput', 'unit': 'symbols/s',
                                'value': statistics.median(128 / elapsed for elapsed in seconds)},
                               {'name': 'peak_rss', 'unit': 'KiB', 'value': rss}],
              'rss_scope': 'maximum wait4 ru_maxrss of six measured worker PIDs, Linux KiB or Darwin bytes / 1024',
              'rounds': [{'seconds': elapsed, 'largest_raw_ru_maxrss': max_rss}
                         for elapsed, max_rss in readings], 'capture': baseline.logs}
    payload = dump(report) + '\n'
    (directory / 'report.json').write_text(payload)
    (directory / 'report.sha256').write_text(sha(payload.encode()) + '\n')
    print(payload, end='')


if __name__ == '__main__':
    main()
