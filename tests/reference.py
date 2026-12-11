"""Slow independent QSP1 construction used only for acceptance."""
import itertools
import struct
import zlib


def polynomial_mod(n, divisor):
    while n.bit_length() >= divisor.bit_length():
        n ^= divisor << (n.bit_length() - divisor.bit_length())
    return n


def gf(a, b):
    product = 0
    for bit in range(8):
        if (b >> bit) & 1:
            product ^= a << bit
    return polynomial_mod(product, 285)


def parity(data):
    monic = [1]
    for exp in range(8):
        factor = [1 << exp, 1]
        new = [0] * (len(monic) + 1)
        for i, j in itertools.product(range(len(monic)), range(2)):
            new[i + j] ^= gf(monic[i], factor[j])
        monic = new
    long = list(reversed(data))
    long[:0] = [0] * 8
    for degree in range(27, 7, -1):
        coefficient = long[degree]
        for i in range(9):
            long[degree - 8 + i] ^= gf(coefficient, monic[i])
    return bytes(long[7::-1])


def message(raw):
    binary = f'0100{len(raw):08b}' + ''.join(f'{v:08b}' for v in raw) + '0000'
    prefix = int(binary, 2).to_bytes(len(binary)//8, 'big')
    return prefix + bytes(itertools.islice(itertools.cycle((236, 17)), 20 - len(prefix)))


def fixed_cell(x, y):
    for cx, cy in ((3, 3), (17, 3), (3, 17)):
        ring = max(abs(cx-x), abs(cy-y))
        if ring < 5:
            return int(ring not in (2, 4))
    if (x == 6 and 8 <= y <= 12) or (y == 6 and 8 <= x <= 12):
        return (x + y + 1) % 2
    return None


def candidate(data, mask, correction=None):
    code = data + (parity(data) if correction is None else correction)
    stream = iter(''.join(f'{value:08b}' for value in code))
    grid = [[fixed_cell(x, y) for x in range(21)] for y in range(21)]
    fmt = (mask + 8) * 1024
    fmt += polynomial_mod(fmt, 1335)
    for x, bit in zip([*range(6), *range(7, 16)], f'{fmt:015b}'):
        grid[8][x] = int(bit)
    columns = [x for x in reversed(range(21)) if x != 6]
    for i in range(0, len(columns), 2):
        rows = reversed(range(21)) if i % 4 == 0 else range(21)
        for y in rows:
            for x in columns[i:i+2]:
                if grid[y][x] is not None:
                    continue
                p = x*y
                choices = (not (x+y)&1, not y&1, x%3 == 0, (x+y)%3 == 0,
                           (y//2+x//3)%2 == 0, p%6 == 0,
                           (p%2+p%3)%2 == 0, (x+y+p%3)%2 == 0)
                grid[y][x] = int(next(stream)) ^ choices[mask]
    if next(stream, None) is not None:
        raise AssertionError('unused codeword bits')
    return tuple(map(tuple, grid))


def penalty(grid):
    runs = 0
    for line in itertools.chain(grid, zip(*grid)):
        for _, run in itertools.groupby(line):
            length = len(list(run))
            if length >= 5:
                runs += length - 2
    squares = sum(len({grid[y][x], grid[y+1][x], grid[y][x+1], grid[y+1][x+1]}) == 1
                  for x, y in itertools.product(range(20), repeat=2))
    imbalance = abs(100*sum(map(sum, grid)) - 22050)
    return runs + 3*squares + 10*(imbalance//2205)


def canonical(raw):
    data = message(raw)
    correction = parity(data)
    grids = [candidate(data, mask, correction) for mask in range(8)]
    scores = list(map(penalty, grids))
    return scores, grids[scores.index(min(scores))]


def frame(records):
    count = len(records)
    result = b'QSP1\x15\0' + struct.pack('<HHH', count, (count+15)//16, 0)
    for start in range(0, count, 16):
        block = records[start:start+16]
        blob = struct.pack('<HH', len(block), 60*len(block))
        for identifier, raw in block:
            _, grid = canonical(raw)
            bits = ''.join(str(bit) for row in grid for bit in row) + '0000000'
            blob += struct.pack('<I', identifier) + int(bits, 2).to_bytes(56, 'big')
        result += blob + struct.pack('<I', zlib.crc32(blob))
    return result + struct.pack('<I', zlib.crc32(result))


def repair_single_block(blob):
    blob[-8:-4] = struct.pack('<I', zlib.crc32(blob[12:-8]))
    blob[-4:] = struct.pack('<I', zlib.crc32(blob[:-4]))
    return blob
