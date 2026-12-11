"""Fixed QSP1 symbol arithmetic and placement."""


class FormatError(ValueError):
    def __init__(self, category, offset=None, detail=None):
        self.category, self.offset, self.detail = category, offset, detail
        super().__init__(category, offset, detail)

    def __str__(self):
        location = '' if self.offset is None else f' at {self.offset}'
        detail = '' if self.detail is None else f': {self.detail}'
        return self.category + location + detail


def multiply(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 256:
            a ^= 0x11d
        b >>= 1
    return result


def generator():
    coefficients = [1]
    root = 1
    for _ in range(8):
        product = coefficients + [0]
        for i, value in enumerate(coefficients):
            product[i + 1] ^= multiply(value, root)
        coefficients = product
        root = multiply(root, 2)
    return coefficients


PRODUCTS = tuple(bytes(multiply(a, b) for b in range(256))
                 for a in generator()[1:])
ROOT_PRODUCTS = tuple(bytes(multiply(1 << i, b) for b in range(256))
                      for i in range(8))


def codeword(payload):
    header = bytes((0x40 | len(payload) >> 4,))
    nibbles = bytes((len(payload) & 15,)) + payload + b'\0'
    data = header + bytes((a << 4 & 255) | b >> 4
                          for a, b in zip(nibbles, nibbles[1:]))
    data += (b'\xec\x11' * 9)[:20 - len(data)]
    remainder = bytearray(data + bytes(8))
    for i in range(20):
        leading = remainder[i]
        for j, table in enumerate(PRODUCTS, 1):
            remainder[i + j] ^= table[leading]
    return data + remainder[20:]


def format_word(mask):
    word = (8 + mask) << 10
    rest = word
    for shift in range(4, -1, -1):
        if rest & (1 << (shift + 10)):
            rest ^= 0x537 << shift
    return word | rest


def layout():
    fixed = {}
    for left, top in ((0, 0), (14, 0), (0, 14)):
        for y in range(max(0, top - 1), min(21, top + 8)):
            for x in range(max(0, left - 1), min(21, left + 8)):
                distance = max(abs(x - left - 3), abs(y - top - 3))
                fixed[y * 21 + x] = int(distance in (0, 1, 3))
    for i in range(8, 13):
        fixed[6 * 21 + i] = fixed[i * 21 + 6] = int(i % 2 == 0)
    formats = tuple(8 * 21 + x for x in range(16) if x != 6)
    reserved = fixed.keys() | set(formats)
    data = []
    for i, right in enumerate((20, 18, 16, 14, 12, 10, 8, 5, 3, 1)):
        for y in (range(20, -1, -1) if i % 2 == 0 else range(21)):
            for x in (right, right - 1):
                index = y * 21 + x
                if index not in reserved:
                    data.append(index)
    assert len(data) == 224
    return fixed, formats, tuple(data)


def mask_bits(index):
    y, x = divmod(index, 21)
    product = x * y
    return tuple(int(value == 0) for value in (
        (x+y)%2, y%2, x%3, (x+y)%3, (y//2+x//3)%2,
        product%2+product%3, (product%2+product%3)%2,
        ((x+y)%2+product%3)%2))


FIXED, FORMAT, DATA = layout()
WORDS = tuple(map(format_word, range(8)))
MASKS = tuple(bytes(bits) for bits in zip(*map(mask_bits, DATA)))
BASES = []
for word in WORDS:
    base = bytearray(441)
    for index, bit in FIXED.items():
        base[index] = bit
    for i, index in enumerate(FORMAT):
        base[index] = word >> (14 - i) & 1
    BASES.append(bytes(base))


def score(grid):
    points = 10 * (abs(100 * sum(grid) - 50 * 441) // (5 * 441))
    for stride in (21, 1):
        for line in range(21):
            offset = line * (22 - stride)
            previous = -1
            run = 0
            for bit in grid[offset:offset + stride * 21:stride]:
                if bit == previous:
                    run += 1
                else:
                    if run >= 5:
                        points += run - 2
                    previous, run = bit, 1
            if run >= 5:
                points += run - 2
    for y in range(0, 420, 21):
        for i in range(y, y + 20):
            if grid[i] == grid[i + 1] == grid[i + 21] == grid[i + 22]:
                points += 3
    return points


def best_grid(word):
    bits = tuple(value >> shift & 1 for value in word for shift in range(7, -1, -1))
    best_score, best_mask, best = float('inf'), None, None
    for mask, (base, flips) in enumerate(zip(BASES, MASKS)):
        grid = bytearray(base)
        for index, bit, flip in zip(DATA, bits, flips):
            grid[index] = bit ^ flip
        penalty = score(grid)
        if penalty < best_score:
            best_score, best_mask, best = penalty, mask, grid
    return best_mask, best


def encode_symbol(payload):
    if not isinstance(payload, bytes) or len(payload) > 18:
        raise FormatError('payload')
    _, grid = best_grid(codeword(payload))
    return tuple(tuple(grid[i:i+21]) for i in range(0, 441, 21))


def decode_symbol(matrix):
    if not isinstance(matrix, (list, tuple)) or len(matrix) != 21:
        raise FormatError('matrix_shape')
    grid = bytearray()
    for row in matrix:
        if not isinstance(row, (list, tuple)) or len(row) != 21:
            raise FormatError('matrix_shape')
        for bit in row:
            if type(bit) is not int or bit not in (0, 1):
                raise FormatError('matrix_bit')
            grid.append(bit)
    for index in sorted(FIXED):
        if grid[index] != FIXED[index]:
            y, x = divmod(index, 21)
            raise FormatError('fixed_pattern', detail=(x, y))
    fmt = 0
    for index in FORMAT:
        fmt = fmt << 1 | grid[index]
    if fmt not in WORDS:
        raise FormatError('format_word')
    mask = WORDS.index(fmt)
    bits = (grid[index] ^ flip for index, flip in zip(DATA, MASKS[mask]))
    word = bytes(sum(next(bits) << shift for shift in range(7, -1, -1))
                 for _ in range(28))
    for table in ROOT_PRODUCTS:
        syndrome = 0
        for value in word:
            syndrome = table[syndrome] ^ value
        if syndrome:
            raise FormatError('reed_solomon')
    if word[0] >> 4 != 4:
        raise FormatError('mode')
    size = ((word[0] & 15) << 4) | (word[1] >> 4)
    if size > 18:
        raise FormatError('length')
    if word[size + 1] & 15:
        raise FormatError('terminator')
    if word[size + 2:20] != (b'\xec\x11' * 9)[:18-size]:
        raise FormatError('padding')
    if best_grid(word)[0] != mask:
        raise FormatError('noncanonical_mask')
    return bytes(((word[i] & 15) << 4) | word[i+1] >> 4 for i in range(1, size+1))
