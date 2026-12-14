"""A small QR code encoder (ISO/IEC 18004): byte mode, error correction level
M, versions 1 to 15 (up to 412 bytes), rendered as SVG. It draws the
authenticator setup link during two-factor setup, so the assistant needs no
third-party package for it.

    svg = qr.svg("otpauth://totp/...")      # None if the text is too long
"""

# Level M: (EC codewords per block, [(blocks, data codewords per block), ...])
_BLOCKS = {
    1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]),
    5: (24, [(2, 43)]), 6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)]), 11: (30, [(1, 50), (4, 51)]),
    12: (22, [(6, 36), (2, 37)]), 13: (22, [(8, 37), (1, 38)]), 14: (24, [(4, 40), (5, 41)]),
    15: (24, [(5, 41), (5, 42)]),
}
_ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
    9: [6, 26, 46], 10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62],
    14: [6, 26, 46, 66], 15: [6, 26, 48, 70],
}
_REMAINDER = {1: 0, **{v: 7 for v in range(2, 7)}, **{v: 0 for v in range(7, 14)}, 14: 3, 15: 3}

# GF(256) with the QR polynomial 0x11D
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _ec(data, n):
    """Reed-Solomon error correction codewords."""
    gen = [1]
    for i in range(n):
        nxt = [0] * (len(gen) + 1)
        for j, g in enumerate(gen):
            nxt[j] ^= g
            nxt[j + 1] ^= _mul(g, _EXP[i])
        gen = nxt
    rem = list(data) + [0] * n
    for i in range(len(data)):
        c = rem[i]
        if c:
            for j in range(1, len(gen)):
                rem[i + j] ^= _mul(gen[j], c)
    return rem[len(data):]


def _capacity(v):
    return sum(b * d for b, d in _BLOCKS[v][1])


def _codewords(data, v):
    cap = _capacity(v)
    bits = []

    def put(val, n):
        bits.extend((val >> (n - 1 - i)) & 1 for i in range(n))
    put(0b0100, 4)                                   # byte mode
    put(len(data), 8 if v < 10 else 16)
    for byte in data:
        put(byte, 8)
    put(0, min(4, cap * 8 - len(bits)))              # terminator
    bits.extend([0] * (-len(bits) % 8))
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = (0xEC, 0x11)
    i = 0
    while len(words) < cap:
        words.append(pad[i % 2])
        i += 1
    # Split into blocks, add error correction, interleave
    ecn, groups = _BLOCKS[v]
    blocks, pos = [], 0
    for count, size in groups:
        for _ in range(count):
            blocks.append(words[pos:pos + size])
            pos += size
    ecs = [_ec(b, ecn) for b in blocks]
    out = []
    for i in range(max(len(b) for b in blocks)):
        out.extend(b[i] for b in blocks if i < len(b))
    for i in range(ecn):
        out.extend(e[i] for e in ecs)
    return out


def _bch(value, poly, bits):
    v = value << bits
    top = poly.bit_length() - 1
    while v.bit_length() - 1 >= top:
        v ^= poly << (v.bit_length() - 1 - top)
    return (value << bits) | v


_MASKS = [
    lambda r, c: (r + c) % 2 == 0, lambda r, c: r % 2 == 0, lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0, lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0, lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
]


def _matrix(v, words, mask):
    n = 17 + 4 * v
    m = [[None] * n for _ in range(n)]          # None: data area

    def finder(r, c):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = r + dr, c + dc
                if 0 <= rr < n and 0 <= cc < n:
                    inside = 0 <= dr <= 6 and 0 <= dc <= 6
                    ring = inside and (dr in (0, 6) or dc in (0, 6))
                    core = 2 <= dr <= 4 and 2 <= dc <= 4
                    m[rr][cc] = 1 if ring or core else 0
    finder(0, 0)
    finder(0, n - 7)
    finder(n - 7, 0)
    for i in range(8, n - 8):                     # timing patterns
        m[6][i] = m[i][6] = 1 if i % 2 == 0 else 0
    al = _ALIGN[v]
    last = len(al) - 1
    for i, r in enumerate(al):
        for j, c in enumerate(al):
            if (i, j) in ((0, 0), (0, last), (last, 0)):     # under the finder patterns
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    m[r + dr][c + dc] = 1 if max(abs(dr), abs(dc)) != 1 else 0
    m[n - 8][8] = 1                                # dark module
    # Reserve format and version areas
    fmt_cells = [(8, i) for i in range(9) if i != 6] + [(i, 8) for i in range(8) if i != 6] + \
                [(8, n - 1 - i) for i in range(8)] + [(n - 1 - i, 8) for i in range(7)]
    for r, c in fmt_cells:
        m[r][c] = 0
    if v >= 7:
        for i in range(6):
            for j in range(3):
                m[i][n - 11 + j] = m[n - 11 + j][i] = 0
    # Data, in two-column zigzags from the bottom right
    bits = [(w >> (7 - i)) & 1 for w in words for i in range(8)] + [0] * _REMAINDER[v]
    reserved = [[m[r][c] is not None for c in range(n)] for r in range(n)]
    k, c, up = 0, n - 1, True
    while c > 0:
        if c == 6:
            c -= 1
        for i in range(n):
            r = n - 1 - i if up else i
            for cc in (c, c - 1):
                if not reserved[r][cc]:
                    b = bits[k] if k < len(bits) else 0
                    k += 1
                    m[r][cc] = b ^ (1 if _MASKS[mask](r, cc) else 0)
        c -= 2
        up = not up
    # Format information (level M = 00)
    fmt = _bch((0b00 << 3) | mask, 0x537, 10) ^ 0x5412
    fb = [(fmt >> i) & 1 for i in range(15)]           # bit 0 = least significant
    first = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8),
             (1, 8), (0, 8)]
    second = [(n - 1, 8), (n - 2, 8), (n - 3, 8), (n - 4, 8), (n - 5, 8), (n - 6, 8), (n - 7, 8), (8, n - 8),
              (8, n - 7), (8, n - 6), (8, n - 5), (8, n - 4), (8, n - 3), (8, n - 2), (8, n - 1)]
    for i in range(15):
        bit = fb[14 - i]
        r, cc = first[i]
        m[r][cc] = bit
        r, cc = second[i]
        m[r][cc] = bit
    if v >= 7:
        ver = _bch(v, 0x1F25, 12)
        for i in range(18):
            bit = (ver >> i) & 1
            m[i // 3][n - 11 + i % 3] = bit
            m[n - 11 + i % 3][i // 3] = bit
    return m


def _penalty(m):
    n = len(m)
    score = 0
    for line in m + [list(col) for col in zip(*m)]:
        run, prev = 0, None
        for x in line:
            if x == prev:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run, prev = 1, x
        if run >= 5:
            score += run - 2
        s = "".join(map(str, line))
        score += 40 * (s.count("10111010000") + s.count("00001011101"))
    for r in range(n - 1):
        for c in range(n - 1):
            if m[r][c] == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                score += 3
    dark = sum(map(sum, m)) * 100 // (n * n)
    score += abs(dark - 50) // 5 * 10
    return score


def matrix(text):
    """The module matrix (rows of 0/1) for text, or None if it is too long."""
    data = text.encode("utf-8")
    for v in sorted(_BLOCKS):
        header = 4 + (8 if v < 10 else 16)
        if header + 8 * len(data) <= 8 * _capacity(v):
            words = _codewords(data, v)
            best = min(range(8), key=lambda k: _penalty(_matrix(v, words, k)))
            return _matrix(v, words, best)
    return None


def svg(text, scale=6, border=4):
    """The QR code as an SVG document (black on white), or None if too long."""
    m = matrix(text)
    if m is None:
        return None
    n = len(m)
    size = (n + 2 * border) * scale
    path = "".join(f"M{(c + border) * scale},{(r + border) * scale}h{scale}v{scale}h-{scale}z"
                   for r in range(n) for c in range(n) if m[r][c])
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}" '
            f'shape-rendering="crispEdges"><rect width="{size}" height="{size}" fill="#fff"/>'
            f'<path d="{path}" fill="#000"/></svg>')
