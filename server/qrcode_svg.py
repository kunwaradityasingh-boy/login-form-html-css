"""Pure-Python ISO/IEC 18004 QR Code matrix generator (Byte mode, ECC Level M).

Generates scannable QR matrices for otpauth:// 2FA URIs without sending secrets
to any third-party QR API or requiring external image libraries.
"""

from __future__ import annotations

# (total_codewords, ec_codewords_per_block, group1_blocks, group1_data_cw, group2_blocks, group2_data_cw)
_VERSION_SPEC_M: dict[int, tuple[int, int, int, int, int, int]] = {
    1: (26, 10, 1, 16, 0, 0),
    2: (44, 16, 1, 28, 0, 0),
    3: (70, 26, 1, 44, 0, 0),
    4: (100, 18, 2, 32, 0, 0),
    5: (134, 24, 2, 43, 0, 0),
    6: (172, 16, 4, 27, 0, 0),
    7: (196, 18, 4, 31, 0, 0),
    8: (242, 22, 2, 38, 2, 39),
    9: (292, 22, 3, 36, 2, 37),
    10: (346, 26, 4, 43, 1, 44),
}

_ALIGNMENT_POSITIONS: dict[int, tuple[int, ...]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

# GF(256) lookup tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_val = 1
for _i in range(255):
    _GF_EXP[_i] = _val
    _GF_LOG[_val] = _i
    _val <<= 1
    if _val & 0x100:
        _val ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        factor = _GF_EXP[i]
        for idx, coeff in enumerate(poly):
            next_poly[idx] ^= coeff
            next_poly[idx + 1] ^= _gf_mul(coeff, factor)
        poly = next_poly
    return poly


def _rs_encode(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator_poly(ec_count)
    buf = data + [0] * ec_count
    for i in range(len(data)):
        coef = buf[i]
        if coef != 0:
            for j in range(1, len(gen)):
                buf[i + j] ^= _gf_mul(gen[j], coef)
    return buf[len(data) :]


def _select_version(byte_len: int) -> int:
    for version in range(1, 11):
        _, _, g1_b, g1_d, g2_b, g2_d = _VERSION_SPEC_M[version]
        total_data_cw = g1_b * g1_d + g2_b * g2_d
        char_count_bits = 8 if version <= 9 else 16
        capacity_bytes = (total_data_cw * 8 - 4 - char_count_bits) // 8
        if byte_len <= capacity_bytes:
            return version
    raise ValueError("QR payload too long for Versions 1-10.")


def _encode_data_codewords(payload: bytes, version: int) -> list[int]:
    _, _, g1_b, g1_d, g2_b, g2_d = _VERSION_SPEC_M[version]
    total_data_cw = g1_b * g1_d + g2_b * g2_d
    char_count_bits = 8 if version <= 9 else 16

    bits: list[int] = []

    def push_bits(val: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)  # Byte mode
    push_bits(len(payload), char_count_bits)
    for byte in payload:
        push_bits(byte, 8)

    max_bits = total_data_cw * 8
    terminator = min(4, max_bits - len(bits))
    push_bits(0, terminator)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = []
    for i in range(0, len(bits), 8):
        byte_val = 0
        for b in bits[i : i + 8]:
            byte_val = (byte_val << 1) | b
        codewords.append(byte_val)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[pad_idx % 2])
        pad_idx += 1

    return codewords


def _interleave_codewords(data_cw: list[int], version: int) -> list[int]:
    _, ec_cw, g1_b, g1_d, g2_b, g2_d = _VERSION_SPEC_M[version]
    blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0

    for _ in range(g1_b):
        blk = data_cw[offset : offset + g1_d]
        blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_cw))
        offset += g1_d
    for _ in range(g2_b):
        blk = data_cw[offset : offset + g2_d]
        blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_cw))
        offset += g2_d

    out: list[int] = []
    max_data_len = max(len(b) for b in blocks)
    for col in range(max_data_len):
        for blk in blocks:
            if col < len(blk):
                out.append(blk[col])
    for col in range(ec_cw):
        for ec in ec_blocks:
            out.append(ec[col])
    return out


def _place_finder(matrix: list[list[int | None]], reserved: list[list[bool]], r0: int, c0: int) -> None:
    size = len(matrix)
    for dr in range(-1, 8):
        for dc in range(-1, 8):
            r, c = r0 + dr, c0 + dc
            if not (0 <= r < size and 0 <= c < size):
                continue
            if 0 <= dr <= 6 and 0 <= dc <= 6:
                val = 1 if (dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)) else 0
            else:
                val = 0
            matrix[r][c] = val
            reserved[r][c] = True


def _place_alignment(matrix: list[list[int | None]], reserved: list[list[bool]], cr: int, cc: int) -> None:
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            r, c = cr + dr, cc + dc
            if reserved[r][c]:
                return
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            r, c = cr + dr, cc + dc
            val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
            matrix[r][c] = val
            reserved[r][c] = True


def _format_bits(mask: int) -> int:
    # EC Level M = 0b00
    data = (0b00 << 3) | mask
    rem = data << 10
    gen = 0b10100110111
    for shift in range(14, 9, -1):
        if (rem >> shift) & 1:
            rem ^= gen << (shift - 10)
    return ((data << 10) | rem) ^ 0b101010000010010


def _version_bits(version: int) -> int:
    rem = version << 12
    gen = 0b1111100100101
    for shift in range(17, 11, -1):
        if (rem >> shift) & 1:
            rem ^= gen << (shift - 12)
    return (version << 12) | rem


def _apply_format_and_version(
    matrix: list[list[int]], version: int, mask: int
) -> None:
    size = len(matrix)
    fmt = _format_bits(mask)

    for i in range(15):
        bit = (fmt >> (14 - i)) & 1
        # Horizontal / vertical top-left (MSB bit 14 at (8,0) .. LSB bit 0 at (0,8))
        if i < 6:
            matrix[8][i] = bit
        elif i == 6:
            matrix[8][7] = bit
        elif i == 7:
            matrix[8][8] = bit
        elif i == 8:
            matrix[7][8] = bit
        else:
            matrix[14 - i][8] = bit

        # Bottom-left vertical (MSB bit 14..8) & Top-right horizontal (bit 7..LSB 0)
        if i < 7:
            matrix[size - 1 - i][8] = bit
        else:
            matrix[8][size - 15 + i] = bit

    if version >= 7:
        ver_bits = _version_bits(version)
        for i in range(18):
            bit = (ver_bits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            matrix[r][c] = bit
            matrix[c][r] = bit


def _penalty_score(mat: list[list[int]]) -> int:
    size = len(mat)
    score = 0

    for line_is_row in (True, False):
        for i in range(size):
            run_val = -1
            run_len = 0
            for j in range(size):
                v = mat[i][j] if line_is_row else mat[j][i]
                if v == run_val:
                    run_len += 1
                else:
                    if run_len >= 5:
                        score += 3 + (run_len - 5)
                    run_val = v
                    run_len = 1
            if run_len >= 5:
                score += 3 + (run_len - 5)

    for r in range(size - 1):
        for c in range(size - 1):
            v = mat[r][c]
            if v == mat[r][c + 1] == mat[r + 1][c] == mat[r + 1][c + 1]:
                score += 3

    dark = sum(sum(row) for row in mat)
    pct_diff = abs((dark * 100) // (size * size) - 50) // 5
    score += pct_diff * 10
    return score


def generate_qr_matrix(text: str) -> list[list[int]]:
    """Generate a 2D matrix of 0 (light) and 1 (dark) QR modules for `text`."""
    payload = text.encode("utf-8")
    version = _select_version(len(payload))
    size = 17 + 4 * version

    data_cw = _encode_data_codewords(payload, version)
    stream_cw = _interleave_codewords(data_cw, version)
    stream_bits: list[int] = []
    for cw in stream_cw:
        for shift in range(7, -1, -1):
            stream_bits.append((cw >> shift) & 1)

    base: list[list[int | None]] = [[None] * size for _ in range(size)]
    reserved: list[list[bool]] = [[False] * size for _ in range(size)]

    _place_finder(base, reserved, 0, 0)
    _place_finder(base, reserved, 0, size - 7)
    _place_finder(base, reserved, size - 7, 0)

    # Alignment patterns must be placed before timing patterns so row/col 6 alignments are not skipped
    align = _ALIGNMENT_POSITIONS[version]
    for r in align:
        for c in align:
            _place_alignment(base, reserved, r, c)

    # Timing patterns (placed after alignment so shared cells keep identical alternating values)
    for idx in range(8, size - 8):
        val = 1 if idx % 2 == 0 else 0
        base[6][idx] = val
        reserved[6][idx] = True
        base[idx][6] = val
        reserved[idx][6] = True

    # Dark module
    base[4 * version + 9][8] = 1
    reserved[4 * version + 9][8] = True

    # Reserve format & version info areas
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
        reserved[size - 1 - i][8] = True
    if version >= 7:
        for r in range(6):
            for c in range(size - 11, size - 8):
                reserved[r][c] = True
                reserved[c][r] = True

    # Place data bits in zig-zag order
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[row][c]:
                    val = stream_bits[bit_idx] if bit_idx < len(stream_bits) else 0
                    base[row][c] = val
                    bit_idx += 1
        col -= 2
        upward = not upward

    mask_fns = (
        lambda r, c: (r + c) % 2 == 0,
        lambda r, c: r % 2 == 0,
        lambda r, c: c % 3 == 0,
        lambda r, c: (r + c) % 3 == 0,
        lambda r, c: (r // 2 + c // 3) % 2 == 0,
        lambda r, c: ((r * c) % 2 + (r * c) % 3) == 0,
        lambda r, c: (((r * c) % 2 + (r * c) % 3) % 2) == 0,
        lambda r, c: (((r + c) % 2 + (r * c) % 3) % 2) == 0,
    )

    best_matrix: list[list[int]] | None = None
    best_score = 10**9

    for mask_id, fn in enumerate(mask_fns):
        cand: list[list[int]] = [
            [
                (int(base[r][c] or 0) ^ (1 if (not reserved[r][c] and fn(r, c)) else 0))
                for c in range(size)
            ]
            for r in range(size)
        ]
        _apply_format_and_version(cand, version, mask_id)
        score = _penalty_score(cand)
        if score < best_score:
            best_score = score
            best_matrix = cand

    return best_matrix or []
