"""Reference implementation of the BnB TW 3.4 wire protocol, derived from CA.exe.

Every constant here was read out of the decompiled client:
  framing   sub_721230 (encode) / sub_7217C0 (decode) / sub_7219D0 (length)
            sub_721E00 (connect encode) / sub_722370 (connect decode) / sub_722560
  crc       sub_6F2360 + sub_6F2400 (CRC-32, poly 0x04C11DB7, MSB-first)
            sub_6F24F0 + sub_6F2590 (CRC-8,  poly 0x107)
  cipher    sub_720F10 (enc) / sub_720FB0 (dec) - chained XOR
            sub_6F29C0/D0/F0/2A20 (byte XOR keys), sub_6F2AB0 (bulk)
  subst     byte_8CE480 / byte_8CF480  (16 x 256, A = inverse of S)
"""
import struct, os

_HERE = os.path.dirname(os.path.abspath(__file__))

def _load(name, n):
    with open(os.path.join(_HERE, name), 'rb') as f:
        b = f.read()
    assert len(b) == n, (name, len(b))
    return b

SUB_S = _load('tbl_8CE480.bin', 0x1000)   # 0x8CE480, "send"/encrypt direction
SUB_A = _load('tbl_8CF480.bin', 0x1000)   # 0x8CF480, "accept"/decrypt direction

# ---------------------------------------------------------------- checksums
def _crc32_table():
    t = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if c & 0x80000000 else (c << 1) & 0xFFFFFFFF
        t.append(c)
    return t
CRC32_TBL = _crc32_table()

def crc32(seed, data):
    for b in data:
        seed = CRC32_TBL[((seed >> 24) ^ b) & 0xFF] ^ ((seed << 8) & 0xFFFFFFFF)
    return seed & 0xFFFFFFFF

def _crc8_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ 0x107) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        t.append(c)
    return bytes(t)
CRC8_TBL = _crc8_table()

def crc8(seed, data):
    for b in data:
        seed = CRC8_TBL[seed ^ b]
    return seed

# ------------------------------------------------------------------- cipher
MASK = 0xFFFFFFFF

def chain_xor(data, keystate, decrypt=False):
    """sub_720F10 (encrypt, decrypt=False) / sub_720FB0 (decrypt, decrypt=True).

    k_0 = keystate ^ 0x53351D9C,  k_(i+1) = k_i - 0x63C63C63  (mod 2^32)
    encrypt: out[i] = k_i ^ in[i] ^ in[i-1]      (in[-1] = 0)
    decrypt: out[i] = k_i ^ in[i] ^ out[i-1]     (out[-1] = 0)
    The 1..3 trailing bytes are XORed with successive bytes of the last
    *plaintext* word (little-endian order).
    """
    n = len(data)
    words = n >> 2
    out = bytearray(n)
    seed = (keystate ^ 0x53351D9C) & MASK
    # --- full 32-bit words ---
    for i in range(words):
        cur = struct.unpack_from('>I', data, i * 4)[0]
        prev = struct.unpack_from('>I', out, i * 4 - 4)[0] if decrypt and i else (
            struct.unpack_from('>I', data, i * 4 - 4)[0] if i else 0)
        struct.pack_into('>I', out, i * 4, (cur ^ seed ^ prev) & MASK)
        seed = (seed - 0x63C63C63) & MASK
    # --- trailing 1..3 bytes: mask = bytes of the last *plaintext* word, LSB first ---
    src = out if decrypt else data
    last = struct.unpack_from('>I', src, (words - 1) * 4)[0] if words else (keystate ^ 0x53351D9C)
    for k in range(n - words * 4):
        out[words * 4 + k] = data[words * 4 + k] ^ ((last >> (8 * k)) & 0xFF)
    return bytes(out)

# ------------------------------------------------------- field mask (deg>0)
# For degree 0 the body is copied verbatim.  For degree 1..3 every field goes
# through a constant XOR because the client's per-type helpers take the masked
# branch (sub_6F2830 / 6F2840 / 6F2860 / 6F2890, readers 6F29C0 / 6F29D0 /
# 6F29F0 / 6F2A20):
#
#   u8  ^ 0x5A      u16 ^ 0xA569      u32 ^ 0x96CA5395
#   u64: hi ^ 0x71B18589, lo ^ 0x8589
#
# Strings / blobs are masked as a byte run (sub_6F2900 / 6F2AB0): 4-byte words
# first, then a 2-byte unit, then a single byte.  The packet id is a u16 field.
MASK8, MASK16, MASK32 = 0x5A, 0xA569, 0x96CA5395

def mask_run(b):
    b = bytearray(b)
    i, n = 0, len(b)
    while i + 4 <= n:
        w = struct.unpack_from('>I', b, i)[0] ^ MASK32
        struct.pack_into('>I', b, i, w)
        i += 4
    if n - i >= 2:
        w = struct.unpack_from('>H', b, i)[0] ^ MASK16
        struct.pack_into('>H', b, i, w)
        i += 2
    if i < n:
        b[i] ^= MASK8
    return bytes(b)

# ------------------------------------------------------------------ framing
# total = length_field + HDR[degree]; body starts at BODY_OFF[degree]
HDR = {0: 4, 1: 8, 2: 5, 3: 7}
BODY_OFF = {0: 4, 1: 4, 2: 4, 3: 6}
CONN_HDR = {0: 3, 1: 7, 2: 4, 3: 6}
CONN_BODY_OFF = {0: 3, 1: 3, 2: 3, 3: 5}

def build(pid, payload, degree=2, keystate=0, keyidx=0, conn=False, subst=True):
    """Server -> client.  `payload` is everything after the 2-byte packet id."""
    hdr_t = CONN_HDR if conn else HDR
    off_t = CONN_BODY_OFF if conn else BODY_OFF
    body = struct.pack('>H', pid ^ (MASK16 if degree else 0)) + payload
    hdr = hdr_t[degree]
    total = hdr + len(body)
    if degree == 0:
        enc, tail = body, b''
    elif degree == 1:
        enc = chain_xor(body, keystate, False)
        tail = struct.pack('>I', crc32(keystate, enc))
    elif degree == 2:
        enc = chain_xor(body, keystate, False)
        tail = bytes([crc8(keystate, enc)])
    else:
        enc = chain_xor(body, keystate, False)
        tail = bytes([crc8(keystate, enc)])
    buf = bytearray(total)
    struct.pack_into('>H', buf, off_t[degree] - 2, len(body))   # length field
    buf[off_t[degree]:off_t[degree] + len(enc)] = enc
    buf[total - len(tail):] = tail
    # Packet-id substitution: only degree 0 uses it (sub_721230 case 0).
    # wire byte0 = S(id & 0xFF), wire byte1 = S(id >> 8)  (bytes swapped!)
    if subst and degree == 0:
        idx = (keyidx & 15) * 256
        lo, hi = pid & 0xFF, (pid >> 8) & 0xFF
        buf[off_t[0]] = SUB_S[idx + lo]
        buf[off_t[0] + 1] = SUB_S[idx + hi]
    return bytes(buf)

def parse(buf, degree=2, keystate=0, conn=False):
    """Client -> server.  Returns (pid, payload, consumed)."""
    hdr_t = CONN_HDR if conn else HDR
    off_t = CONN_BODY_OFF if conn else BODY_OFF
    hdr = hdr_t[degree]
    if len(buf) < hdr:
        return None, None, 0
    ln = struct.unpack_from('>H', buf, off_t[degree] - 2)[0]
    total = ln + hdr
    if len(buf) < total:
        return None, None, 0
    raw = buf[off_t[degree]:off_t[degree] + ln]
    if degree == 0:
        body = raw
    else:
        if degree == 1:
            if crc32(keystate, raw) != struct.unpack_from('>I', buf, total - 4)[0]:
                raise ValueError('crc32 mismatch')
        elif crc8(keystate, raw) != buf[total - 1]:
            raise ValueError('crc8 mismatch')
        body = chain_xor(raw, keystate, True)
    pid = struct.unpack_from('>H', body, 0)[0]
    if degree:
        pid ^= MASK16
    return pid, body[2:], total
