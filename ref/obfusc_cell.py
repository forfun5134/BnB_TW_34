#!/usr/bin/env python3
"""The 12-byte "obfuscated cell" used all over the client's UI state.

Recovered from `sub_438C73` (writer), `sub_438E1C` / `sub_438F32` (reader)
and `sub_438EC4` (constructor).  A cell is 12 bytes:

    [0..3]  value            the real payload (u32)
    [4]     seed             random, refreshed on every write
    [5..7]  untouched        carries whatever was there (constructor: junk)
    [8..9]  digest           u16 rolling check, starts at 0x9A65 (=-26011)
    [10..11] untouched

`value` and `seed` are both transformed in place; the stored bytes are NOT the
plain values.  Encode (all arithmetic mod 256, `u8`):

    v = seed
    for k in 0..3:
        p = plain[k]
        if v == 0: v = 42                       # `if (v6 == 0) v6 = 42;`
        c[k] = p ^ v                            # written back over plain[k]
        v = v + c[k] + 42                       # note: sums the *cipher* byte
        d = (d << 3) | ((v + (d >> 13)) & 0xFFFF... )   # see below
        d &= 0xFFFF

The digest update is a 16-bit rotate: `(8*d) | (v + (d>>13))` on a 16-bit
register, so the low 3 bits of `v + (d>>13)` are OR-ed into the rotated value.

Decode is the same loop, but the plain byte must be recovered from the cipher
byte and the *current* v before v is advanced:

    v = seed
    for k in 0..3:
        if v == 0: v = 42
        c = c[k]
        p[k] = c ^ v
        v = v + c + 42
    # digest is recomputed identically and compared against [8..9]

The check in `sub_438E1C` also compares `*(u8*)this` with cell[5] and
`*((u8*)this+4)` with cell[6] — i.e. the owning object keeps a shadow copy of
two bytes and calls `dword_967B5C` (an anti-tamper callback) on mismatch.  A
server never needs to produce or verify this: it is purely client-side UI
state (it is what clients 195-212 / 223-249 write into `player+54`).
"""
MAGIC_DIGEST = 0x9A65


def encode(plain: bytes, seed: int, digest: int = MAGIC_DIGEST) -> bytes:
    """Build a fresh 12-byte cell around `plain` (4 bytes)."""
    assert len(plain) == 4
    c = bytearray(12)
    c[0:4] = plain
    c[4] = seed & 0xFF
    c[8:10] = digest.to_bytes(2, 'little')
    v = c[4]
    d = digest
    for k in range(4):
        if v == 0:
            v = 42
        b = (c[k] ^ v) & 0xFF
        c[k] = b
        v = (v + b + 42) & 0xFF
        d = ((d << 3) | ((v + (d >> 13)) & 0xFFFF)) & 0xFFFF
    c[8:10] = d.to_bytes(2, 'little')
    return bytes(c)


def decode(cell: bytes) -> tuple[bytes, int, bool]:
    """Return (plain, seed, digest_ok)."""
    c = bytearray(cell[:12])
    seed = c[4]
    stored = int.from_bytes(c[8:10], 'little')
    plain = bytearray(4)
    v = seed
    d = MAGIC_DIGEST
    for k in range(4):
        if v == 0:
            v = 42
        b = c[k]
        plain[k] = b ^ v
        v = (v + b + 42) & 0xFF
        d = ((d << 3) | ((v + (d >> 13)) & 0xFFFF)) & 0xFFFF
    return bytes(plain), seed, d == stored


if __name__ == '__main__':
    import random
    for _ in range(2000):
        p = bytes(random.randrange(256) for _ in range(4))
        s = random.randrange(256)
        back, seed, ok = decode(encode(p, s))
        assert back == p and seed == s and ok, (p, s, back, ok)
    print('round-trip ok (2000 random cells)')
