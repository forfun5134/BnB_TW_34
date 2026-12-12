// CRC reference — matches CA.exe sub_6F2400 (CRC32) / sub_6F2590 (CRC8),
// cross-asserted by tools/verify_packet_codecs.py against the native PE:
//   crc(buf, k, bits, poly): k ^= a << (bits-8); 8× (k = (k<<1) ^ poly if MSB).
// Init = caller k (frame paths pass 0); no final xorout.

const MASK: Record<number, number> = { 8: 0xff, 32: 0xffffffff };

/** MSB-first table-less CRC. bits ∈ {8,32}. */
export function crc(buf: Uint8Array, k: number, bits: 8 | 32, poly: number): number {
  const m = MASK[bits]!;
  k &= m;
  const shift = bits - 8;
  for (let i = 0; i < buf.length; i++) {
    k ^= (buf[i]! << shift) & m;
    for (let b = 0; b < 8; b++) {
      k = k & (1 << (bits - 1)) ? ((k << 1) ^ poly) & m : (k << 1) & m;
    }
  }
  return k >>> 0;
}

/** degree 1 trailer: u32be CRC32 (poly 0x04C11DB7, init 0). */
export function crc32(buf: Uint8Array): number {
  return crc(buf, 0, 32, 0x04c11db7);
}

/** degree 2/3 trailer: u8 CRC8 (poly 0x07, init 0). */
export function crc8(buf: Uint8Array): number {
  return crc(buf, 0, 8, 0x07) & 0xff;
}
