// UDP datagram framing — evidence: packet-gameplay.md §2.1 (F01/F02/F03):
//   each segment = [u8 L][segmentBody: L−1 bytes][u8 crc], L = 1 + len(segmentBody)
//   CRC8(poly 0x07, seed 0, MSB-first, no final XOR) over [L] || segmentBody;
//   native readers accept iff CRC8([L] || segmentBody || crc) == 0.
//   segmentBody ≤ 254; empty body allowed (e.g. `01 07`); multiple segments per datagram;
//   truncated/CRC-bad segment stops parsing but keeps already-queued earlier segments.
import { crc8 } from './crc';

/** Parse one UDP datagram into segment bodies. Returns segments parsed before any error. */
export function parseDatagram(datagram: Uint8Array): { segments: Uint8Array[]; error: string | null } {
  const segments: Uint8Array[] = [];
  let off = 0;
  for (;;) {
    if (off >= datagram.length) return { segments, error: null };
    const L = datagram[off]!;
    if (L < 1) return { segments, error: `bad L=${L} at ${off}` };
    if (off + 1 + (L - 1) + 1 > datagram.length) {
      return { segments, error: `truncated segment at ${off} (L=${L}, have ${datagram.length - off})` };
    }
    const body = datagram.subarray(off + 1, off + L); // L−1 bytes
    const crc = datagram[off + L]!;
    const check = new Uint8Array(L + 1);
    check[0] = L;
    check.set(body, 1);
    check[L] = crc;
    if (crc8(check) !== 0) {
      return { segments, error: `CRC mismatch at ${off} (L=${L})` };
    }
    segments.push(body.slice());
    off += L + 1;
  }
}

/** Build one segment. Throws for body > 254 (F02: TX framer rejects, does not send). */
export function buildSegment(segmentBody: Uint8Array): Uint8Array {
  if (segmentBody.length > 254) throw new Error(`segmentBody ${segmentBody.length} > 254`);
  const L = 1 + segmentBody.length;
  const out = new Uint8Array(L + 1);
  out[0] = L;
  out.set(segmentBody, 1);
  const check = new Uint8Array(L + 1);
  check[0] = L;
  check.set(segmentBody, 1);
  out[L] = crc8(check.subarray(0, L)); // crc such that CRC8([L]||body||crc)==0
  return out;
}
