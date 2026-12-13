// Field codec — applied BEFORE frame XOR (protocol §2 欄位 codec 表).
// degree 0: raw/BE; degree 1–3: scalar XOR masks, still written BE.
// Cross-asserted by tools/verify_packet_codecs.py against native 0x720A40.. / 0x7228C0..
import { frameXorDecode, frameXorEncode } from './frameXor';

export const FIELD_MASK = { 1: 0x5a, 2: 0xa569, 4: 0x96ca5395, 8: 0x71b18589 } as const;

/** Concatenate byte chunks into one buffer (shared by protocol builders & tests). */
export function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** Write one scalar with the degree's field codec. Returns bytes (BE). */
export function writeScalar(value: bigint | number, byteWidth: 1 | 2 | 4 | 8, degree: 0 | 1 | 2 | 3): Uint8Array {
  const v = typeof value === 'bigint' ? value : BigInt(value >>> 0);
  const out = new Uint8Array(byteWidth);
  const dv = new DataView(out.buffer);
  if (degree === 0) {
    if (byteWidth === 8) dv.setBigUint64(0, BigInt.asUintN(64, v), false);
    else if (byteWidth === 4) dv.setUint32(0, Number(BigInt.asUintN(32, v)), false);
    else if (byteWidth === 2) dv.setUint16(0, Number(BigInt.asUintN(16, v)), false);
    else out[0] = Number(BigInt.asUintN(8, v));
    return out;
  }
  if (byteWidth === 8) {
    // high dword unchanged, low dword ^ 0x71B18589
    dv.setUint32(0, Number(BigInt.asUintN(32, v >> 32n)), false);
    dv.setUint32(4, (Number(BigInt.asUintN(32, v)) ^ 0x71b18589) >>> 0, false);
    return out;
  }
  const mask = FIELD_MASK[byteWidth]!;
  const masked = (Number(BigInt.asUintN(byteWidth * 8, v)) ^ mask) >>> 0;
  if (byteWidth === 4) dv.setUint32(0, masked, false);
  else if (byteWidth === 2) dv.setUint16(0, masked & 0xffff, false);
  else out[0] = masked & 0xff;
  return out;
}

/** Read one scalar; cursor advanced. */
export function readScalar(r: Reader, byteWidth: 1 | 2 | 4 | 8, degree: 0 | 1 | 2 | 3): number {
  const raw = r.take(byteWidth);
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  if (degree === 0) {
    if (byteWidth === 8) return Number(BigInt.asUintN(32, dv.getBigUint64(0, false)));
    if (byteWidth === 4) return dv.getUint32(0, false);
    if (byteWidth === 2) return dv.getUint16(0, false);
    return raw[0]!;
  }
  if (byteWidth === 8) {
    const hi = dv.getUint32(0, false);
    const lo = dv.getUint32(4, false) ^ 0x71b18589;
    return Number(BigInt.asUintN(32, BigInt(lo))) + hi * 2 ** 32;
  }
  const mask = FIELD_MASK[byteWidth]!;
  if (byteWidth === 4) return (dv.getUint32(0, false) ^ mask) >>> 0;
  if (byteWidth === 2) return (dv.getUint16(0, false) ^ mask) >>> 0;
  return (raw[0]! ^ mask) >>> 0;
}

/** Minimal cursor over a byte buffer. */
export class Reader {
  pos = 0;
  constructor(readonly buf: Uint8Array) {}
  get remaining(): number { return this.buf.length - this.pos; }
  take(n: number): Uint8Array {
    if (this.pos + n > this.buf.length) throw new RangeError(`short read: want ${n}, have ${this.remaining}`);
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
}

/** Blob codec (raw bytes): passes of 4, then 2, then 1-byte chunks;
 *  each chunk read LE, XOR mask, written BE (verify_packet_codecs `blob()`). */
export function encodeBlob(data: Uint8Array, degree: 0 | 1 | 2 | 3): Uint8Array {
  if (degree === 0) return data.slice();
  const out: number[] = [];
  let buf = data;
  for (const n of [4, 2, 1] as const) {
    while (buf.length >= n) {
      let v = 0;
      for (let i = n - 1; i >= 0; i--) v = (v << 8) | buf[i]!; // LE read
      v = (v ^ FIELD_MASK[n]!) >>> 0;
      for (let i = n - 1; i >= 0; i--) out.push((v >>> (i * 8)) & 0xff); // BE write
      buf = buf.subarray(n);
    }
  }
  return Uint8Array.from(out);
}

export function decodeBlob(data: Uint8Array, degree: 0 | 1 | 2 | 3): Uint8Array {
  if (degree === 0) return data.slice();
  const out: number[] = [];
  let buf = data;
  for (const n of [4, 2, 1] as const) {
    while (buf.length >= n) {
      let v = 0;
      for (let i = 0; i < n; i++) v = (v << 8) | buf[i]!; // BE read
      v = (v ^ FIELD_MASK[n]!) >>> 0;
      for (let i = 0; i < n; i++) out.push((v >>> (i * 8)) & 0xff); // LE write (low byte first)
      buf = buf.subarray(n);
    }
  }
  return Uint8Array.from(out);
}

/** string = u16 byteLength (field-coded) + blob-coded content, no NUL. */
export function encodeString(s: string, degree: 0 | 1 | 2 | 3): Uint8Array {
  const content = new TextEncoder().encode(s);
  const len = writeScalar(content.length, 2, degree);
  const body = encodeBlob(content, degree);
  const out = new Uint8Array(len.length + body.length);
  out.set(len, 0);
  out.set(body, len.length);
  return out;
}

export function decodeString(r: Reader, degree: 0 | 1 | 2 | 3): string {
  const len = readScalar(r, 2, degree);
  const content = decodeBlob(r.take(len), degree);
  return new TextDecoder().decode(content);
}

/** keyed string (protocol §2: 720AF0/723720) — u16 byteLength (field codec) +
 *  content transformed with frameXorEncode(content, key) EVEN at degree 0.
 *  Login uses accountId key=0x11223344, password key=0x44332211. */
export function encodeKeyedString(s: string, key: number, degree: 0 | 1 | 2 | 3): Uint8Array {
  const raw = new TextEncoder().encode(s);
  const len = writeScalar(raw.length, 2, degree);
  const body = frameXorEncode(raw, key);
  const out = new Uint8Array(len.length + body.length);
  out.set(len, 0);
  out.set(body, len.length);
  return out;
}

export function decodeKeyedString(r: Reader, key: number, degree: 0 | 1 | 2 | 3): string {
  const len = readScalar(r, 2, degree);
  const body = r.take(len);
  return new TextDecoder().decode(frameXorDecode(body, key));
}
