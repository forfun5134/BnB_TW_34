// Frame assembly — protocol §1: H=1 (Connect handshake) / H=2 (Base).
// length = body byte count (no prefix/length/trailer):
//   degree 0: u16be,               body raw,        no trailer,   overhead Base 4 / Conn 3
//   degree 1: u16be ^ 0xA569,      frameXor, u32be CRC32,         overhead Base 8 / Conn 7
//   degree 2: u16be ^ 0xA569,      frameXor, u8  CRC8,            overhead Base 5 / Conn 4
//   degree 3: u32be ^ 0x96CA5395,  frameXor, u8  CRC8,            overhead Base 7 / Conn 6
// Base +1 byte is unknown: serializer does not write it, parser skips it.
// CRC input = body BEFORE frame XOR, AFTER field codec (incl. opcode).
// Prefix byte (+0) comes from prefix state (per-connection).

import { crc32, crc8 } from './crc';
import { frameXorDecode, frameXorEncode } from './frameXor';

export type Degree = 0 | 1 | 2 | 3;
export type FrameKind = 'base' | 'connect';

export const H: Record<FrameKind, number> = { connect: 1, base: 2 };

export interface BuiltFrame {
  /** Full wire bytes including prefix byte. */
  bytes: Uint8Array;
}

/** Build one frame around an already field-coded body (incl. opcode). */
export function buildFrame(
  kind: FrameKind,
  degree: Degree,
  bodyFieldCoded: Uint8Array,
  prefixByte: number,
  counter: number,
): Uint8Array {
  const h = H[kind];
  let lenBytes: Uint8Array;
  let trailer: Uint8Array;
  let payload: Uint8Array;
  switch (degree) {
    case 0:
      lenBytes = u16be(bodyFieldCoded.length);
      trailer = new Uint8Array(0);
      payload = bodyFieldCoded;
      break;
    case 1:
      lenBytes = u16be(bodyFieldCoded.length ^ 0xa569);
      trailer = u32be(crc32(bodyFieldCoded));
      payload = frameXorEncode(bodyFieldCoded, counter);
      break;
    case 2:
      lenBytes = u16be(bodyFieldCoded.length ^ 0xa569);
      trailer = Uint8Array.of(crc8(bodyFieldCoded));
      payload = frameXorEncode(bodyFieldCoded, counter);
      break;
    case 3:
      lenBytes = u32be(bodyFieldCoded.length ^ 0x96ca5395);
      trailer = Uint8Array.of(crc8(bodyFieldCoded));
      payload = frameXorEncode(bodyFieldCoded, counter);
      break;
  }
  const out = new Uint8Array(h + lenBytes.length + payload.length + trailer.length);
  let o = 0;
  out[o++] = prefixByte & 0xff;
  // length starts at +H: bytes +1..H-1 are the prefix zone (Base +1 unknown byte = 0)
  while (o < h) out[o++] = 0;
  out.set(lenBytes, o);
  o += lenBytes.length;
  out.set(payload, o);
  o += payload.length;
  out.set(trailer, o);
  return out;
}

/** Try to parse one frame from `buf`; returns null when incomplete. */
export function parseFrame(
  kind: FrameKind,
  degree: Degree,
  buf: Uint8Array,
  counter: number,
): { frame: { bodyFieldCoded: Uint8Array; total: number } } | null {
  const h = H[kind];
  const lenW = degree === 3 ? 4 : 2;
  const headerEnd = h + lenW;
  if (buf.length < headerEnd) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let bodyLen: number;
  if (degree === 3) {
    bodyLen = (dv.getUint32(h, false) ^ 0x96ca5395) >>> 0;
  } else {
    const raw = dv.getUint16(h, false);
    bodyLen = degree === 0 ? raw : (raw ^ 0xa569) >>> 0;
  }
  const trailerW = degree === 1 ? 4 : degree === 0 ? 0 : 1;
  const total = headerEnd + bodyLen + trailerW;
  if (buf.length < total) return null;
  const payload = buf.subarray(headerEnd, headerEnd + bodyLen);
  const trailer = buf.subarray(headerEnd + bodyLen, total);
  let body: Uint8Array;
  if (degree === 0) {
    body = payload.slice();
  } else {
    body = frameXorDecode(payload, counter);
    if (degree === 1) {
      const want = crc32(body);
      const got = dv.getUint32(headerEnd + bodyLen, false);
      if (want !== got) throw new Error(`CRC32 mismatch: want ${want.toString(16)} got ${got.toString(16)}`);
    } else {
      const want = crc8(body);
      const got = trailer[0];
      if (want !== got) throw new Error(`CRC8 mismatch: want ${want} got ${got}`);
    }
  }
  return { frame: { bodyFieldCoded: body, total } };
}

function u16be(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v & 0xffff, false);
  return b;
}
function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}
