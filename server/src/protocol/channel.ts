// Channel list packet — S→C `10` (C108 evidence, flows §頻道快取更新):
//   body = u8 updated; if updated != 0: SmartStream column
//   SmartStream envelope = 0x18 | u32le(n) | n bytes, content[0] = 0 (raw) / 1 (zlib)
//   degree 0: envelope placed raw; degree 1–3: field-coded u32 envelopeSize + blob(envelope)
//   decoded payload (65CCC7): u16le count; per channel:
//     str32 name (u32le len + raw bytes); u16le v0; u8 v1,v2; u16le v3; u8 v4..v7;
//     u16le v8,v9; u8 v10,v11
//   S→C `79` adds a u32 cacheStamp prefix gated by app+97==0 (client-side; we send plain 10).
import { concat, encodeBlob, readScalar, writeScalar, type Reader } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

export interface ChannelEntry {
  name: string;
  v0: number;
  v1: number;
  v2: number;
  v3: number;
  v4: number;
  v5: number;
  v6: number;
  v7: number;
  v8: number;
  v9: number;
  v10: number;
  v11: number;
}

/** Encode the raw channel payload (LE fields, str32 names) per 65CCC7. */
export function encodeChannelPayload(channels: ChannelEntry[]): Uint8Array {
  const enc = new TextEncoder();
  const parts: Uint8Array[] = [le16(channels.length)];
  for (const ch of channels) {
    const name = enc.encode(ch.name);
    parts.push(le32(name.length), name);
    parts.push(le16(ch.v0), Uint8Array.of(ch.v1, ch.v2), le16(ch.v3));
    parts.push(Uint8Array.of(ch.v4, ch.v5, ch.v6, ch.v7));
    parts.push(le16(ch.v8), le16(ch.v9), Uint8Array.of(ch.v10, ch.v11));
  }
  return concat(parts);
}

/** Wrap raw bytes in a SmartStream envelope (raw mode, no zlib). */
export function smartStreamEnvelope(raw: Uint8Array): Uint8Array {
  const content = new Uint8Array(raw.length + 1);
  content[0] = 0; // raw mode
  content.set(raw, 1);
  const out = new Uint8Array(5 + content.length);
  out[0] = 0x18; // magic
  new DataView(out.buffer).setUint32(1, content.length, true); // u32le n
  out.set(content, 5);
  return out;
}

/** Build S→C `10` body: opcode u16 + u8 updated=1 + SmartStream column. */
export function buildChannelList(channels: ChannelEntry[], degree: 0 | 1 | 2 | 3): Uint8Array {
  const envelope = smartStreamEnvelope(encodeChannelPayload(channels));
  const opcode = writeScalar(10, 2, degree);
  const updated = writeScalar(1, 1, degree);
  if (degree === 0) {
    const out = new Uint8Array(opcode.length + updated.length + envelope.length);
    out.set(opcode, 0);
    out.set(updated, opcode.length);
    out.set(envelope, opcode.length + updated.length);
    return out;
  }
  const size = writeScalar(envelope.length, 4, degree);
  const blob = encodeBlob(envelope, degree);
  const out = new Uint8Array(opcode.length + updated.length + size.length + blob.length);
  out.set(opcode, 0);
  out.set(updated, opcode.length);
  out.set(size, opcode.length + updated.length);
  out.set(blob, opcode.length + updated.length + size.length);
  return out;
}

/** Decode a channel payload (for tests / future request handling). */
export function decodeChannelPayload(r: Reader): ChannelEntry[] {
  const count = readLe16(r);
  const dec = new TextDecoder();
  const out: ChannelEntry[] = [];
  for (let i = 0; i < count; i++) {
    const nameLen = readLe32(r);
    const name = dec.decode(r.take(nameLen));
    out.push({
      name,
      v0: readLe16(r),
      v1: r.take(1)[0]!,
      v2: r.take(1)[0]!,
      v3: readLe16(r),
      v4: r.take(1)[0]!,
      v5: r.take(1)[0]!,
      v6: r.take(1)[0]!,
      v7: r.take(1)[0]!,
      v8: readLe16(r),
      v9: readLe16(r),
      v10: r.take(1)[0]!,
      v11: r.take(1)[0]!,
    });
  }
  return out;
}

function le16(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v & 0xffff, true);
  return b;
}
function le32(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}
function readLe16(r: Reader): number {
  const b = r.take(2);
  return new DataView(b.buffer, b.byteOffset).getUint16(0, true);
}
function readLe32(r: Reader): number {
  const b = r.take(4);
  return new DataView(b.buffer, b.byteOffset).getUint32(0, true);
}

// --- CUserMap page request (C→S 64 / 79, C136) --------------------------------
// Both opcodes share ONE wire shape: a single u16 requested index
// (sub_4C4798 → C→S 64, sub_4C4815 → C→S 79; both `u16(v3)` writers).
// The C-side twin fields prove the pairing: request reads CUserMap+1047/+2095
// (index) with pending +1049/+2096; S→C 72 (sub_4C5051) answers 64 by writing
// `u16 index + u8 count + count×UserSimpleInfo`, clearing pending +1049 and
// stamping +1048=timeGetTime(); S→C 69 (sub_4C50F2) answers 79 the same way
// against +2095/+2096. DISAMBIGUATION: C→S 79 here is the CUserMap list page
// request — unrelated to S→C 79 (channel-cache stamp gate, channel.ts header)
// and to S→C 64 (object-DB apply sub_4DB638). Page contents are E-domain
// (list data not evidenced offline) → Server records and does not answer.
export interface UserPageIndex {
  /** Requested zero-based page index (client local; u16 on the wire). */
  index: number;
}

/** C→S `64`/`79` — CUserMap page request body: `u16 index` (degree 2). */
export function decodeUserPageIndex(r: Reader, degree: Degree): UserPageIndex {
  return { index: readScalar(r, 2, degree) };
}
