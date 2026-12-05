/**
 * BnB TW 3.4 wire protocol — verified port of the client's framing/crypto.
 *
 * Every constant is derived from CA.exe; see docs/01-wire-protocol.md.
 *   framing  sub_721230 / sub_7217C0 / sub_7219D0 (TCP)
 *            sub_721E00 / sub_722370 / sub_722560 (connect)
 *   crc      sub_6F2360 + sub_6F2400  (CRC-32, poly 0x04C11DB7, MSB-first)
 *            sub_6F24F0 + sub_6F2590  (CRC-8,  poly 0x107)
 *   cipher   sub_720F10 (encrypt) / sub_720FB0 (decrypt)
 *   subst    byte_8CE480 (S) / byte_8CF480 (A), A = S^-1 per row
 */

// ---------------------------------------------------------------- checksums

const CRC32_TBL = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i << 24;
  for (let b = 0; b < 8; b++) {
    c = c & 0x80000000 ? ((c << 1) ^ 0x04c11db7) >>> 0 : (c << 1) >>> 0;
  }
  CRC32_TBL[i] = c;
}

export function crc32(seed: number, data: Uint8Array): number {
  let s = seed >>> 0;
  for (let i = 0; i < data.length; i++) {
    s = (CRC32_TBL[((s >>> 24) ^ data[i]) & 0xff] ^ (s << 8)) >>> 0;
  }
  return s >>> 0;
}

const CRC8_TBL = new Uint8Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let b = 0; b < 8; b++) c = c & 0x80 ? ((c << 1) ^ 0x107) & 0xff : (c << 1) & 0xff;
  CRC8_TBL[i] = c;
}

export function crc8(seed: number, data: Uint8Array): number {
  let s = seed & 0xff;
  for (let i = 0; i < data.length; i++) s = CRC8_TBL[s ^ data[i]];
  return s;
}

// ------------------------------------------------------------------- cipher

const KEY0 = 0x53351d9c;
const KEY_STEP = 0x63c63c63; // 1674226915

/**
 * sub_720F10 (encrypt) / sub_720FB0 (decrypt).
 *
 *   k0 = keystate ^ 0x53351D9C,  k(i+1) = k(i) - 0x63C63C63
 *   encrypt: out[i] = k(i) ^ in[i] ^ in[i-1]     (in[-1] = 0)
 *   decrypt: out[i] = k(i) ^ in[i] ^ out[i-1]    (out[-1] = 0)
 * Trailing 1..3 bytes are XORed with the bytes of the last plaintext word, LSB first.
 */
export function chainXor(data: Uint8Array, keystate: number, decrypt: boolean): Uint8Array {
  const n = data.length;
  const words = n >>> 2;
  const out = new Uint8Array(n);
  let seed = (keystate ^ KEY0) >>> 0;
  let prev = 0;
  for (let i = 0; i < words; i++) {
    const off = i * 4;
    const cur = ((data[off] << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3]) >>> 0;
    const x = (cur ^ seed ^ prev) >>> 0;
    out[off] = x >>> 24;
    out[off + 1] = (x >>> 16) & 0xff;
    out[off + 2] = (x >>> 8) & 0xff;
    out[off + 3] = x & 0xff;
    prev = decrypt ? x : cur;
    seed = (seed - KEY_STEP) >>> 0;
  }
  const src = decrypt ? out : data;
  let last = words
    ? ((src[(words - 1) * 4] << 24) | (src[(words - 1) * 4 + 1] << 16) |
       (src[(words - 1) * 4 + 2] << 8) | src[(words - 1) * 4 + 3]) >>> 0
    : (keystate ^ KEY0) >>> 0;
  for (let k = 0; k < n - words * 4; k++) {
    out[words * 4 + k] = data[words * 4 + k] ^ ((last >>> (8 * k)) & 0xff);
  }
  return out;
}

// ------------------------------------------------------- substitution tables

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const DIR = import.meta.dir;

function loadTbl(name: string): Uint8Array {
  const b = new Uint8Array(readFileSync(join(DIR, name)));
  if (b.length !== 0x1000) throw new Error(`${name} must be 4096 bytes, got ${b.length}`);
  return b;
}

/** S = 0x8CE480 (client "send"/accept), A = 0x8CF480 (per-row inverse of S) */
export const SUB = { S: loadTbl('tbl_8CE480.bin'), A: loadTbl('tbl_8CF480.bin') };

export function substS(row: number, b: number): number {
  return SUB.S[(row & 15) * 256 + (b & 0xff)];
}
export function substA(row: number, b: number): number {
  return SUB.A[(row & 15) * 256 + (b & 0xff)];
}

// ------------------------------------------------------------------ framing

export const DEGREE = { PLAIN: 0, CRC32: 1, CRC8: 2, CRC8_LONG: 3 } as const;
export type Degree = 0 | 1 | 2 | 3;

/** total = lengthField + HDR[degree]; body starts at BODY_OFF[degree] */
export const HDR: Record<Degree, number> = { 0: 4, 1: 8, 2: 5, 3: 7 };
export const BODY_OFF: Record<Degree, number> = { 0: 4, 1: 4, 2: 4, 3: 6 };
export const CONN_HDR: Record<Degree, number> = { 0: 3, 1: 7, 2: 4, 3: 6 };
export const CONN_BODY_OFF: Record<Degree, number> = { 0: 3, 1: 3, 2: 3, 3: 5 };

export interface BuildOpts {
  degree?: Degree;
  keystate?: number;
  conn?: boolean;
  /** header byte 0; 0x67 makes the client adopt keyIdx = 0 on its first packet */
  headerByte?: number;
}

/** Server -> client. `payload` is everything after the u16 packet id. */
export function buildPacket(pid: number, payload: Uint8Array, opts: BuildOpts = {}): Uint8Array {
  const degree = (opts.degree ?? DEGREE.CRC8) as Degree;
  const conn = opts.conn ?? false;
  const keystate = opts.keystate ?? 0;
  const hdrT = conn ? CONN_HDR : HDR;
  const offT = conn ? CONN_BODY_OFF : BODY_OFF;

  const body = new Uint8Array(2 + payload.length);
  body[0] = (pid >>> 8) & 0xff;
  body[1] = pid & 0xff;
  body.set(payload, 2);

  const hdr = hdrT[degree];
  const enc = degree === 0 ? body : chainXor(body, keystate, false);
  const tail = degree === 1 ? 4 : degree === 0 ? 0 : 1;

  // total = length field + HDR[degree]; HDR already accounts for the trailing
  // CRC, so the length field carries the body length itself (see ref/protocol.py).
  const total = hdr + enc.length;
  const out = new Uint8Array(total);
  const bodyOff = offT[degree];
  out[bodyOff - 2] = (enc.length >>> 8) & 0xff;
  out[bodyOff - 1] = enc.length & 0xff;
  out[0] = opts.headerByte ?? 0;
  out.set(enc, bodyOff);

  if (degree === 1) {
    const c = crc32(keystate, enc);
    const at = total - 4;
    out[at] = c >>> 24; out[at + 1] = (c >>> 16) & 0xff;
    out[at + 2] = (c >>> 8) & 0xff; out[at + 3] = c & 0xff;
  } else if (degree >= 2) {
    out[total - 1] = crc8(keystate, enc);
  }
  return out;
}

export interface Parsed {
  pid: number;
  payload: Uint8Array;
  consumed: number;
}

/** Client -> server. Returns null when more bytes are needed. Throws on bad CRC. */
export function parsePacket(buf: Uint8Array, degree: Degree = 2, keystate = 0, conn = false): Parsed | null {
  const hdrT = conn ? CONN_HDR : HDR;
  const offT = conn ? CONN_BODY_OFF : BODY_OFF;
  const hdr = hdrT[degree];
  if (buf.length < hdr) return null;
  const lenAt = offT[degree] - 2;
  const len = (buf[lenAt] << 8) | buf[lenAt + 1];
  const total = len + hdr;
  if (buf.length < total) return null;

  const raw = buf.subarray(offT[degree], offT[degree] + len);
  if (degree === 0) {
    return { pid: (raw[0] << 8) | raw[1], payload: raw.subarray(2), consumed: total };
  }
  if (degree === 1) {
    const want = ((buf[total - 4] << 24) | (buf[total - 3] << 16) | (buf[total - 2] << 8) | buf[total - 1]) >>> 0;
    if (crc32(keystate, raw) !== want) throw new Error('crc32 mismatch');
  } else if (crc8(keystate, raw) !== buf[total - 1]) {
    throw new Error('crc8 mismatch');
  }
  const body = chainXor(raw, keystate, true);
  return { pid: (body[0] << 8) | body[1], payload: body.subarray(2), consumed: total };
}

// -------------------------------------------------------- header handshake

/** Client's first-packet rejection formula (sub_724F30). */
export function headerByte0(keyIdx: number, recvKeystate: number): number {
  return ((keyIdx + 231) ^ (102 + recvKeystate)) & 0xff;
}

/** Substitution value that makes the client decode `pid` in plaintext mode. */
export function substitutedId(pid: number, keyIdx: number): number {
  return substA(keyIdx, pid & 0xff);
}
