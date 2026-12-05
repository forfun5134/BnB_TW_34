/**
 * CISmartStream — the container used by the "stream" packet fields.
 *
 * Several server -> client packets (id 39 notice, id 11 session notice) do not
 * carry plain strings: the client reads them with `sub_722A70` into a
 * `CISmartStream` and then decodes fields from it (`sub_724A30` u8,
 * `sub_724A50` u16, `sub_724C30` string = u32 length + bytes).
 *
 * Wire shape (from `sub_7239D0` / `sub_724640`):
 *
 *   u32 payloadLen            (a masked u32, like every other field)
 *   payloadLen bytes          (masked as one byte run — sub_6F2AB0)
 *     [0]      0x18           magic, checked by SetBuffer; wrong → exception
 *     [1..4]   u32 restLen    = 1 + dataLen (flag byte + data)
 *     [5]      u8 flag        0 = stored, 1 = zlib ("1.1.4", windowBits 56)
 *     [6..]    data           zlib stream when flag == 1, else raw
 *
 * Writing the container to disk (`sub_723DD0`) additionally prefixes "ssi1" and
 * a u32 checksum; that part is client-side caching and never appears on the wire.
 */
import { Reader, Writer } from './table.ts';

export const SMART_MAGIC = 0x18;
export const SMART_FLAG_STORED = 0;
export const SMART_FLAG_ZLIB = 1;

/** Build a stored (uncompressed) smart-stream body. */
export function smartBody(data: Uint8Array<ArrayBufferLike>): Uint8Array {
  const out = new Uint8Array(6 + data.length);
  out[0] = SMART_MAGIC;
  const rest = 1 + data.length;
  out[1] = (rest >>> 24) & 0xff;
  out[2] = (rest >>> 16) & 0xff;
  out[3] = (rest >>> 8) & 0xff;
  out[4] = rest & 0xff;
  out[5] = SMART_FLAG_STORED;
  out.set(data, 6);
  return out;
}

/** Build a zlib ("deflate with zlib header") smart-stream body. */
export function smartBodyDeflated(
  data: Uint8Array,
  level: 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 = 6,
): Uint8Array {
  const deflated = new Uint8Array(Bun.deflateSync(data as Uint8Array<ArrayBuffer>, { level }) as Uint8Array<ArrayBuffer>);
  const out = new Uint8Array(10 + deflated.length);
  out[0] = SMART_MAGIC;
  const rest = 5 + deflated.length;
  out[1] = (rest >>> 24) & 0xff;
  out[2] = (rest >>> 16) & 0xff;
  out[3] = (rest >>> 8) & 0xff;
  out[4] = rest & 0xff;
  out[5] = SMART_FLAG_ZLIB;
  const orig = data.length;
  out[6] = (orig >>> 24) & 0xff;
  out[7] = (orig >>> 16) & 0xff;
  out[8] = (orig >>> 8) & 0xff;
  out[9] = orig & 0xff;
  out.set(deflated, 10);
  return out;
}

/**
 * Wrap a body as the payload of a "stream" field: the masked u32 length
 * followed by the masked body.  `masked` is true for every real packet.
 */
export function smartStream(body: Uint8Array, masked = true): Uint8Array {
  return new Writer(masked).u32(body.length).bytes(body).finish();
}

/** Convenience: a stream whose body is exactly one UTF-8 string. */
export function smartText(text: string, masked = true): Uint8Array {
  return smartStream(smartBody(new TextEncoder().encode(text)), masked);
}

/**
 * Reader for the *unwrapped* body (magic and header already consumed).
 * Strings inside a smart stream are length-prefixed with a u32, not a u16
 * (`sub_724C30` → `sub_7245A0(..., 4)`).
 */
export class SmartReader {
  private off: number;
  constructor(private readonly b: Uint8Array<ArrayBufferLike>, off = 0) {
    this.off = off;
  }

  get remaining(): number {
    return this.b.length - this.off;
  }

  u8(): number {
    if (this.off + 1 > this.b.length) throw new Error('smart stream: read past end (u8)');
    return this.b[this.off++];
  }

  u16(): number {
    if (this.off + 2 > this.b.length) throw new Error('smart stream: read past end (u16)');
    const v = (this.b[this.off] << 8) | this.b[this.off + 1];
    this.off += 2;
    return v;
  }

  u32(): number {
    if (this.off + 4 > this.b.length) throw new Error('smart stream: read past end (u32)');
    const v = ((this.b[this.off] << 24) | (this.b[this.off + 1] << 16) |
               (this.b[this.off + 2] << 8) | this.b[this.off + 3]) >>> 0;
    this.off += 4;
    return v;
  }

  str(): string {
    const n = this.u32();
    return new TextDecoder().decode(this.bytes(n));
  }

  bytes(n: number): Uint8Array {
    if (this.off + n > this.b.length) throw new Error(`smart stream: read past end (${n} bytes)`);
    const v = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return v;
  }
}

/**
 * Validate a received "stream" field and return a reader over its payload.
 * Throws the same way the client does when the magic byte is wrong.
 */
export function openSmartStream(payload: Uint8Array, masked = true): SmartReader {
  const r = new Reader(payload, masked);
  // the length is a masked u32 field, the body is a masked byte run — they are
  // masked as different units, so they must be read separately.
  const len = r.u32();
  const body = r.bytes(len);
  if (body.length < 6 || body[0] !== SMART_MAGIC) {
    throw new Error(
      `CISmartStream: wrong magic number (got 0x${(body[0] ?? 0).toString(16)}, want 0x18)`,
    );
  }
  const restLen = ((body[1] << 24) | (body[2] << 16) | (body[3] << 8) | body[4]) >>> 0;
  const flag = body[5];
  const rest = body.subarray(5);
  if (rest.length < restLen) throw new Error('CISmartStream: truncated body');
  if (flag === SMART_FLAG_STORED) {
    return new SmartReader(rest, 1);
  }
  if (flag === SMART_FLAG_ZLIB) {
    const origLen = ((rest[1] << 24) | (rest[2] << 16) | (rest[3] << 8) | rest[4]) >>> 0;
    const inflated = new Uint8Array(Bun.inflateSync(rest.subarray(5, restLen) as Uint8Array<ArrayBuffer>) as Uint8Array<ArrayBuffer>);
    if (origLen !== inflated.length) throw new Error('CISmartStream: inflated size mismatch');
    return new SmartReader(inflated);
  }
  throw new Error(`CISmartStream: unknown flag ${flag}`);
}
