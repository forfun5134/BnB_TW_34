/**
 * Binary writer / reader matching CSendPacketBase's writer slots and
 * CReceivedPacketBase's readers.
 *
 * For degree 0 the client copies values verbatim; for degree 1..3 every field
 * goes through a per-type constant XOR (see wire.ts §field mask).  Passing
 * `masked: true` makes the writer/reader apply exactly those transforms, so the
 * produced bytes are what the retail client emits — and what it expects.
 */

export const FIELD_MASK = {
  u8: 0x5a,
  u16: 0xa569,
  u32: 0x96ca5395,
} as const;

export class Writer {
  private buf = new Uint8Array(64);
  private n = 0;

  constructor(private readonly masked = false) {}

  private ensure(extra: number) {
    if (this.n + extra <= this.buf.length) return;
    let cap = this.buf.length;
    while (cap < this.n + extra) cap *= 2;
    const nb = new Uint8Array(cap);
    nb.set(this.buf.subarray(0, this.n));
    this.buf = nb;
  }

  u8(v: number): this {
    this.ensure(1);
    this.buf[this.n++] = (this.masked ? v ^ FIELD_MASK.u8 : v) & 0xff;
    return this;
  }

  u16(v: number): this {
    const w = this.masked ? (v ^ FIELD_MASK.u16) & 0xffff : v & 0xffff;
    this.ensure(2);
    this.buf[this.n++] = (w >>> 8) & 0xff;
    this.buf[this.n++] = w & 0xff;
    return this;
  }

  u32(v: number): this {
    const w = this.masked ? (v ^ FIELD_MASK.u32) >>> 0 : v >>> 0;
    this.ensure(4);
    this.buf[this.n++] = (w >>> 24) & 0xff;
    this.buf[this.n++] = (w >>> 16) & 0xff;
    this.buf[this.n++] = (w >>> 8) & 0xff;
    this.buf[this.n++] = w & 0xff;
    return this;
  }

  /**
   * str16 (sub_722DC0): a u16 length followed by the bytes.  Both are masked
   * when the packet is: the length through the u16 helper, the bytes through
   * sub_6F2900's 4/2/1-byte walk.  Strings > 0x7FFF are sent as empty.
   */
  str(s: string | Uint8Array): this {
    const raw = typeof s === 'string' ? new TextEncoder().encode(s) : s;
    if (raw.length > 0x7fff) return this.u16(0);
    const bytes = this.masked ? maskRun(raw) : raw;
    this.u16(raw.length);
    this.ensure(bytes.length);
    this.buf.set(bytes, this.n);
    this.n += bytes.length;
    return this;
  }

  /** fixed-length bytes (sub_721620 / sub_721B20) */
  bytes(b: Uint8Array): this {
    const bytes = this.masked ? maskRun(b) : b;
    this.ensure(bytes.length);
    this.buf.set(bytes, this.n);
    this.n += bytes.length;
    return this;
  }

  get length(): number {
    return this.n;
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.n);
  }
}

/** Reader over a received payload with the same primitive set. */
export class Reader {
  private off = 0;
  constructor(private readonly b: Uint8Array, private readonly masked = false) {}

  get remaining(): number {
    return this.b.length - this.off;
  }

  u8(): number {
    if (this.off + 1 > this.b.length) throw new Error('read past end (u8)');
    const v = this.b[this.off++];
    return this.masked ? v ^ FIELD_MASK.u8 : v;
  }

  u16(): number {
    if (this.off + 2 > this.b.length) throw new Error('read past end (u16)');
    const v = (this.b[this.off] << 8) | this.b[this.off + 1];
    this.off += 2;
    return this.masked ? v ^ FIELD_MASK.u16 : v;
  }

  u32(): number {
    if (this.off + 4 > this.b.length) throw new Error('read past end (u32)');
    const v = ((this.b[this.off] << 24) | (this.b[this.off + 1] << 16) |
               (this.b[this.off + 2] << 8) | this.b[this.off + 3]) >>> 0;
    this.off += 4;
    return this.masked ? (v ^ FIELD_MASK.u32) >>> 0 : v;
  }

  bytes(n: number): Uint8Array {
    // Reject invalid counts before subarray coercion or cursor mutation.
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new RangeError('byte count must be a non-negative safe integer');
    }
    if (this.off + n > this.b.length) throw new Error(`read past end (${n} bytes)`);
    const v = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return this.masked ? maskRun(v) : v;
  }

  str(): string {
    const n = this.u16();
    return new TextDecoder('utf-8', { fatal: false }).decode(this.bytes(n));
  }
}

/**
 * sub_6F2900 / sub_6F2AB0: 4-byte words first, then 2, then 1 byte.  Self
 * inverse, so one function serves both directions.
 */
export function maskRun(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(b);
  let i = 0;
  for (; i + 4 <= out.length; i += 4) {
    const w = ((out[i] << 24) | (out[i + 1] << 16) | (out[i + 2] << 8) | out[i + 3]) >>> 0;
    const m = (w ^ FIELD_MASK.u32) >>> 0;
    out[i] = m >>> 24;
    out[i + 1] = (m >>> 16) & 0xff;
    out[i + 2] = (m >>> 8) & 0xff;
    out[i + 3] = m & 0xff;
  }
  if (out.length - i >= 2) {
    const w = (out[i] << 8) | out[i + 1];
    const m = w ^ FIELD_MASK.u16;
    out[i] = (m >>> 8) & 0xff;
    out[i + 1] = m & 0xff;
    i += 2;
  }
  if (i < out.length) out[i] ^= FIELD_MASK.u8;
  return out;
}
