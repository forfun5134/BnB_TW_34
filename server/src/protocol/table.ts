/** Binary writer matching CSendPacketBase's writer slots (u8/u16/u32/str16/bytes). */
export class Writer {
  private buf = new Uint8Array(64);
  private n = 0;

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
    this.buf[this.n++] = v & 0xff;
    return this;
  }

  u16(v: number): this {
    this.ensure(2);
    this.buf[this.n++] = (v >>> 8) & 0xff;
    this.buf[this.n++] = v & 0xff;
    return this;
  }

  u32(v: number): this {
    this.ensure(4);
    this.buf[this.n++] = (v >>> 24) & 0xff;
    this.buf[this.n++] = (v >>> 16) & 0xff;
    this.buf[this.n++] = (v >>> 8) & 0xff;
    this.buf[this.n++] = v & 0xff;
    return this;
  }

  /** str16: u16 length + raw bytes (sub_722DC0). Strings > 0x7FFF are sent empty. */
  str(s: string | Uint8Array): this {
    const bytes = typeof s === 'string' ? new TextEncoder().encode(s) : s;
    if (bytes.length > 0x7fff) return this.u16(0);
    this.u16(bytes.length);
    this.ensure(bytes.length);
    this.buf.set(bytes, this.n);
    this.n += bytes.length;
    return this;
  }

  /** fixed-length bytes (sub_721620) */
  bytes(b: Uint8Array): this {
    this.ensure(b.length);
    this.buf.set(b, this.n);
    this.n += b.length;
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
  constructor(private readonly b: Uint8Array) {}

  get remaining(): number {
    return this.b.length - this.off;
  }

  u8(): number {
    if (this.off + 1 > this.b.length) throw new Error('read past end (u8)');
    return this.b[this.off++];
  }

  u16(): number {
    if (this.off + 2 > this.b.length) throw new Error('read past end (u16)');
    const v = (this.b[this.off] << 8) | this.b[this.off + 1];
    this.off += 2;
    return v;
  }

  u32(): number {
    if (this.off + 4 > this.b.length) throw new Error('read past end (u32)');
    const v = ((this.b[this.off] << 24) | (this.b[this.off + 1] << 16) |
               (this.b[this.off + 2] << 8) | this.b[this.off + 3]) >>> 0;
    this.off += 4;
    return v;
  }

  bytes(n: number): Uint8Array {
    if (this.off + n > this.b.length) throw new Error(`read past end (${n} bytes)`);
    const v = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return v;
  }

  str(): string {
    const n = this.u16();
    return new TextDecoder('utf-8', { fatal: false }).decode(this.bytes(n));
  }
}
