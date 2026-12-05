// 字节读写器：全部大端；提供 CA.exe 里的"掩码变体"（degree >= 1 时字段被异或）。
//
// 对应 CA.exe 函数：
//   明文  写 6F2610(u8) 6F2620(u16) 6F2630(u32) 6F2660(u64) 6F26D0(str)
//   掩码  写 6F2830(u8^5A) 6F2840(u16^A569) 6F2860(u32^96CA5395) 6F2890(u64 半掩码)
//   明文  读 6F29C0 6F29D0 6F29F0 6F2A20 6F27F0
//   块掩码    6F2900(写) / 6F2AB0(读)

export const MASK8 = 0x5a;
export const MASK16 = 0xa569;
export const MASK32 = 0x96ca5395;
export const MASK64_HI = 0x71b18589; // 只作用于低 32 位（见 6F2890）

export class Writer {
  private buf: number[] = [];

  get length(): number {
    return this.buf.length;
  }

  bytes(): Uint8Array {
    return Uint8Array.from(this.buf);
  }

  raw(b: Uint8Array | number[]): this {
    for (const x of b) this.buf.push(x & 0xff);
    return this;
  }

  u8(v: number): this {
    this.buf.push(v & 0xff);
    return this;
  }

  /** 明文 u16 大端 */
  u16(v: number): this {
    return this.raw([(v >>> 8) & 0xff, v & 0xff]);
  }

  /** 明文 u32 大端 */
  u32(v: number): this {
    const x = v >>> 0;
    return this.raw([(x >>> 24) & 0xff, (x >>> 16) & 0xff, (x >>> 8) & 0xff, x & 0xff]);
  }

  u64(v: bigint): this {
    return this.u32(Number((v >> 32n) & 0xffffffffn)).u32(Number(v & 0xffffffffn));
  }

  /** 字符串：u16 大端长度 + 裸字节（无 NUL），对应 6F26D0 */
  str(s: string): this {
    const b = Buffer.from(s, 'latin1');
    this.u16(b.length);
    return this.raw(b);
  }

  /** blob：u32 大端长度 + 字节 */
  blob(b: Uint8Array): this {
    this.u32(b.length);
    return this.raw(b);
  }
}

export class Reader {
  private pos: number;
  private readonly view: DataView;
  private readonly data: Uint8Array;

  constructor(bytes: Uint8Array, start = 0) {
    this.data = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = start;
  }

  get offset(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.data.length - this.pos;
  }

  private need(n: number): void {
    if (this.pos + n > this.data.length) throw new RangeError('Reader: out of data');
  }

  u8(): number {
    this.need(1);
    return this.data[this.pos++];
  }

  u16(): number {
    this.need(2);
    const v = this.view.getUint16(this.pos, false);
    this.pos += 2;
    return v;
  }

  u32(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos, false);
    this.pos += 4;
    return v;
  }

  u64(): bigint {
    return (BigInt(this.u32()) << 32n) | BigInt(this.u32());
  }

  /** 掩码 u8（degree >= 1） */
  mu8(): number {
    return this.u8() ^ MASK8;
  }

  /** 掩码 u16（degree >= 1），与 6F29D0 等价：先读大端再异或 */
  mu16(): number {
    return this.u16() ^ MASK16;
  }

  /** 掩码 u32（degree >= 1） */
  mu32(): number {
    return (this.u32() ^ MASK32) >>> 0;
  }

  str(): string {
    const n = this.u16();
    this.need(n);
    const s = Buffer.from(this.data.subarray(this.pos, this.pos + n)).toString('latin1');
    this.pos += n;
    return s;
  }

  blob(): Uint8Array {
    const n = this.u32();
    this.need(n);
    const b = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }

  bytesOf(n: number): Uint8Array {
    this.need(n);
    const b = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }
}
