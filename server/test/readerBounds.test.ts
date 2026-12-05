import { expect, test } from 'bun:test';
import { Reader, Writer } from '../src/protocol/table.ts';

test('invalid byte counts cannot rewind, fractionalize or poison the reader cursor', () => {
  for (const masked of [false, true]) {
    for (const n of [-1, -0.5, 0.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      const r = new Reader(new Writer(masked).u8(11).u8(22).u8(33).finish(), masked);
      expect(r.u8()).toBe(11);
      expect(() => r.bytes(n)).toThrow('non-negative safe integer');
      expect(r.remaining).toBe(2);
      expect(r.u8()).toBe(22);
      expect(r.u8()).toBe(33);
    }
  }
});

test('valid byte-count boundaries preserve the cursor on oversized reads', () => {
  for (const masked of [false, true]) {
    const raw = new Uint8Array([1, 2, 3]);
    const r = new Reader(new Writer(masked).bytes(raw).finish(), masked);
    expect(r.bytes(0)).toEqual(new Uint8Array());
    for (const n of [4, Number.MAX_SAFE_INTEGER]) {
      expect(() => r.bytes(n)).toThrow('read past end');
      expect(r.remaining).toBe(3);
    }
    expect(r.bytes(3)).toEqual(raw);
    expect(r.remaining).toBe(0);
    expect(r.bytes(0)).toEqual(new Uint8Array());
    expect(() => r.bytes(1)).toThrow('read past end');
  }
});

test('str16 writer retains recovered oversized-string empty encoding and byte-length threshold', () => {
  for (const masked of [false, true]) {
    for (const raw of [new Uint8Array(0x7fff).fill(65), new Uint8Array(0x8000).fill(65)]) {
      const wire = new Writer(masked).str(raw).u8(7).finish();
      const r = new Reader(wire, masked);
      const n = r.u16();
      expect(n).toBe(raw.length <= 0x7fff ? raw.length : 0);
      expect(r.bytes(n)).toEqual(raw.length <= 0x7fff ? raw : new Uint8Array());
      expect(r.u8()).toBe(7);
      expect(r.remaining).toBe(0);
    }
    // UTF-8 byte length, not JS UTF-16 code-unit count, controls this boundary.
    const r = new Reader(new Writer(masked).str('界'.repeat(10923)).u8(7).finish(), masked);
    expect(r.str()).toBe('');
    expect(r.u8()).toBe(7);
  }
});
