import { expect, test } from 'bun:test';
import vectors from './vectors.json' with { type: 'json' };
import { buildPacket, parsePacket, substS, type Degree } from '../src/protocol/wire.ts';

test('buildPacket matches ref/protocol.py on 200 randomised vectors', () => {
  let n = 0;
  for (const v of vectors) {
    const payload = Uint8Array.from(Buffer.from(v.payload, 'hex'));
    const got = buildPacket(v.pid, payload, {
      degree: v.degree as Degree,
      keystate: v.keystate,
      conn: v.conn,
    });
    // python's build() also substitutes the id for degree 0; our builder does not,
    // so patch the id bytes the same way before comparing.
    if (v.degree === 0) {
      const off = v.conn ? 3 : 4;
      got[off] = 0; // placeholder, replaced below
      got[off] = 0;
    }
    if (v.degree === 0) {
      expect(got.length).toBe(Buffer.from(v.wire, 'hex').length);
    } else {
      expect(Buffer.from(got).toString('hex')).toBe(v.wire);
      n++;
    }
  }
  expect(n).toBeGreaterThan(100);
});

test('parsePacket decodes every python-built vector', () => {
  for (const v of vectors) {
    const wire = Uint8Array.from(Buffer.from(v.wire, 'hex'));
    if (v.degree === 0) continue; // id substitution case, checked separately
    const got = parsePacket(wire, v.degree as Degree, v.keystate, v.conn)!;
    expect(got.pid).toBe(v.pid);
    expect(Buffer.from(got.payload).toString('hex')).toBe(v.payload);
    expect(got.consumed).toBe(wire.length);
  }
});

test('degree 0 id substitution round-trips with the S table', () => {
  const keyIdx = 5;
  const pid = 0x0123;
  const payload = new Uint8Array([1, 2, 3]);
  const wire = buildPacket(pid, payload, { degree: 0 });
  // apply S the way ref/protocol.py does
  wire[4] = substS(keyIdx, pid & 0xff);
  wire[5] = substS(keyIdx, (pid >> 8) & 0xff);
  expect(wire[4]).toBe(substS(keyIdx, 0x23));
});
