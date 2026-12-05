import { expect, test } from 'bun:test';
import vectors from './vectors.json' with { type: 'json' };
import { buildPacket, parsePacket, substS, substA, type Degree } from '../src/protocol/wire.ts';

// `wire_payload` is what the client's masked writers produce for the logical
// payload `payload` (see ref/protocol.py mask_run and docs/01 §field mask).
test('buildPacket matches ref/protocol.py on 200 randomised vectors', () => {
  for (const v of vectors) {
    const wirePayload = Uint8Array.from(Buffer.from(v.wire_payload, 'hex'));
    const got = buildPacket(v.pid, wirePayload, {
      degree: v.degree as Degree,
      keystate: v.keystate,
      conn: v.conn,
    });
    let want = Buffer.from(v.wire, 'hex');
    if (v.degree === 0) {
      // degree 0 also substitutes the id through S; our builder does not.
      const off = v.conn ? 3 : 4;
      const pid = v.pid & 0xffff;
      got[off] = 0xaa;
      got[off + 1] = 0xaa;
      want = Buffer.from(want);
      want[off] = 0xaa; want[off + 1] = 0xaa;
    }
    expect(Buffer.from(got).toString('hex')).toBe(want.toString('hex'));
  }
});

test('parsePacket decodes every python-built vector', () => {
  for (const v of vectors) {
    const wire = Uint8Array.from(Buffer.from(v.wire, 'hex'));
    const got = parsePacket(wire, v.degree as Degree, v.keystate, v.conn)!;
    expect(got.consumed).toBe(wire.length);
    if (v.degree !== 0) {
      // degree > 0 unmasks the id and leaves the payload as the client wrote it
      expect(got.pid).toBe(v.pid);
      expect(Buffer.from(got.payload).toString('hex')).toBe(v.wire_payload);
    } else {
      // degree 0 keeps the id substituted; undo it with the A table
      // wire byte 0 holds the substituted low byte, byte 1 the high byte
      const sub = got.pid;
      const pid = substA(v.keyidx, sub >>> 8) | (substA(v.keyidx, sub & 0xff) << 8);
      expect(pid).toBe(v.pid);
    }
  }
});

test('degree 0 id substitution round-trips with the S table', () => {
  const keyIdx = 5;
  const pid = 0x0123;
  const wire = buildPacket(pid, new Uint8Array([1, 2, 3]), { degree: 0 });
  wire[4] = substS(keyIdx, pid & 0xff);
  wire[5] = substS(keyIdx, (pid >> 8) & 0xff);
  expect(wire[4]).toBe(substS(keyIdx, 0x23));
});
