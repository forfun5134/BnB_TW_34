import { describe, expect, test } from 'bun:test';
import {
  crc8, crc32, chainXor, buildPacket, parsePacket, substA, substS,
  headerByte0, DEGREE, HDR, CONN_HDR, BODY_OFF, CONN_BODY_OFF, MAX_PAYLOAD_LENGTH,
} from '../src/protocol/wire.ts';
import { Writer, Reader, maskRun } from '../src/protocol/table.ts';

describe('checksum tables', () => {
  test('CRC-32 table matches the client (poly 0x04C11DB7, MSB-first)', () => {
    // sub_6F2360 computes table[1] = 0x04C11DB7
    expect(crc32(0, new Uint8Array([0]))).toBe(0);
    expect(crc32(0, new Uint8Array([0x01]))).toBe(0x04c11db7); // table[1] == poly
  });

  test('CRC-8 table uses poly 0x107', () => {
    // table[1] == 0x07 for poly 0x107
    expect(crc8(0, new Uint8Array([0x00]))).toBe(0);
    expect(crc8(0, new Uint8Array([0x01]))).toBe(0x07);
  });
});

describe('chain XOR (sub_720F10 / sub_720FB0)', () => {
  for (const len of [0, 1, 2, 3, 4, 5, 7, 8, 9, 12, 13, 64]) {
    test(`round-trips at length ${len}`, () => {
      const data = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 11) & 0xff);
      const enc = chainXor(data, 40, false);
      const dec = chainXor(enc, 40, true);
      expect(Array.from(dec)).toEqual(Array.from(data));
    });
  }

  test('is not symmetric (encrypt != decrypt)', () => {
    const data = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    const enc = chainXor(data, 40, false);
    const asEnc = chainXor(enc, 40, false);
    expect(Array.from(asEnc)).not.toEqual(Array.from(data));
  });
});

describe('substitution tables', () => {
  test('A is the inverse of S on every row', () => {
    for (let row = 0; row < 16; row++) {
      for (let b = 0; b < 256; b++) {
        expect(substA(row, substS(row, b))).toBe(b);
      }
    }
  });
});

describe('framing', () => {
  const payload = new TextEncoder().encode('hello world');

  for (const degree of [0, 1, 2, 3] as const) {
    test(`degree ${degree} round-trips (game framing)`, () => {
      const pkt = buildPacket(394, payload, { degree, keystate: 40 });
      expect(pkt.length).toBe(HDR[degree] + 2 + payload.length);
      const got = parsePacket(pkt, degree, 40)!;
      expect(got.pid).toBe(394);
      expect(Array.from(got.payload)).toEqual(Array.from(payload));
      expect(got.consumed).toBe(pkt.length);
    });

    test(`degree ${degree} round-trips (connect framing)`, () => {
      const pkt = buildPacket(9, payload, { degree, keystate: 7, conn: true });
      expect(pkt.length).toBe(CONN_HDR[degree] + 2 + payload.length);
      const got = parsePacket(pkt, degree, 7, true)!;
      expect(got.pid).toBe(9);
      expect(Array.from(got.payload)).toEqual(Array.from(payload));
    });
  }

  test('degree 2 length field is the body length', () => {
    const pkt = buildPacket(81, payload, { degree: DEGREE.CRC8 });
    const len = (pkt[2] << 8) | pkt[3];
    expect(len).toBe(2 + payload.length);
    expect(pkt.length).toBe(len + HDR[2]);
  });

  test('parse returns null until the whole packet arrived', () => {
    const pkt = buildPacket(81, payload, { degree: DEGREE.CRC8 });
    expect(parsePacket(pkt.subarray(0, pkt.length - 1), DEGREE.CRC8)).toBeNull();
  });

  test('parse rejects a corrupted crc8', () => {
    const pkt = buildPacket(81, payload, { degree: DEGREE.CRC8 });
    pkt[pkt.length - 1] ^= 0xff;
    expect(() => parsePacket(pkt, DEGREE.CRC8)).toThrow('crc8 mismatch');
  });

  test('parse rejects a corrupted crc32', () => {
    const pkt = buildPacket(81, payload, { degree: DEGREE.CRC32 });
    pkt[pkt.length - 1] ^= 0xff;
    expect(() => parsePacket(pkt, DEGREE.CRC32)).toThrow('crc32 mismatch');
  });

  test('header byte 0 for a first packet that yields keyIdx 0', () => {
    // client: keyIdx = (b0 ^ (102 + recvKeyState)) - 231 ; with keyState 40 -> 0x67 gives 0
    const b0 = headerByte0(0, 40);
    expect(b0).toBe(0x69); // 231 ^ 142
    expect(((b0 ^ (102 + 40)) - 231) & 0xff).toBe(0);
  });

  test('rolling keyState produces a rolling header byte', () => {
    expect(headerByte0(0, 43)).toBe(((0 + 231) ^ (102 + 43)) & 0xff);
  });
});

describe('field mask (degree > 0)', () => {
  const unmasked = new Writer(false).u8(0x12).u16(0x3456).u32(0x789abcde).str('AB').finish();
  const masked = new Writer(true).u8(0x12).u16(0x3456).u32(0x789abcde).str('AB').finish();

  test('u8/u16/u32 use 0x5A / 0xA569 / 0x96CA5395', () => {
    expect(masked[0]).toBe(0x12 ^ 0x5a);
    expect(((masked[1] << 8) | masked[2])).toBe(0x3456 ^ 0xa569);
    const w = ((masked[3] << 24) | (masked[4] << 16) | (masked[5] << 8) | masked[6]) >>> 0;
    expect(w).toBe((0x789abcde ^ 0x96ca5395) >>> 0);
  });

  test('str16 masks its length like a u16 and its bytes as a run', () => {
    const len = (masked[7] << 8) | masked[8];
    expect(len).toBe(2 ^ 0xa569);
    // a 2-byte run is masked as one u16 unit (sub_6F2900 -> sub_6F2840)
    expect(((masked[9] << 8) | masked[10])).toBe(0x4142 ^ 0xa569);
  });

  test('masking is self-inverse through Reader', () => {
    const r = new Reader(masked, true);
    expect(r.u8()).toBe(0x12);
    expect(r.u16()).toBe(0x3456);
    expect(r.u32()).toBe(0x789abcde);
    expect(r.str()).toBe('AB');
  });

  test('masked and unmasked writers disagree only by the mask', () => {
    expect(masked.length).toBe(unmasked.length);
    expect(Array.from(masked)).not.toEqual(Array.from(unmasked));
  });

  test('the packet id is a masked u16 field', () => {
    const pkt = buildPacket(4, new Uint8Array([0x00]), { degree: DEGREE.CRC8 });
    // parse undoes the cipher and the mask
    expect(parsePacket(pkt, DEGREE.CRC8, 0)!.pid).toBe(4);
    // and the masked form is what the cipher sees
    const maskedId = new Writer(true).u16(4).finish();
    expect(((maskedId[0] << 8) | maskedId[1])).toBe(4 ^ 0xa569);
  });
});


test('framing rejects bodies missing all or part of the packet id, even with valid CRC', () => {
  for (const degree of [0, 1, 2, 3] as const) {
    for (const conn of [false, true]) {
      for (const length of [0, 1]) {
        const header = (conn ? CONN_HDR : HDR)[degree];
        const offset = (conn ? CONN_BODY_OFF : BODY_OFF)[degree];
        const body = degree === 0 ? new Uint8Array(length) : chainXor(new Uint8Array(length), 40, false);
        const wire = new Uint8Array(header + length);
        wire[offset - 2] = 0;
        wire[offset - 1] = length;
        wire.set(body, offset);
        if (degree === 1) {
          new DataView(wire.buffer).setUint32(wire.length - 4, crc32(40, body));
        } else if (degree >= 2) {
          wire[wire.length - 1] = crc8(40, body);
        }
        expect(() => parsePacket(wire, degree, 40, conn)).toThrow('shorter than the u16 packet id');
      }
    }
  }
});

test('maximum representable payload round-trips in every frame format', () => {
  const payload = new Uint8Array(MAX_PAYLOAD_LENGTH).fill(0x9b);
  for (const degree of [0, 1, 2, 3] as const) {
    for (const conn of [false, true]) {
      const wire = buildPacket(394, payload, { degree, conn, keystate: 40 });
      const offset = (conn ? CONN_BODY_OFF : BODY_OFF)[degree];
      expect([wire[offset - 2], wire[offset - 1]]).toEqual([255, 255]);
      expect(parsePacket(wire.subarray(0, wire.length - 1), degree, 40, conn)).toBeNull();
      const parsed = parsePacket(wire, degree, 40, conn)!;
      expect(parsed.pid).toBe(394);
      expect(parsed.payload).toEqual(payload);
      expect(parsed.consumed).toBe(wire.length);
    }
  }
});

test('builder rejects oversized payloads instead of wrapping the u16 body length', () => {
  const payload = new Uint8Array(MAX_PAYLOAD_LENGTH + 1);
  for (const degree of [0, 1, 2, 3] as const) {
    for (const conn of [false, true]) {
      expect(() => buildPacket(4, payload, { degree, conn })).toThrow('payload exceeds u16 frame limit');
    }
  }
});
