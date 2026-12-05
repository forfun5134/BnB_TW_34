import { describe, expect, test } from 'bun:test';
import {
  crc8, crc32, chainXor, buildPacket, parsePacket, substA, substS,
  headerByte0, DEGREE, HDR, CONN_HDR,
} from '../src/protocol/wire.ts';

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
