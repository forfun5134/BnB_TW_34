import { expect, test } from 'bun:test';
import { Reader, concat, encodeString, readScalar, writeScalar } from '../src/net/fieldCodec';
import {
  buildStartInit137,
  decodeCacheRebuild108,
  decodeCacheRebuild135,
  decodeExchangeAction100,
  decodeItemState99,
  decodeShopPass101,
  decodeSpawn126,
  ipv4ToWireDword,
  PEER_SLOTS_137,
} from '../src/protocol/game';

// --- Game start init (137) & spawn notice (126) ---------------------------------

test('S→C 137 body parses to rem=0 with 10 peer entries', () => {
  const body = buildStartInit137(3, {
    clockArgument: 0,
    gameToken: 0x54570001,
    timerA: 60,
    timerB: 0,
    tickMode: 1,
    udpServerIPv4: ipv4ToWireDword('127.0.0.1'),
    udpServerPort: 3839,
    localPeerAttribute: 0,
    peers: [
      { present: true, addrs: [
        { ipv4: ipv4ToWireDword('127.0.0.1'), port: 40000 },
        { ipv4: 0, port: 0 },
        { ipv4: 0, port: 0 },
      ] },
      { present: true, addrs: [
        { ipv4: ipv4ToWireDword('10.0.0.2'), port: 3839 },
        { ipv4: 0, port: 0 },
        { ipv4: 0, port: 0 },
      ] },
      ...Array.from({ length: PEER_SLOTS_137 - 2 }, () => ({ present: false, addrs: [] })),
    ],
  });
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(137);
  expect(readScalar(r, 4, 3)).toBe(0); // clockArgument
  expect(readScalar(r, 4, 3)).toBe(0x54570001); // gameToken (low8 = UDP T)
  expect(readScalar(r, 4, 3)).toBe(60); // timerA (×1000 → +14708 ≠ 0 gate)
  expect(readScalar(r, 4, 3)).toBe(0); // timerB
  expect(readScalar(r, 1, 3)).toBe(1); // tickMode (≠0 → fixed 30ms)
  expect(readScalar(r, 4, 3)).toBe(0x7f000001); // udpServerIPv4 (BE form)
  expect(readScalar(r, 2, 3)).toBe(3839); // udpServerPort
  expect(readScalar(r, 1, 3)).toBe(0); // localPeerAttribute
  let presentCount = 0;
  for (let i = 0; i < PEER_SLOTS_137; i++) {
    const present = readScalar(r, 1, 3);
    if (present) {
      presentCount++;
      expect(readScalar(r, 4, 3)).toBe(i === 0 ? 0x7f000001 : 0x0a000002);
      expect(readScalar(r, 2, 3)).toBe(i === 0 ? 40000 : 3839);
      expect(readScalar(r, 4, 3)).toBe(0); // addr2/addr3 stay zero (client skips zeros)
      expect(readScalar(r, 2, 3)).toBe(0);
      expect(readScalar(r, 4, 3)).toBe(0);
      expect(readScalar(r, 2, 3)).toBe(0);
    }
  }
  expect(presentCount).toBe(2);
  expect(r.remaining).toBe(0);
  expect(PEER_SLOTS_137).toBe(10);
});

test('C→S 126 decode round-trips (4×u8, record-only)', () => {
  const r = new Reader(concat([
    writeScalar(0, 1, 2), writeScalar(1, 1, 2),
    writeScalar(3, 1, 2), writeScalar(0xff, 1, 2),
  ]));
  expect(decodeSpawn126(r, 2)).toEqual({ a: 0, b: 1, slot: 3, c: 0xff });
  expect(r.remaining).toBe(0);
});

// --- C→S 99 / 100 / 101 (C137 / C138) ------------------------------------------

test('C→S 99 item-state decodes u8 slot + u16 n + n×(u32×3)', () => {
  const r = new Reader(concat([
    writeScalar(99, 2, 2), writeScalar(5, 1, 2), writeScalar(2, 2, 2),
    writeScalar(1, 4, 2), writeScalar(2, 4, 2), writeScalar(3, 4, 2),
    writeScalar(0x10, 4, 2), writeScalar(0x20, 4, 2), writeScalar(0x30, 4, 2),
  ]));
  expect(readScalar(r, 2, 2)).toBe(99);
  expect(decodeItemState99(r, 2)).toEqual({
    slot: 5,
    triples: [{ a: 1, b: 2, c: 3 }, { a: 0x10, b: 0x20, c: 0x30 }],
  });
  expect(r.remaining).toBe(0);
});

test('C→S 100 exchange action decodes a single u8 kind', () => {
  const r = new Reader(concat([writeScalar(100, 2, 2), writeScalar(5, 1, 2)]));
  expect(readScalar(r, 2, 2)).toBe(100);
  expect(decodeExchangeAction100(r, 2)).toEqual({ kind: 5 });
  expect(r.remaining).toBe(0);
});

test('C→S 101 shop pass decodes its str (degree 2)', () => {
  const r = new Reader(concat([
    writeScalar(101, 2, 2), encodeString('pass-42', 2),
  ]));
  expect(readScalar(r, 2, 2)).toBe(101);
  expect(decodeShopPass101(r, 2)).toEqual({ text: 'pass-42' });
  expect(r.remaining).toBe(0);
});


test('C→S 108/135 cache rebuild pair decodes 7 fields (r105/C146)', () => {
  // 108: u8, u16, u8×4, u16
  const body108 = new Uint8Array([
    ...writeScalar(0x25, 1, 2),
    ...writeScalar(1000, 2, 2),
    ...writeScalar(1, 1, 2), ...writeScalar(2, 1, 2),
    ...writeScalar(3, 1, 2), ...writeScalar(4, 1, 2),
    ...writeScalar(500, 2, 2),
  ]);
  const r1 = new Reader(body108);
  expect(decodeCacheRebuild108(r1, 2)).toEqual({
    head: 0x25, a: 1000, b: 1, c: 2, d: 3, e: 4, f: 500,
  });
  expect(r1.remaining).toBe(0);
  // 135: u8, u8×5, u16 (rec8 is u8 — send-index "empty" corrected)
  const body135 = new Uint8Array([
    ...writeScalar(0x25, 1, 2),
    ...writeScalar(9, 1, 2),
    ...writeScalar(1, 1, 2), ...writeScalar(2, 1, 2),
    ...writeScalar(3, 1, 2), ...writeScalar(4, 1, 2),
    ...writeScalar(500, 2, 2),
  ]);
  const r2 = new Reader(body135);
  expect(decodeCacheRebuild135(r2, 2)).toEqual({
    head: 0x25, a: 9, b: 1, c: 2, d: 3, e: 4, f: 500,
  });
  expect(r2.remaining).toBe(0);
});
