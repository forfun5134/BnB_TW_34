import { expect, test } from 'bun:test';
import { Reader, readScalar, writeScalar } from '../src/net/fieldCodec';
import {
  buildStartInit137,
  decodeSpawn126,
  ipv4ToWireDword,
  PEER_SLOTS_137,
} from '../src/protocol/game';
import { concatScalars } from './helpers';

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
  const r = new Reader(concatScalars([
    writeScalar(0, 1, 2), writeScalar(1, 1, 2),
    writeScalar(3, 1, 2), writeScalar(0xff, 1, 2),
  ]));
  expect(decodeSpawn126(r, 2)).toEqual({ a: 0, b: 1, slot: 3, c: 0xff });
  expect(r.remaining).toBe(0);
});

