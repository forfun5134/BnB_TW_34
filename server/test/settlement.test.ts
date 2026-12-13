import { expect, test } from 'bun:test';
import {
  Reader, concat, decodeBlob, encodeBlob, encodeString, readScalar, writeScalar,
} from '../src/net/fieldCodec';
import {
  buildSettlement151,
  parseSettlement151,
  SETTLE_TW_CFG,
  type SettleSlot,
} from '../src/protocol/settlement';
import {
  buildLadderCancel121,
  buildLadderWait120,
  buildListData322,
  buildPwdResult231,
  buildReturn156,
  decodeEmpty,
  decodeListAck363,
  decodeListQuery32,
  decodeReturnReq156,
  decodeStateReport326,
} from '../src/protocol/room';

// --- S→C 151 settlement (C110+C128) ---------------------------------------------

const MIXED: SettleSlot[] = [
  { kind: 1, f: { v84: 7, s96: 3, s100: 4, v104: 1, f112: 1, v124: 99, f128: 2, tail: 5 } },
  { kind: 1, f: { v84: 1 } },
  { kind: 0 },
  { kind: 2, f: { v68: 3, v72: 4, v76: 5, v104: 6 } },
  { kind: 0 },
  { kind: 0 },
  { kind: 0 },
  { kind: 0 },
];

test('S→C 151 round-trips all three kinds with tails after every record (degree 3)', () => {
  const body = buildSettlement151(3, MIXED);
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(151);
  const p = parseSettlement151(r, 3);
  expect(p.prefix).toEqual([0, 0, 1, 0, 0]); // doc985=1 → default path
  expect(p.slots.map((s) => s.kind)).toEqual([1, 1, 0, 2, 0, 0, 0, 0]);
  const k0 = p.slots[0]!;
  if (k0.kind !== 1) throw new Error('slot0 kind');
  expect(k0.f.v84).toBe(7);
  expect(k0.f.s96).toBe(3);
  expect(k0.f.s100).toBe(4);
  expect(k0.f.v104).toBe(1);
  expect(k0.f.f112).toBe(1); // cfg(8)=1 present
  expect(k0.f.v124).toBe(99);
  expect(k0.f.f128).toBe(2); // cfg(30)=1 present
  expect(k0.f.v132).toBe(0); // cfg(58)=0 → absent, stays default
  const k2 = p.slots[3]!;
  if (k2.kind !== 2) throw new Error('slot3 kind');
  expect(k2.f.v68).toBe(3);
  expect(k2.f.v104).toBe(6);
  expect(p.tails).toEqual([5, 0, null, null, null, null, null, null]);
  expect(p.trailing).toBe(0);
});

test('S→C 151 byte-exact fixture (degree 0, TW cfg: cfg8=1 cfg30=1 cfg58=0)', () => {
  const slots: SettleSlot[] = [
    { kind: 1, f: { v84: 1 } },
    ...Array.from({ length: 7 }, () => ({ kind: 0 }) as SettleSlot),
  ];
  const body = buildSettlement151(0, slots);
  // kind1 record: 1 + 4(skip) + 4×u8 + 4 + 1 + 4 + 2+2+2 + 1 + 1(cfg8) + 2+2 + 4 + 1(cfg30) = 35
  // + tail(1) + 7×kind0(7) + prefix(5) + opcode(2) = 50
  expect(body.length).toBe(50);
  const want = concat([
    writeScalar(151, 2, 0),
    writeScalar(0, 1, 0), writeScalar(0, 1, 0), writeScalar(1, 1, 0),
    writeScalar(0, 1, 0), writeScalar(0, 1, 0),
    writeScalar(1, 1, 0), // kind1
    writeScalar(0, 4, 0), // skipped u32
    writeScalar(0, 1, 0), writeScalar(0, 1, 0), writeScalar(0, 1, 0), writeScalar(0, 1, 0),
    writeScalar(1, 4, 0), // v84
    writeScalar(0, 1, 0),
    writeScalar(0, 4, 0),
    writeScalar(0, 2, 0), writeScalar(0, 2, 0), writeScalar(0, 2, 0),
    writeScalar(0, 1, 0),
    writeScalar(0, 1, 0), // f112 (cfg8)
    writeScalar(0, 2, 0), writeScalar(0, 2, 0),
    writeScalar(0, 4, 0),
    writeScalar(0, 1, 0), // f128 (cfg30)
    writeScalar(0, 1, 0), // tail
    ...Array.from({ length: 7 }, () => writeScalar(0, 1, 0)),
  ]);
  expect(Array.from(body)).toEqual(Array.from(want));
  const r = new Reader(body);
  readScalar(r, 2, 0);
  const p = parseSettlement151(r, 0);
  expect(p.trailing).toBe(0);
  expect(p.tails[0]).toBe(0);
});

test('S→C 151 cfg(58)=1 profile appends the u16,u32,u32 triple', () => {
  const slots: SettleSlot[] = [
    { kind: 1, f: { v132: 5, v136: 6, v140: 7 } },
    ...Array.from({ length: 7 }, () => ({ kind: 0 }) as SettleSlot),
  ];
  const body0 = buildSettlement151(0, slots, undefined, { cfg8: 1, cfg30: 1, cfg58: 0 });
  const body1 = buildSettlement151(0, slots, undefined, { cfg8: 1, cfg30: 1, cfg58: 1 });
  expect(body1.length - body0.length).toBe(2 + 4 + 4); // u16 + u32 + u32
  const r = new Reader(body1);
  readScalar(r, 2, 0);
  const p = parseSettlement151(r, 0, { cfg8: 1, cfg30: 1, cfg58: 1 });
  const k = p.slots[0]!;
  if (k.kind !== 1) throw new Error('kind');
  expect([k.f.v132, k.f.v136, k.f.v140]).toEqual([5, 6, 7]);
  expect(p.trailing).toBe(0);
});

test('S→C 151 rejects wrong slot counts and unknown kinds', () => {
  expect(() => buildSettlement151(2, [{ kind: 0 }])).toThrow('need 8 slots');
  const bad = concat([
    writeScalar(151, 2, 2),
    ...Array.from({ length: 5 }, () => writeScalar(0, 1, 2)),
    writeScalar(9, 1, 2), // kind 9 → reader must throw
    ...Array.from({ length: 7 }, () => writeScalar(0, 1, 2)),
  ]);
  expect(() => parseSettlement151(new Reader(bad), 2)).toThrow('bad slot kind');
});

// --- S→C 231 password result (C124) ---------------------------------------------

test('S→C 231 PwdChangedSuccess round-trips (u8,u16,u8)', () => {
  const body = buildPwdResult231(3, true);
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(231);
  expect(readScalar(r, 1, 3)).toBe(1); // u8==1 → PwdChangedSuccess
  expect(readScalar(r, 2, 3)).toBe(0);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(r.remaining).toBe(0);
  const fail = buildPwdResult231(2, false, 7, 9);
  const r2 = new Reader(fail);
  expect(readScalar(r2, 2, 2)).toBe(231);
  expect(readScalar(r2, 1, 2)).toBe(0); // !=1 → PwdChangeFailed
  expect(readScalar(r2, 2, 2)).toBe(7);
  expect(readScalar(r2, 1, 2)).toBe(9);
  expect(r2.remaining).toBe(0);
});

// --- ladder 120/121 (C127) -------------------------------------------------------

test('S→C 120/121 are empty after the opcode; C→S empty decodes report 0', () => {
  for (const [build, op] of [
    [buildLadderWait120, 120],
    [buildLadderCancel121, 121],
  ] as const) {
    const body = build(3);
    const r = new Reader(body);
    expect(readScalar(r, 2, 3)).toBe(op);
    expect(r.remaining).toBe(0);
    expect(decodeEmpty(new Reader(new Uint8Array(0)))).toBe(0);
  }
});

// --- return 156 both directions (C129) ------------------------------------------

test('S→C 156 is u8 sessionAttr; C→S 156 decodes u16×3', () => {
  const body = buildReturn156(3, 0);
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(156);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(r.remaining).toBe(0);

  const req = concat([
    writeScalar(156, 2, 2), writeScalar(1, 2, 2), writeScalar(2, 2, 2), writeScalar(3, 2, 2),
  ]);
  const r2 = new Reader(req);
  expect(readScalar(r2, 2, 2)).toBe(156);
  const dec = decodeReturnReq156(r2, 2);
  expect(dec).toEqual({ a: 1, b: 2, c: 3 });
  expect(r2.remaining).toBe(0);
});

// --- room-list family 32/322/326/363 (C123/C125/C126) ---------------------------

test('C→S 32 decodes u8 count + count×(str,u8,u32) with full consumption', () => {
  const body = concat([
    writeScalar(32, 2, 2), writeScalar(2, 1, 2),
    encodeString('ab', 2), writeScalar(7, 1, 2), writeScalar(0xdead, 4, 2),
    encodeString('', 2), writeScalar(8, 1, 2), writeScalar(0xbeef, 4, 2),
  ]);
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(32);
  const q = decodeListQuery32(r, 2);
  expect(q.entries).toEqual([
    { text: 'ab', b: 7, c: 0xdead },
    { text: '', b: 8, c: 0xbeef },
  ]);
  expect(r.remaining).toBe(0);
});

test('S→C 322 carries u32 low16 length + blob (empty and non-empty)', () => {
  const empty = buildListData322(3);
  const r = new Reader(empty);
  expect(readScalar(r, 2, 3)).toBe(322);
  expect(readScalar(r, 4, 3)).toBe(0);
  expect(r.remaining).toBe(0);

  const full = buildListData322(3, Uint8Array.from([1, 2, 3]));
  const r2 = new Reader(full);
  expect(readScalar(r2, 2, 3)).toBe(322);
  const len = readScalar(r2, 4, 3);
  expect(len).toBeGreaterThan(0);
  const raw = r2.take(len);
  expect(Array.from(decodeBlob(raw, 3))).toEqual([1, 2, 3]);
  expect(r2.remaining).toBe(0);
});

test('C→S 326 decodes u8,u8 and C→S 363 decodes u32 len + blob', () => {
  const s326 = concat([writeScalar(326, 2, 2), writeScalar(3, 1, 2), writeScalar(4, 1, 2)]);
  const r = new Reader(s326);
  expect(readScalar(r, 2, 2)).toBe(326);
  expect(decodeStateReport326(r, 2)).toEqual({ a: 3, b: 4 });
  expect(r.remaining).toBe(0);

  const blob = encodeBlob(Uint8Array.from([9, 8]), 2);
  const s363 = concat([writeScalar(363, 2, 2), writeScalar(blob.length, 4, 2), blob]);
  const r2 = new Reader(s363);
  expect(readScalar(r2, 2, 2)).toBe(363);
  const ack = decodeListAck363(r2, 2);
  expect(ack.len).toBe(blob.length);
  expect(Array.from(ack.content)).toEqual([9, 8]);
  expect(r2.remaining).toBe(0);
});

test('C→S 363 rejects a length beyond the remaining bytes', () => {
  const bad = concat([writeScalar(363, 2, 2), writeScalar(99, 4, 2), new Uint8Array(2)]);
  const r = new Reader(bad);
  readScalar(r, 2, 2);
  expect(() => decodeListAck363(r, 2)).toThrow('bad len');
});

test('settlement TW cfg profile matches packet-audit §2', () => {
  expect(SETTLE_TW_CFG).toEqual({ cfg8: 1, cfg30: 1, cfg58: 0 });
});
