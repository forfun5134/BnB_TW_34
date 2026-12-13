import { expect, test } from 'bun:test';
import { Reader, concat, decodeString, encodeString, readScalar, writeScalar } from '../src/net/fieldCodec';
import {
  buildCreate80,
  buildCreateResult82,
  buildFindEmpty84,
  buildJoinResult83,
  buildPrepareField94,
  buildRoomDetail86,
  buildSetPlayer103,
  decodeAutoJoin77,
  decodeCreate80,
  decodeDetailRequest86,
  decodeJoin76,
  decodePrepare83,
  type RoomDetailSlot,
  type SetPlayer103,
} from '../src/protocol/room';
import { decodeUserPageIndex } from '../src/protocol/channel';
import { decodeAdminPopup104, decodeMyPageCmd103, decodeUserRestrict105 } from '../src/protocol/dialog';
import { decodeLobbySelect67, decodeSelectSubmit81, decodeStageConfirm264, decodeStagePing306 } from '../src/protocol/lobbycmd';
import { route } from '../src/server/registry';
import { Connection } from '../src/server/connection';
// side-effect: register 67/81/264/306 handlers
import '../src/server/handlers/lobby';

const fakeLobby = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;
function conn(): { conn: Connection; sent: Uint8Array[] } {
  const c = new Connection(fakeLobby(), route, undefined as never);
  c.enterBase();
  const sent: Uint8Array[] = [];
  (c as unknown as { send: (b: Uint8Array) => void }).send = (b) => sent.push(b);
  return { conn: c, sent };
}

// --- room flow (80/76/82/83/94/103) ------------------------------------------------

test('C→S 80 create round-trip (count + choices + u32 value)', () => {
  const body = buildCreate80({ choices: [12, 3], value: 0x12345678 }, 2);
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(80);
  const req = decodeCreate80(r, 2);
  expect(req.choices).toEqual([12, 3]);
  expect(req.value).toBe(0x12345678);
  expect(r.remaining).toBe(0);
});

test('C→S 76 join: manual (password first), invite (raw 0x5A), type128 (raw 0x5B)', () => {
  // manual: u16 key + u32 value + str password + count + choices (no flag byte)
  const manual = new Uint8Array([
    ...writeScalar(76, 2, 2), ...writeScalar(9, 2, 2), ...writeScalar(0xdead, 4, 2),
    ...encodeString('pw', 2), ...writeScalar(2, 1, 2), ...writeScalar(1, 1, 2), ...writeScalar(2, 1, 2),
  ]);
  const r1 = new Reader(manual);
  expect(readScalar(r1, 2, 2)).toBe(76);
  const m = decodeJoin76(r1, 2);
  expect(m.variant).toBe('manual');
  if (m.variant === 'manual') {
    expect(m.key).toBe(9); expect(m.value).toBe(0xdead);
    expect(m.password).toBe('pw'); expect(m.choices).toEqual([1, 2]);
  }
  expect(r1.remaining).toBe(0);

  // invite: u16 + u32 + u8=0 + count + choices
  const invite = new Uint8Array([
    ...writeScalar(76, 2, 2), ...writeScalar(9, 2, 2), ...writeScalar(0xdead, 4, 2),
    ...writeScalar(0, 1, 2), ...writeScalar(1, 1, 2), ...writeScalar(5, 1, 2),
  ]);
  const r2 = new Reader(invite);
  expect(readScalar(r2, 2, 2)).toBe(76);
  const inv = decodeJoin76(r2, 2);
  expect(inv.variant).toBe('invite');
  if (inv.variant === 'invite') { expect(inv.key).toBe(9); expect(inv.choices).toEqual([5]); }
  expect(r2.remaining).toBe(0);

  // type128: u16 + u32 + u8=1 + str + count + choices
  const t128 = new Uint8Array([
    ...writeScalar(76, 2, 2), ...writeScalar(9, 2, 2), ...writeScalar(0xdead, 4, 2),
    ...writeScalar(1, 1, 2), ...encodeString('x', 2), ...writeScalar(1, 1, 2), ...writeScalar(4, 1, 2),
  ]);
  const r3 = new Reader(t128);
  expect(readScalar(r3, 2, 2)).toBe(76);
  const t = decodeJoin76(r3, 2);
  expect(t.variant).toBe('type128');
  if (t.variant === 'type128') { expect(t.password).toBe('x'); expect(t.choices).toEqual([4]); }
  expect(r3.remaining).toBe(0);
});

test('S→C 82/83 result forms (success tail + error short)', () => {
  const ok82 = buildCreateResult82(3, 0, 5, 0xabc, 1, 2, 3);
  const r1 = new Reader(ok82);
  expect(readScalar(r1, 2, 3)).toBe(82);
  expect(readScalar(r1, 1, 3)).toBe(0);
  expect(readScalar(r1, 2, 3)).toBe(5);
  expect(readScalar(r1, 4, 3)).toBe(0xabc);
  expect(readScalar(r1, 1, 3)).toBe(1);
  expect(readScalar(r1, 1, 3)).toBe(2);
  expect(readScalar(r1, 1, 3)).toBe(3);
  expect(r1.remaining).toBe(0);
  expect(buildCreateResult82(3, 4).length).toBe(2 + 1); // error = opcode + result only

  const ok83 = buildJoinResult83(3, 0, 7, 5, 2, 1);
  const r2 = new Reader(ok83);
  expect(readScalar(r2, 2, 3)).toBe(83);
  expect(readScalar(r2, 1, 3)).toBe(0);
  expect(readScalar(r2, 1, 3)).toBe(7); // fireIcon first
  expect(readScalar(r2, 2, 3)).toBe(5);
  expect(readScalar(r2, 1, 3)).toBe(2); // attrB
  expect(readScalar(r2, 1, 3)).toBe(1); // attrA
  expect(r2.remaining).toBe(0);
  expect(buildJoinResult83(3, 2).length).toBe(2 + 1);
});

test('C→S 83 Prepare: short/long by remainder; S→C 94 long echo', () => {
  const short = new Uint8Array([...encodeString('T', 2), ...encodeString('P', 2)]);
  const r1 = new Reader(short);
  const f1 = decodePrepare83(r1, 2);
  expect(f1.title).toBe('T'); expect(f1.password).toBe('P');
  expect(f1.roomOption).toBeNull();
  expect(r1.remaining).toBe(0);

  const long = new Uint8Array([...encodeString('T', 2), ...encodeString('P', 2), ...writeScalar(2, 1, 2), ...writeScalar(5, 1, 2)]);
  const r2 = new Reader(long);
  const f2 = decodePrepare83(r2, 2);
  expect(f2.roomOption).toBe(2); expect(f2.roomType).toBe(5);
  expect(r2.remaining).toBe(0);

  const reply = buildPrepareField94(3, { title: 'T', password: 'P', roomOption: 2, roomType: 5 });
  const r3 = new Reader(reply);
  expect(readScalar(r3, 2, 3)).toBe(94);
  const r4 = new Reader(reply.subarray(0));
  expect(readScalar(r4, 2, 3)).toBe(94);
  const title = decodeString(r4, 3);
  const pass = decodeString(r4, 3);
  expect(title).toBe('T'); expect(pass).toBe('P');
  expect(readScalar(r4, 1, 3)).toBe(2);
  expect(readScalar(r4, 1, 3)).toBe(5);
  expect(r4.remaining).toBe(0);
});


test('S→C 103 snapshot structure (Prepare reader incl. accessory tail)', () => {
  const body: SetPlayer103 = {
    slot: 1, playerKey: 0x200, joinIndicator: 0, slotAttrA: 0, slotAttrB: 0, unassignedByte: 0,
    extra: null, slotBits: [0x01, 0, 0],
    user: { name: 'alice', fields: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0], extra30: '', tail16: [0, 0, 0] },
    postUserValue: 0, postUserFlag: 0, extraUserText: '', extraUserValue: 0,
  };
  const wire = buildSetPlayer103(3, body);
  const r = new Reader(wire);
  expect(readScalar(r, 2, 3)).toBe(103);
  expect(readScalar(r, 1, 3)).toBe(1); // slot
  expect(readScalar(r, 4, 3)).toBe(0x200); // playerKey
  expect(readScalar(r, 1, 3)).toBe(0); // joinIndicator → no extra byte
  expect(readScalar(r, 1, 3)).toBe(0); // slotAttrA
  expect(readScalar(r, 1, 3)).toBe(0); // slotAttrB
  expect(readScalar(r, 1, 3)).toBe(0); // unassigned
  // slotBits blob[3] at degree3: 2-chunk + 1-chunk
  const b0 = readScalar(r, 2, 3); // first two bytes via u16 field
  const b2 = readScalar(r, 1, 3);
  expect((b0 & 0xff) === 0x01 || ((b0 >> 8) & 0xff) === 0x01).toBe(true);
  expect(b2).toBe(0);
  const name = decodeString(r, 3);
  expect(name).toBe('alice');
  // u8,u8,u32 | u16,u32,u32,u32,u32 | u8,u32
  readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 4, 3);
  readScalar(r, 2, 3); readScalar(r, 4, 3); readScalar(r, 4, 3); readScalar(r, 4, 3); readScalar(r, 4, 3);
  readScalar(r, 1, 3); readScalar(r, 4, 3);
  expect(decodeString(r, 3)).toBe(''); // cfg30 str present (cfg30=1)
  readScalar(r, 2, 3); readScalar(r, 2, 3); readScalar(r, 2, 3); // u16×3; final conditional u16 omitted
  readScalar(r, 4, 3); readScalar(r, 1, 3); // postUserValue, postUserFlag
  expect(decodeString(r, 3)).toBe(''); // cfg13 extraUserText present
  readScalar(r, 4, 3); // extraUserValue
  // accessory tail: u16 lead + u8 countA + u8 countB + u8,u8,u32 + u8 countC
  expect(readScalar(r, 2, 3)).toBe(0);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(readScalar(r, 1, 3)).toBe(0);
  readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 4, 3);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(r.remaining).toBe(0);
});
// --- Auto-join 77 / find-empty 84 / room detail 86 (C122) ------------------------

test('C→S 77 auto-join round-trips (u8 count + choices + joinType)', () => {
  const r = new Reader(concat([
    writeScalar(2, 1, 2), writeScalar(3, 1, 2), writeScalar(12, 1, 2), writeScalar(8, 1, 2),
  ]));
  expect(decodeAutoJoin77(r, 2)).toEqual({ count: 2, choices: [3, 12], joinType: 8 });
  expect(r.remaining).toBe(0);
  // count=0 edge: bare type byte only
  const r0 = new Reader(concat([writeScalar(0, 1, 2), writeScalar(2, 1, 2)]));
  expect(decodeAutoJoin77(r0, 2)).toEqual({ count: 0, choices: [], joinType: 2 });
  expect(r0.remaining).toBe(0);
});

test('S→C 84 result=0 tail order key,value,attrB,attrA; result=2 bare', () => {
  const body = buildFindEmpty84(3, 0, { key: 0x1234, value: 0xdeadbeef, attrA: 5, attrB: 7 });
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(84);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(readScalar(r, 2, 3)).toBe(0x1234);
  expect(readScalar(r, 4, 3)).toBe(0xdeadbeef);
  expect(readScalar(r, 1, 3)).toBe(7); // attrB first (4E62D9 read order)
  expect(readScalar(r, 1, 3)).toBe(5); // attrA second
  expect(r.remaining).toBe(0);
  const err = new Reader(buildFindEmpty84(3, 2));
  expect(readScalar(err, 2, 3)).toBe(84);
  expect(readScalar(err, 1, 3)).toBe(2);
  expect(err.remaining).toBe(0);
});

test('C→S 86 detail request decodes its u16 key', () => {
  const r = new Reader(concat([writeScalar(0x4321, 2, 2)]));
  expect(decodeDetailRequest86(r, 2)).toBe(0x4321);
  expect(r.remaining).toBe(0);
});

test('S→C 86 detail: valid=0 bare; valid=1 eight-slot scan + u32 tail', () => {
  const bad = new Reader(buildRoomDetail86(3, 0, []));
  expect(readScalar(bad, 2, 3)).toBe(86);
  expect(readScalar(bad, 1, 3)).toBe(0);
  expect(bad.remaining).toBe(0);

  const slots: RoomDetailSlot[] = [];
  for (let i = 0; i < 8; i++) {
    slots.push(
      i === 0
        ? { present: true, attr: 2, playerText: 'hostA', attr16: 30, attr2: 1, attr3: 4 }
        : i === 3
          ? { present: true, attr: 0, playerText: 'p4', attr16: 0, attr2: 0, attr3: 0 }
          : { present: false, attr: 0, playerText: '', attr16: 0, attr2: 0, attr3: 0 },
    );
  }
  const r = new Reader(buildRoomDetail86(3, 1, slots, 0x11223344));
  expect(readScalar(r, 2, 3)).toBe(86);
  expect(readScalar(r, 1, 3)).toBe(1);
  const seen: number[] = [];
  for (let i = 0; i < 8; i++) {
    const present = readScalar(r, 1, 3);
    if (present) {
      seen.push(i);
      expect(readScalar(r, 1, 3)).toBe(i === 0 ? 2 : 0);
      expect(decodeString(r, 3)).toBe(i === 0 ? 'hostA' : 'p4');
      expect(readScalar(r, 2, 3)).toBe(i === 0 ? 30 : 0);
      expect(readScalar(r, 1, 3)).toBe(i === 0 ? 1 : 0);
      expect(readScalar(r, 1, 3)).toBe(i === 0 ? 4 : 0);
    }
  }
  expect(seen).toEqual([0, 3]);
  expect(readScalar(r, 4, 3)).toBe(0x11223344);
  expect(r.remaining).toBe(0);
});

// --- CUserMap page requests (64/79, C136) & dialog submissions (103/104/105, C139)

test('C→S 64/79 page requests decode a single u16 index (shared shape)', () => {
  for (const opcode of [64, 79]) {
    const r = new Reader(concat([writeScalar(opcode, 2, 2), writeScalar(0x1234, 2, 2)]));
    expect(readScalar(r, 2, 2)).toBe(opcode);
    expect(decodeUserPageIndex(r, 2)).toEqual({ index: 0x1234 });
    expect(r.remaining).toBe(0);
  }
});

test('C→S 103 mypage cmd decodes u8×2', () => {
  const r = new Reader(concat([
    writeScalar(103, 2, 2), writeScalar(7, 1, 2), writeScalar(3, 1, 2),
  ]));
  expect(readScalar(r, 2, 2)).toBe(103);
  expect(decodeMyPageCmd103(r, 2)).toEqual({ a: 7, b: 3 });
  expect(r.remaining).toBe(0);
});

test('C→S 104 admin popup decodes u16 seq + u32 value + u8 option', () => {
  const r = new Reader(concat([
    writeScalar(104, 2, 2), writeScalar(0xabcd, 2, 2),
    writeScalar(0xdeadbeef, 4, 2), writeScalar(2, 1, 2),
  ]));
  expect(readScalar(r, 2, 2)).toBe(104);
  expect(decodeAdminPopup104(r, 2)).toEqual({ seq: 0xabcd, value: 0xdeadbeef, option: 2 });
  expect(r.remaining).toBe(0);
});

test('C→S 105 user-restrict submit decodes str+u16+u8+str+u8', () => {
  const r = new Reader(concat([
    writeScalar(105, 2, 2), encodeString('reason-a', 2),
    writeScalar(99, 2, 2), writeScalar(1, 1, 2),
    encodeString('', 2), writeScalar(0, 1, 2),
  ]));
  expect(readScalar(r, 2, 2)).toBe(105);
  expect(decodeUserRestrict105(r, 2)).toEqual({ s1: 'reason-a', x: 99, y: 1, s2: '', z: 0 });
  expect(r.remaining).toBe(0);
});


test('C→S 67/81/264/306 lobby-stage decoders (r105/C145-C146)', () => {
  const r67 = new Reader(new Uint8Array([
    ...writeScalar(3, 2, 2), ...writeScalar(77, 4, 2),
  ]));
  expect(decodeLobbySelect67(r67, 2)).toEqual({ idx: 3, id: 77 });
  expect(r67.remaining).toBe(0);
  const r81 = new Reader(new Uint8Array([
    ...writeScalar(5, 2, 2), ...writeScalar(88, 4, 2),
  ]));
  expect(decodeSelectSubmit81(r81, 2)).toEqual({ a: 5, b: 88 });
  expect(r81.remaining).toBe(0);
  const r264 = new Reader(new Uint8Array(0));
  expect(decodeStageConfirm264(r264, 2)).toEqual({});
  const r306 = new Reader(writeScalar(0, 1, 2));
  expect(decodeStagePing306(r306, 2)).toEqual({ value: 0 });
  expect(r306.remaining).toBe(0);
});

test('C→S 67/81/264/306 route as record-only (r105)', () => {
  const { conn: c, sent } = conn();
  route(c, 67, new Reader(new Uint8Array([...writeScalar(0, 2, 2), ...writeScalar(1, 4, 2)])));
  route(c, 81, new Reader(new Uint8Array([...writeScalar(0, 2, 2), ...writeScalar(1, 4, 2)])));
  route(c, 264, new Reader(new Uint8Array(0)));
  route(c, 306, new Reader(writeScalar(0, 1, 2)));
  expect(sent.length).toBe(0);
});
