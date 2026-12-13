import { expect, test } from 'bun:test';
import { Reader, concat, decodeString, encodeString, readScalar, writeScalar } from '../src/net/fieldCodec';
import {
  buildBanCause119,
  buildBanNotice118,
  buildBanPrompt112,
  buildBanResult113,
  buildCharSel107,
  buildCharSel108,
  buildMapSync115,
  buildMapUpdate111,
  buildRemovePlayer104,
  buildSlotToggle109,
  buildSlotUpdate105,
  buildStartAck114,
  decodeCharSel87,
  decodeCharSel88,
  decodeKick91,
  decodeLeave78,
  decodeMapChange86,
  decodePracticeSlot96,
  decodeReady85,
  decodeSlotCfg89,
  decodeSlotToggle90,
  decodeStart93,
  decodeTitleReq94,
  decodeVote92,
} from '../src/protocol/prepare';
import { Connection } from '../src/server/connection';
import { route } from '../src/server/registry';
import { assignSlot, createRoom, joinRoom } from '../src/server/rooms';
// side-effect: register 94/89/96 handlers
import '../src/server/handlers/prepare';

// --- Prepare control (85/93/86 → 105/114/111/115) ---------------------------------

test('C→S 85 ready round-trip (u8 ready + u32 stamp)', () => {
  const body = new Uint8Array([...writeScalar(1, 1, 2), ...writeScalar(0xcafe, 4, 2)]);
  const rr = new Reader(body);
  const req = decodeReady85(rr, 2);
  expect(req.ready).toBe(1);
  expect(req.eventCacheStamp).toBe(0xcafe);
  expect(rr.remaining).toBe(0);
});

test('C→S 93 start: three tail shapes (4/5/9 remaining)', () => {
  // no conditional tail: fixed14 + stamp4
  const mk = (extra: number[]) => new Uint8Array([
    ...writeScalar(7, 4, 2), ...writeScalar(0x22, 4, 2), ...writeScalar(0, 1, 2),
    ...writeScalar(7, 4, 2), ...writeScalar(1, 1, 2),
    ...extra,
    ...writeScalar(0x99, 4, 2),
  ]);
  const r1 = new Reader(mk([]));
  const a = decodeStart93(r1, 2);
  expect(a.selectedMapIndex).toBe(7);
  expect(a.mapProperty).toBe(0x22);
  expect(a.requestedMapIndex).toBe(7);
  expect(a.mapGroupCheck).toBe(1);
  expect(a.mapDataCode).toBeNull();
  expect(a.eventCacheStamp).toBe(0x99);
  expect(r1.remaining).toBe(0);

  const r2 = new Reader(mk([...writeScalar(1, 1, 2)])); // code≠0 → +1
  const b = decodeStart93(r2, 2);
  expect(b.mapDataCode).toBe(1);
  expect(b.mapDataCrc).toBeNull();
  expect(b.eventCacheStamp).toBe(0x99);
  expect(r2.remaining).toBe(0);

  const r3 = new Reader(mk([...writeScalar(0, 1, 2), ...writeScalar(0xabc, 4, 2)])); // code0 + crc
  const c = decodeStart93(r3, 2);
  expect(c.mapDataCode).toBe(0);
  expect(c.mapDataCrc).toBe(0xabc);
  expect(c.eventCacheStamp).toBe(0x99);
  expect(r3.remaining).toBe(0);
});

test('C→S 86 map change round-trip', () => {
  const body = new Uint8Array([...writeScalar(0x1234, 2, 2), ...writeScalar(9, 4, 2)]);
  const r = new Reader(body);
  const req = decodeMapChange86(r, 2);
  expect(req.mapProperty).toBe(0x1234);
  expect(req.mapIndex).toBe(9);
  expect(r.remaining).toBe(0);
});

test('S→C 105 slot update (slot + blob3 bits + attrB)', () => {
  const body = buildSlotUpdate105(3, 2, [0x07, 0, 0], 5);
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(105);
  expect(readScalar(r, 1, 3)).toBe(2);
  const b01 = readScalar(r, 2, 3); // blob 2-chunk
  const b2 = readScalar(r, 1, 3); // blob 1-chunk
  expect(b2).toBe(0);
  // readScalar already applies the field mask → value = original LE bytes
  expect(b01 & 0xff).toBe(0x07);
  expect(readScalar(r, 1, 3)).toBe(5); // slotAttrB
  expect(r.remaining).toBe(0);
});

test('S→C 114 ack + 111 map update', () => {
  const a = buildStartAck114(3, 0);
  const r1 = new Reader(a);
  expect(readScalar(r1, 2, 3)).toBe(114);
  expect(readScalar(r1, 1, 3)).toBe(0);
  expect(r1.remaining).toBe(0);

  const b = buildMapUpdate111(3, 0x55, 3);
  const r2 = new Reader(b);
  expect(readScalar(r2, 2, 3)).toBe(111);
  expect(readScalar(r2, 2, 3)).toBe(0x55);
  expect(readScalar(r2, 4, 3)).toBe(3);
  expect(r2.remaining).toBe(0);
});

test('S→C 115 normal-mode body parses to rem=0', () => {
  const body = buildMapSync115(3, {
    roundContext: 0x11223344, mapNameIndex: 0, mapText: '', mapSelector: 0,
    attrA: 1, attrB: 2,
    entries: [
      { slot: 0, attr104: 0, attr80: 0, attr92: 0, ignored: 0, userValue: 0 },
      { slot: 1, attr104: 3, attr80: 4, attr92: 5, ignored: 6, userValue: 0x7f },
    ],
  });
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(115);
  expect(readScalar(r, 4, 3)).toBe(0x11223344);
  expect(readScalar(r, 2, 3)).toBe(0); // mapNameIndex
  expect(decodeString(r, 3)).toBe(''); // mapText empty passes client prefix check
  expect(readScalar(r, 4, 3)).toBe(0); // mapSelector
  expect(readScalar(r, 1, 3)).toBe(1); // attrA
  expect(readScalar(r, 1, 3)).toBe(2); // attrB
  expect(readScalar(r, 1, 3)).toBe(2); // count
  expect(readScalar(r, 1, 3)).toBe(0); // slot
  readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3);
  expect(readScalar(r, 4, 3)).toBe(0); // userValue
  expect(readScalar(r, 1, 3)).toBe(1); // slot2
  readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3);
  expect(readScalar(r, 4, 3)).toBe(0x7f);
  expect(readScalar(r, 1, 3)).toBe(0); // hasEventData
  expect(r.remaining).toBe(0);
});


// --- Host ops & leave (87/88/90 → 107/108/109; 78 → 104) -----------------------


test('C→S 87/88/90 decode round-trips', () => {
  // bodies are field-coded (u8 ^0x5A) — build via writeScalar like the client does
  const r87 = new Reader(writeScalar(0x25, 1, 2)); // localIndex=2, nibble=5
  expect(decodeCharSel87(r87, 2)).toEqual({ localIndex: 2, nibble: 5 });
  expect(r87.remaining).toBe(0);

  const r88 = new Reader(concat([writeScalar(0, 1, 2), writeScalar(0x2a, 1, 2)]));
  expect(decodeCharSel88(r88, 2)).toEqual({ localIndex: 0, selection: 0x2a });
  expect(r88.remaining).toBe(0);

  const r90 = new Reader(writeScalar(0x31, 1, 2)); // slot=3, flags=1 (open)
  expect(decodeSlotToggle90(r90, 2)).toEqual({ roomSlot: 3, flags: 1 });
  expect(r90.remaining).toBe(0);

  const r78 = new Reader(new Uint8Array(0));
  expect(decodeLeave78(r78)).toBe(0);
});

test('S→C 107/108/109/104 build parses back', () => {
  const a = buildCharSel107(3, 0, 5, 0); // slot0 nibble5, attrB=0, otherSlot=15
  const r1 = new Reader(a);
  expect(readScalar(r1, 2, 3)).toBe(107);
  expect(readScalar(r1, 1, 3)).toBe(0x05); // slot0<<4 | nibble5
  expect(readScalar(r1, 1, 3)).toBe(0); // attrB
  expect(readScalar(r1, 1, 3)).toBe(0xf0); // otherSlot 15 = no-op sentinel
  expect(r1.remaining).toBe(0);

  const b = buildCharSel108(3, 1, 0x2a, 0);
  const r2 = new Reader(b);
  expect(readScalar(r2, 2, 3)).toBe(108);
  expect(readScalar(r2, 1, 3)).toBe(1);
  expect(readScalar(r2, 1, 3)).toBe(0x2a);
  expect(readScalar(r2, 1, 3)).toBe(0);
  expect(r2.remaining).toBe(0);

  const c = buildSlotToggle109(3, 3, 0);
  const r3 = new Reader(c);
  expect(readScalar(r3, 2, 3)).toBe(109);
  expect(readScalar(r3, 1, 3)).toBe(0x30); // slot3<<4 | flags0
  expect(r3.remaining).toBe(0);

  const d = buildRemovePlayer104(3, 1, 0x101, 0);
  const r4 = new Reader(d);
  expect(readScalar(r4, 2, 3)).toBe(104);
  expect(readScalar(r4, 1, 3)).toBe(1); // slot
  expect(readScalar(r4, 4, 3)).toBe(0x101); // playerKey
  expect(readScalar(r4, 1, 3)).toBe(0); // kicked = LeaveSession
  expect(r4.remaining).toBe(0);
});

// --- Ban/kick vote (91/112/92/113) --------------------------------------------

test('C→S 91/92 decode round-trips', () => {
  const r91 = new Reader(concat([
    writeScalar(0xdeadbeef, 4, 2), writeScalar(1, 1, 2),
  ]));
  expect(decodeKick91(r91, 2)).toEqual({ targetKey: 0xdeadbeef, hasSuperChief: 1 });
  expect(r91.remaining).toBe(0);

  const r92 = new Reader(concat([
    writeScalar(0x101, 4, 2), writeScalar(0, 1, 2),
  ]));
  expect(decodeVote92(r92, 2)).toEqual({ targetKey: 0x101, agree: 0 });
  expect(r92.remaining).toBe(0);
});

test('S→C 112/113 build parses back (str tail only for subtype 2/3/5)', () => {
  const a = buildBanPrompt112(3, 0x101, 'player2');
  const r1 = new Reader(a);
  expect(readScalar(r1, 2, 3)).toBe(112);
  expect(readScalar(r1, 4, 3)).toBe(0x101);
  expect(decodeString(r1, 3)).toBe('player2');
  expect(r1.remaining).toBe(0);

  const b = buildBanResult113(3, 2, 'player2');
  const r2 = new Reader(b);
  expect(readScalar(r2, 2, 3)).toBe(113);
  expect(readScalar(r2, 1, 3)).toBe(2);
  expect(decodeString(r2, 3)).toBe('player2');
  expect(r2.remaining).toBe(0);

  const c = buildBanResult113(3, 0); // tail-less subtype
  const r3 = new Reader(c);
  expect(readScalar(r3, 2, 3)).toBe(113);
  expect(readScalar(r3, 1, 3)).toBe(0);
  expect(r3.remaining).toBe(0);
});

test('S→C 118/119 ban notices (502D04/4FD63F shapes)', () => {
  const hard = new Reader(buildBanNotice118(3, 2));
  expect(readScalar(hard, 2, 3)).toBe(118);
  expect(readScalar(hard, 1, 3)).toBe(2);
  expect(hard.remaining).toBe(0);
  const warn = new Reader(buildBanNotice118(3, 1, 77));
  expect(readScalar(warn, 2, 3)).toBe(118);
  expect(readScalar(warn, 1, 3)).toBe(1);
  expect(readScalar(warn, 2, 3)).toBe(77);
  expect(warn.remaining).toBe(0);
  const cause = new Reader(buildBanCause119(3, 0));
  expect(readScalar(cause, 2, 3)).toBe(119);
  expect(readScalar(cause, 1, 3)).toBe(0);
  expect(cause.remaining).toBe(0);
});

// --- r102 (C132/C134): title/slot requests --------------------------------------

test('C→S 94/89/96 decode round-trips (r102)', () => {
  const t = new Reader(encodeString('新標題', 2));
  expect(decodeTitleReq94(t, 2)).toEqual({ title: '新標題' });
  expect(t.remaining).toBe(0);

  const s = new Reader(new Uint8Array([...writeScalar(1, 1, 2), ...writeScalar(5, 1, 2), ...writeScalar(1, 1, 2), ...writeScalar(30, 1, 2)]));
  expect(decodeSlotCfg89(s, 2)).toEqual({ roomValue: 1, param: 5, flag: 1, slotValue: 30 });
  expect(s.remaining).toBe(0);

  const p = new Reader(new Uint8Array([...writeScalar(3, 1, 2), ...writeScalar(1, 1, 2)]));
  expect(decodePracticeSlot96(p, 2)).toEqual({ slot: 3, flag: 1 });
  expect(p.remaining).toBe(0);
});

test('C→S 94 title: host applies + S→C 94 echo to all; non-host dropped (r102/C132)', () => {
  const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;
  const mk = () => {
    const c = new Connection(fake(), route, undefined as never);
    c.enterBase();
    const sent: Uint8Array[] = [];
    (c as unknown as { send: (b: Uint8Array) => void }).send = (b) => sent.push(b);
    return { c, sent };
  };
  const host = mk();
  const guest = mk();
  const room = createRoom(0x9494, host.c);
  const j = joinRoom(room.key, 0x9494, '');
  expect('room' in j).toBe(true);
  if (!('room' in j)) return;
  // mimic the C→S 76 handler: members.add + roomKey + slot
  j.room.members.add(guest.c);
  guest.c.roomKey = j.room.key;
  assignSlot(j.room, guest.c);

  // non-host attempt is dropped (client-side RoomLeaderOnly gate, sub_62C6C5)
  route(guest.c, 94, new Reader(encodeString('hack', 2)));
  expect(guest.sent.length).toBe(0);
  expect(host.sent.length).toBe(0);

  // host title change >21 bytes is sanitized (client TX truncates >22→21)
  const long = 'T'.repeat(30);
  route(host.c, 94, new Reader(encodeString(long, 2)));
  expect(room.title.length).toBe(21);
  // both members get the S→C 94 field echo (title + password + option/type)
  for (const s of [host.sent, guest.sent]) {
    expect(s.length).toBe(1);
    const rr = new Reader(s[0]);
    expect(readScalar(rr, 2, 3)).toBe(94);
    expect(decodeString(rr, 3)).toBe('T'.repeat(21));
    expect(decodeString(rr, 3)).toBe(''); // password unchanged
    expect(readScalar(rr, 1, 3)).toBe(0); // roomOption
    expect(readScalar(rr, 1, 3)).toBe(0); // roomType
    expect(rr.remaining).toBe(0);
  }
});
