import { expect, test } from 'bun:test';
import { Reader, decodeString, encodeString, readScalar, writeScalar } from '../src/net/fieldCodec';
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
  decodeVote92,
  decodeMapChange86,
  decodeReady85,
  decodeSlotToggle90,
  decodeStart93,
} from '../src/protocol/prepare';
import {
  buildStartInit137,
  decodeSpawn126,
  ipv4ToWireDword,
  PEER_SLOTS_137,
} from '../src/protocol/game';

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
  const title = decodeStr(r4, 3);
  const pass = decodeStr(r4, 3);
  expect(title).toBe('T'); expect(pass).toBe('P');
  expect(readScalar(r4, 1, 3)).toBe(2);
  expect(readScalar(r4, 1, 3)).toBe(5);
  expect(r4.remaining).toBe(0);
});

function decodeStr(r: Reader, d: number): string {
  const len = readScalar(r, 2, d);
  const raw = r.take(len);
  // inverse of encodeString content (blob): chunks 4/2/1 BE-read → xor → LE-write
  const out = new Uint8Array(raw.length);
  const mask = (n: number) => (n === 4 ? 0x96ca5395 : n === 2 ? 0xa569 : 0x5a);
  let src = 0, dst = 0;
  while (src < raw.length) {
    const chunk = raw.length - src >= 4 ? 4 : raw.length - src >= 2 ? 2 : 1;
    let be = 0;
    for (let i = 0; i < chunk; i++) be = ((be << 8) | raw[src + i]) >>> 0;
    const x = (be ^ mask(chunk)) >>> 0;
    for (let i = chunk - 1; i >= 0; i--) out[dst + i] = (x >>> (8 * i)) & 0xff;
    src += chunk; dst += chunk;
  }
  return new TextDecoder().decode(out);
}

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
  const name = decodeStr(r, 3);
  expect(name).toBe('alice');
  // u8,u8,u32 | u16,u32,u32,u32,u32 | u8,u32
  readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 4, 3);
  readScalar(r, 2, 3); readScalar(r, 4, 3); readScalar(r, 4, 3); readScalar(r, 4, 3); readScalar(r, 4, 3);
  readScalar(r, 1, 3); readScalar(r, 4, 3);
  expect(decodeStr(r, 3)).toBe(''); // cfg30 str present (cfg30=1)
  readScalar(r, 2, 3); readScalar(r, 2, 3); readScalar(r, 2, 3); // u16×3; final conditional u16 omitted
  readScalar(r, 4, 3); readScalar(r, 1, 3); // postUserValue, postUserFlag
  expect(decodeStr(r, 3)).toBe(''); // cfg13 extraUserText present
  readScalar(r, 4, 3); // extraUserValue
  // accessory tail: u16 lead + u8 countA + u8 countB + u8,u8,u32 + u8 countC
  expect(readScalar(r, 2, 3)).toBe(0);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(readScalar(r, 1, 3)).toBe(0);
  readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 4, 3);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(r.remaining).toBe(0);
});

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
  expect(decodeStr3Local(r, 3)).toBe(''); // mapText empty passes client prefix check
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

function decodeStr3Local(r: Reader, d: number): string {
  const len = readScalar(r, 2, d);
  const raw = r.take(len);
  const out = new Uint8Array(raw.length);
  let src = 0, dst = 0;
  while (src < raw.length) {
    const chunk = raw.length - src >= 4 ? 4 : raw.length - src >= 2 ? 2 : 1;
    let be = 0;
    for (let i = 0; i < chunk; i++) be = ((be << 8) | raw[src + i]) >>> 0;
    const mask = chunk === 4 ? 0x96ca5395 : chunk === 2 ? 0xa569 : 0x5a;
    const x = (be ^ mask) >>> 0;
    for (let i = chunk - 1; i >= 0; i--) out[dst + i] = (x >>> (8 * i)) & 0xff;
    src += chunk; dst += chunk;
  }
  return new TextDecoder().decode(out);
}

// --- Host ops & leave (87/88/90 → 107/108/109; 78 → 104) -----------------------

function concatScalars(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

test('C→S 87/88/90 decode round-trips', () => {
  // bodies are field-coded (u8 ^0x5A) — build via writeScalar like the client does
  const r87 = new Reader(writeScalar(0x25, 1, 2)); // localIndex=2, nibble=5
  expect(decodeCharSel87(r87, 2)).toEqual({ localIndex: 2, nibble: 5 });
  expect(r87.remaining).toBe(0);

  const r88 = new Reader(concatScalars([writeScalar(0, 1, 2), writeScalar(0x2a, 1, 2)]));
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
  const r91 = new Reader(concatScalars([
    writeScalar(0xdeadbeef, 4, 2), writeScalar(1, 1, 2),
  ]));
  expect(decodeKick91(r91, 2)).toEqual({ targetKey: 0xdeadbeef, hasSuperChief: 1 });
  expect(r91.remaining).toBe(0);

  const r92 = new Reader(concatScalars([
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

// --- Auto-join 77 / find-empty 84 / room detail 86 (C122) ------------------------

test('C→S 77 auto-join round-trips (u8 count + choices + joinType)', () => {
  const r = new Reader(concatScalars([
    writeScalar(2, 1, 2), writeScalar(3, 1, 2), writeScalar(12, 1, 2), writeScalar(8, 1, 2),
  ]));
  expect(decodeAutoJoin77(r, 2)).toEqual({ count: 2, choices: [3, 12], joinType: 8 });
  expect(r.remaining).toBe(0);
  // count=0 edge: bare type byte only
  const r0 = new Reader(concatScalars([writeScalar(0, 1, 2), writeScalar(2, 1, 2)]));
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
  const r = new Reader(concatScalars([writeScalar(0x4321, 2, 2)]));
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
      expect(decodeStr(r, 3)).toBe(i === 0 ? 'hostA' : 'p4');
      expect(readScalar(r, 2, 3)).toBe(i === 0 ? 30 : 0);
      expect(readScalar(r, 1, 3)).toBe(i === 0 ? 1 : 0);
      expect(readScalar(r, 1, 3)).toBe(i === 0 ? 4 : 0);
    }
  }
  expect(seen).toEqual([0, 3]);
  expect(readScalar(r, 4, 3)).toBe(0x11223344);
  expect(r.remaining).toBe(0);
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
