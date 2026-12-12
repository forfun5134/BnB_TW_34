import { describe, expect, test } from 'bun:test';
import { crc8, crc32 } from '../src/net/crc';
import { frameXorDecode, frameXorEncode } from '../src/net/frameXor';
import { buildFrame, parseFrame } from '../src/net/framing';
import { PrefixState } from '../src/net/prefix';
import { Reader, decodeBlob, decodeKeyedString, decodeString, encodeBlob, encodeKeyedString, encodeString, readScalar, writeScalar } from '../src/net/fieldCodec';
import { buildLoginReply, parseLoginRequest } from '../src/protocol/login';
import { buildChannelList, decodeChannelPayload, encodeChannelPayload, smartStreamEnvelope } from '../src/protocol/channel';
import { dSub, eSub } from '../src/assets/edtables';
import {
  buildChannelInfo12,
  buildRedirect7,
  buildResult7,
  buildSelect13,
  buildSelect5,
  buildSelect6Extended,
  decodeCacheRefresh9,
  decodeChannelInfo12,
  decodeSelect5,
  decodeSelect6,
} from '../src/protocol/select';
import { buildSegment, parseDatagram } from '../src/net/udpFraming';
import {
  buildLoginContinue,
  buildProbeResponse,
  gameplayOpcode,
  parseState36,
  parseUdpSegment,
} from '../src/protocol/udp';
import {
  buildCreate80,
  buildCreateResult82,
  buildJoinResult83,
  buildPrepareField94,
  buildSetPlayer103,
  decodeCreate80,
  decodeJoin76,
  decodePrepare83,
  type SetPlayer103,
} from '../src/protocol/room';
import {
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

const enc = new TextEncoder();

describe('CRC (matches verify_packet_codecs reference)', () => {
  test('crc8 poly 0x07 init 0', () => {
    expect(crc8(enc.encode('123456789'))).toBe(0xf4);
    expect(crc8(new Uint8Array(0))).toBe(0);
  });
  test('crc32 poly 0x04C11DB7 init 0', () => {
    expect(crc32(enc.encode('123456789'))).toBe(0x89a1897f);
    expect(crc32(new Uint8Array(0))).toBe(0);
  });
});

describe('frame XOR (720F10/720FB0)', () => {
  const cases: Array<[Uint8Array, number]> = [
    [new Uint8Array(0), 40],
    [enc.encode('a'), 40],
    [enc.encode('abc'), 43],
    [Uint8Array.from([1, 2, 3, 4, 5, 6, 7]), 0x89abcdef],
    [Uint8Array.from({ length: 33 }, (_, i) => i), 40],
  ];
  for (const [body, k] of cases) {
    test(`roundtrip len=${body.length} k=${k}`, () => {
      const c = frameXorEncode(body, k);
      const back = frameXorDecode(c, k);
      expect(Array.from(back)).toEqual(Array.from(body));
      if (body.length > 0) expect(Array.from(c)).not.toEqual(Array.from(body));
    });
  }
  test('matches verify reference tail semantics (no full word uses t0)', () => {
    // reference: tail = prev if n else t0
    const body = Uint8Array.of(0x11, 0x22); // no full word
    const k = 40;
    const c = frameXorEncode(body, k);
    const t0 = (k ^ 0x53351d9c) >>> 0;
    expect(c[0]).toBe(0x11 ^ (t0 & 0xff));
    expect(c[1]).toBe(0x22 ^ ((t0 >>> 8) & 0xff));
  });
});

describe('field codec', () => {
  test('scalar degree 0 raw BE', () => {
    expect(Array.from(writeScalar(0x1234, 2, 0))).toEqual([0x12, 0x34]);
    expect(readScalar(new Reader(writeScalar(0x1234, 2, 0)), 2, 0)).toBe(0x1234);
  });
  test('scalar degree 2 masks (u8 ^0x5A, u16 ^0xA569, u32 ^0x96CA5395)', () => {
    expect(Array.from(writeScalar(0x00, 1, 2))).toEqual([0x5a]);
    expect(Array.from(writeScalar(0x1234, 2, 2))).toEqual([(0x1234 ^ 0xa569) >> 8, (0x1234 ^ 0xa569) & 0xff]);
    const u32 = writeScalar(0xdeadbeef, 4, 2);
    expect(readScalar(new Reader(u32), 4, 2)).toBe(0xdeadbeef);
  });
  test('blob roundtrip all degrees', () => {
    const data = Uint8Array.from({ length: 40 }, (_, i) => (i * 7) & 0xff);
    for (const degree of [0, 1, 2, 3] as const) {
      const c = encodeBlob(data, degree);
      expect(Array.from(decodeBlob(c, degree))).toEqual(Array.from(data));
    }
  });
  test('string roundtrip all degrees', () => {
    for (const degree of [0, 1, 2, 3] as const) {
      const c = encodeString('頻道 A-1', degree);
      const r = new Reader(c);
      expect(decodeString(r, degree)).toBe('頻道 A-1');
      expect(r.remaining).toBe(0);
    }
  });
});

describe('prefix state (protocol §2 synthetic example)', () => {
  test('first S→C 0x77 with R=40 derives s=0x12; next after +3 is 0x68', () => {
    const p = new PrefixState();
    expect(p.R).toBe(40);
    expect(p.T).toBe(40);
    // derive s from first byte as the client would
    const s = (((0x77 ^ ((102 + p.R) & 0xff)) - 231) & 0xff);
    expect(s).toBe(0x12);
    p.s = s;
    p.onTxFrame(); // R += 3
    expect(p.txPrefixByte()).toBe(0x68);
  });
  test('C→S expected prefix uses 192 base', () => {
    const p = new PrefixState();
    p.s = 0x12;
    // ((0x12+231) ^ (192+40)) & 0xff = (0xf9 ^ 0xe8) = 0x11
    expect(p.rxPrefixExpected()).toBe(0x11);
  });
});

describe('E/D tables (C102)', () => {
  test('every row is a permutation and D = E^-1', () => {
    for (let sel = 0; sel < 16; sel++) {
      const seen = new Set<number>();
      for (let b = 0; b < 256; b++) {
        const e = eSub(sel, b);
        seen.add(e);
        expect(dSub(sel, e)).toBe(b);
      }
      expect(seen.size).toBe(256);
    }
  });
});

describe('frame build/parse roundtrip (all degrees × kinds)', () => {
  const body = (() => {
    // opcode u16 BE + payload
    const b = new Uint8Array(2 + 10);
    b[0] = 0x00;
    b[1] = 73;
    for (let i = 0; i < 10; i++) b[2 + i] = i * 3;
    return b;
  })();
  for (const kind of ['connect', 'base'] as const) {
    for (const degree of [0, 1, 2, 3] as const) {
      test(`${kind} degree ${degree}`, () => {
        const wire = buildFrame(kind, degree, body, 0x77, 40);
        const parsed = parseFrame(kind, degree, wire, 40);
        expect(parsed).not.toBeNull();
        expect(Array.from(parsed!.frame.bodyFieldCoded)).toEqual(Array.from(body));
        expect(parsed!.frame.total).toBe(wire.length);
      });
    }
  }
  test('incomplete frame returns null', () => {
    const wire = buildFrame('base', 2, body, 0x77, 40);
    expect(parseFrame('base', 2, wire.subarray(0, wire.length - 1), 40)).toBeNull();
  });
});

describe('keyed string + login (flows §3)', () => {
  test('keyed string roundtrip both keys, degree 0 and 2', () => {
    for (const degree of [0, 2] as const) {
      for (const key of [0x11223344, 0x44332211]) {
        const enc = encodeKeyedString('player_one', key, degree);
        const r = new Reader(enc);
        expect(decodeKeyedString(r, key, degree)).toBe('player_one');
        expect(r.remaining).toBe(0);
      }
    }
  });
  test('keyed content differs from plain (transform applies even degree 0)', () => {
    const keyed = encodeKeyedString('abcd', 0x11223344, 0);
    const plain = encodeString('abcd', 0);
    expect(Array.from(keyed.subarray(2))).not.toEqual(Array.from(plain.subarray(2)));
  });
  test('login request roundtrip (TW: flag2=0, flag4=0)', () => {
    // build a C→S 2 body as the client would (degree 2)
    const degree = 2 as const;
    const parts = [
      writeScalar(1, 1, degree), // playerCount
      encodeKeyedString('tester', 0x11223344, degree),
      encodeKeyedString('secret', 0x44332211, degree),
      new Uint8Array(16), // clientEnvironment
      writeScalar(0x01020304, 4, degree), // environmentCode
      writeScalar(0x0a000001, 4, degree), // localIPv4
    ];
    let n = 0;
    for (const p of parts) n += p.length;
    const body = new Uint8Array(n);
    let o = 0;
    for (const p of parts) { body.set(p, o); o += p.length; }
    const req = parseLoginRequest(new Reader(body), degree);
    expect(req.players.length).toBe(1);
    expect(req.players[0]!.accountId).toBe('tester');
    expect(req.players[0]!.password).toBe('secret');
    expect(req.environmentCode).toBe(0x01020304);
    expect(req.localIPv4).toBe(0x0a000001);
  });
  test('login reply status 0 has no optA/optB (cfg5=0)', () => {
    const body = buildLoginReply(0, 2);
    // opcode u16 (masked) + status u8 = 3 bytes total
    expect(body.length).toBe(3);
    const r = new Reader(body);
    expect(readScalar(r, 2, 2)).toBe(4); // opcode 4
    expect(readScalar(r, 1, 2)).toBe(0); // status 0
    expect(r.remaining).toBe(0);
  });
});

describe('channel list (C108 schema)', () => {
  test('payload roundtrip LE fields + str32 names', () => {
    const channels = [
      { name: '頻道 1', v0: 1, v1: 2, v2: 3, v3: 0x0102, v4: 4, v5: 5, v6: 6, v7: 7, v8: 8, v9: 9, v10: 10, v11: 11 },
      { name: 'Channel B', v0: 2, v1: 0, v2: 0, v3: 0, v4: 0, v5: 0, v6: 0, v7: 0, v8: 0, v9: 0, v10: 0, v11: 0 },
    ];
    const raw = encodeChannelPayload(channels);
    const back = decodeChannelPayload(new Reader(raw));
    expect(back.length).toBe(2);
    expect(back[0]!.name).toBe('頻道 1');
    expect(back[0]!.v0).toBe(1);
    expect(back[0]!.v3).toBe(0x0102);
    expect(back[0]!.v11).toBe(11);
    expect(back[1]!.name).toBe('Channel B');
  });
  test('SmartStream envelope: 0x18 magic + u32le + raw-mode payload', () => {
    const env = smartStreamEnvelope(Uint8Array.of(1, 2, 3));
    expect(env[0]).toBe(0x18);
    expect(new DataView(env.buffer).getUint32(1, true)).toBe(4); // mode + 3 bytes
    expect(env[5]).toBe(0); // raw mode
    expect(Array.from(env.subarray(6))).toEqual([1, 2, 3]);
  });
  test('buildChannelList degree 3: updated + u32 size + blob', () => {
    const body = buildChannelList([{ name: 'A', v0: 1, v1: 0, v2: 0, v3: 0, v4: 0, v5: 0, v6: 0, v7: 0, v8: 0, v9: 0, v10: 0, v11: 0 }], 3);
    const r = new Reader(body);
    expect(readScalar(r, 2, 3)).toBe(10); // opcode 10
    expect(readScalar(r, 1, 3)).toBe(1); // updated=1
    const envSize = readScalar(r, 4, 3);
    expect(envSize).toBeGreaterThan(5);
    expect(r.remaining).toBeGreaterThan(0);
  });
});

// --- select exchange (5/7/6/13/12/9) ----------------------------------------------

test('C→S 5 round-trip (TW cfg5=0: no extra; degree 2)', () => {
  const body = buildSelect5({ selector: 7, ordinal: 2, extra: null }, 2, false);
  expect(body.length).toBe(2 + 1 + 4); // opcode + u8 + u32
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(5);
  const req = decodeSelect5(r, 2, false);
  expect(req.selector).toBe(7);
  expect(req.ordinal).toBe(2);
  expect(req.extra).toBeNull();
  expect(r.remaining).toBe(0);
});

test('C→S 5 round-trip (cfg5=1: u16 extra)', () => {
  const body = buildSelect5({ selector: 3, ordinal: 0x1234, extra: 0xABCD }, 2, true);
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(5);
  const req = decodeSelect5(r, 2, true);
  expect(req.selector).toBe(3);
  expect(req.ordinal).toBe(0x1234);
  expect(req.extra).toBe(0xabcd);
  expect(r.remaining).toBe(0);
});

test('S→C 7 error form (result only) and redirect form', () => {
  const err = buildResult7(14, 3);
  const re = new Reader(err);
  expect(readScalar(re, 2, 3)).toBe(7);
  expect(readScalar(re, 1, 3)).toBe(14);
  expect(re.remaining).toBe(0);

  const red = buildRedirect7(1, 7, 0x12345678, 0x7f000001, 3838, 3);
  const rr = new Reader(red);
  expect(readScalar(rr, 2, 3)).toBe(7);
  expect(readScalar(rr, 1, 3)).toBe(1); // default branch result
  expect(readScalar(rr, 1, 3)).toBe(7); // selector echo
  expect(readScalar(rr, 4, 3)).toBe(0x12345678); // ordinalRaw (client keeps low 16)
  expect(readScalar(rr, 4, 3)).toBe(0x7f000001); // 127.0.0.1 network-order
  expect(readScalar(rr, 2, 3)).toBe(3838);
  expect(rr.remaining).toBe(0);
});

test('C→S 6 extended round-trip (SelectServer 0x66189D variant)', () => {
  const body = buildSelect6Extended({
    variant: 'extended',
    players: [
      { userId: 'tester', accountValueA: 0x11223344, accountValueB: 0x55667788 },
      { userId: 'bob', accountValueA: 0, accountValueB: 0 },
    ],
    routeContext: null, connectionState: 2, contextA: 0x11111111, contextB: 0x22222222,
  }, 2);
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(6);
  const req = decodeSelect6(r, 2);
  expect(req.variant).toBe('extended');
  expect(req.players.length).toBe(2);
  expect(req.players[0]?.userId).toBe('tester');
  expect(req.players[0]?.accountValueA).toBe(0x11223344);
  expect(req.players[0]?.accountValueB).toBe(0x55667788);
  expect(req.players[1]?.userId).toBe('bob');
  expect(req.connectionState).toBe(2);
  expect(req.contextA).toBe(0x11111111);
  expect(req.contextB).toBe(0x22222222);
  expect(r.remaining).toBe(0);
});

test('C→S 6 basic variant parses (no B, no tail)', () => {
  // manual: opcode u16 + count u8 + (str + u32)×1 — build via parts
  const parts = [writeScalar(6, 2, 2), writeScalar(1, 1, 2), encodeString('solo', 2), writeScalar(9, 4, 2)];
  const body = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { body.set(p, off); off += p.length; }
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(6);
  const req = decodeSelect6(r, 2);
  expect(req.variant).toBe('basic');
  expect(req.players[0]?.userId).toBe('solo');
  expect(req.players[0]?.accountValueB).toBeNull();
  expect(r.remaining).toBe(0);
});

test('S→C 13 four payload bytes (TW cfg17=1 cfg23=1 → 6 with opcode)', () => {
  const body = buildSelect13(1, 2, 0, 3, 3);
  expect(body.length).toBe(6);
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(13);
  expect(readScalar(r, 1, 3)).toBe(1);
  expect(readScalar(r, 1, 3)).toBe(2);
  expect(readScalar(r, 1, 3)).toBe(0);
  expect(readScalar(r, 1, 3)).toBe(3);
  expect(r.remaining).toBe(0);
});

test('S→C 12 count×i16 with sign extension', () => {
  const body = buildChannelInfo12([300, -32767, -1], 3);
  const r = new Reader(body);
  expect(readScalar(r, 2, 3)).toBe(12);
  const vals = decodeChannelInfo12(r, 3);
  expect(vals).toEqual([300, -32767, -1]);
  expect(r.remaining).toBe(0);
});

test('C→S 9 cache stamp decode', () => {
  const body = new Uint8Array([writeScalar(9, 2, 2), writeScalar(0xdeadbeef, 4, 2)].reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of [writeScalar(9, 2, 2), writeScalar(0xdeadbeef, 4, 2)]) { body.set(p, off); off += p.length; }
  const r = new Reader(body);
  expect(readScalar(r, 2, 2)).toBe(9);
  expect(decodeCacheRefresh9(r, 2)).toBe(0xdeadbeef);
  expect(r.remaining).toBe(0);
});

// --- UDP framing + dispatch (F01/F04–F10/F19–F24) ------------------------------------

test('udp segment: pinned example 02 04 36 (CRC8 over [L]||body)', () => {
  const seg = buildSegment(Uint8Array.of(0x04));
  expect(Array.from(seg)).toEqual([0x02, 0x04, 0x36]);
  const { segments, error } = parseDatagram(seg);
  expect(error).toBeNull();
  expect(segments.length).toBe(1);
  expect(Array.from(segments[0]!)).toEqual([0x04]);
});

test('udp segment: empty body → 01 07 (F02 empty-segment path)', () => {
  const seg = buildSegment(new Uint8Array(0));
  expect(Array.from(seg)).toEqual([0x01, 0x07]);
  const { segments, error } = parseDatagram(seg);
  expect(error).toBeNull();
  expect(segments.length).toBe(1);
  expect(segments[0]!.length).toBe(0);
});

test('udp datagram: multi-segment + CRC failure stops but keeps earlier segments', () => {
  const a = buildSegment(Uint8Array.of(0xaa));
  const b = buildSegment(Uint8Array.of(0xbb));
  const two = new Uint8Array(a.length + b.length);
  two.set(a, 0); two.set(b, a.length);
  const r1 = parseDatagram(two);
  expect(r1.error).toBeNull();
  expect(r1.segments.length).toBe(2);

  const corrupt = two.slice();
  corrupt[corrupt.length - 1] ^= 0xff; // break second CRC
  const r2 = parseDatagram(corrupt);
  expect(r2.segments.length).toBe(1); // first kept, stop at bad second
  expect(r2.error).toContain('CRC');

  const trunc = two.subarray(0, two.length - 1);
  const r3 = parseDatagram(trunc);
  expect(r3.segments.length).toBe(1);
  expect(r3.error).toContain('truncated');
});

test('udp segment: body 254 ok, 255 rejected (F02)', () => {
  const ok = buildSegment(new Uint8Array(254));
  expect(ok.length).toBe(256);
  expect(() => buildSegment(new Uint8Array(255))).toThrow();
});

test('udp dispatch: probe / peer-control / direct / timestamp / peer-update / unknown', () => {
  expect(parseUdpSegment(Uint8Array.of(0x00, 0x05)).kind).toBe('probe');
  const pc = parseUdpSegment(Uint8Array.of(0x00, 0x01, 7));
  expect(pc).toEqual({ kind: 'peer-control', selector: 1, peerIndex: 7 });
  const pc0 = parseUdpSegment(Uint8Array.of(0x00, 0x00, 3));
  expect(pc0).toEqual({ kind: 'peer-control', selector: 0, peerIndex: 3 });
  const dir = parseUdpSegment(Uint8Array.of(0x01, 0x05, 0x00, 0x06));
  expect(dir.kind).toBe('direct');
  if (dir.kind === 'direct') {
    expect(dir.slot).toBe(5);
    expect(gameplayOpcode(dir.gameBody)).toBe(6);
  }
  expect(parseUdpSegment(Uint8Array.of(0x04)).kind).toBe('timestamp');
  expect(parseUdpSegment(Uint8Array.of(0x00, 0x09))).toEqual({ kind: 'peer-update', slot: 9 });
  expect(parseUdpSegment(Uint8Array.of(0x77, 0x01)).kind).toBe('unknown');
  expect(parseUdpSegment(Uint8Array.of(0x00, 0x05, 0x01)).kind).toBe('unknown'); // wrong len
});

test('udp state36 (F10) field layout', () => {
  const b = new Uint8Array(36);
  const dv = new DataView(b.buffer);
  dv.setUint16(0, 1, false);
  dv.setUint32(2, 0x11223344, false); // player
  dv.setUint16(6, 7, false); // mode
  dv.setUint32(8, 0xdeadbeef, false); // attr
  dv.setUint32(12, 0xaaaa, false); // key0
  dv.setUint16(16, 3838, false); // port0
  dv.setUint32(18, 0xbbbb, false); // key1
  dv.setUint16(22, 3839, false); // port1
  dv.setUint32(24, 0x1234, false); // tail
  b[28] = 2; b[32] = 3; // slots
  const parsed = parseState36(b);
  expect(parsed.player).toBe(0x11223344);
  expect(parsed.mode).toBe(7);
  expect(parsed.attr).toBe(0xdeadbeef);
  expect(parsed.keys).toEqual([0xaaaa, 0xbbbb]);
  expect(parsed.ports).toEqual([3838, 3839]);
  expect(parsed.tail).toBe(0x1234);
  expect(parsed.slots).toEqual([2, 3]);
  // dispatch recognizes it
  expect(parseUdpSegment(b).kind).toBe('state');
});

test('udp aux builders: 00 05 response, 00 02 login continuation', () => {
  expect(Array.from(buildProbeResponse())).toEqual([0x00, 0x05]);
  expect(Array.from(buildLoginContinue())).toEqual([0x00, 0x02]);
});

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
  const { decodeString } = { decodeString: (rr: Reader, d: number) => {
    const len = readScalar(rr, 2, d);
    const bytes = rr.take(len);
    // content is blob-coded — decode via src helper
    return null;
  } };
  // full decode with real helper:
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
  const r = new Reader(Uint8Array.from([0])); // placeholder replaced below
  const body = new Uint8Array([...writeScalar(1, 1, 2), ...writeScalar(0xcafe, 4, 2)]);
  const rr = new Reader(body);
  const req = decodeReady85(rr, 2);
  expect(req.ready).toBe(1);
  expect(req.eventCacheStamp).toBe(0xcafe);
  expect(rr.remaining).toBe(0);
  void r;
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

test('rooms: stable playerKey, host=slot0, slotOpen toggle, removeMember lifecycle', async () => {
  const { createRoom, joinRoom, assignSlot, removeMember, isHost, setSlotOpen, getRoom } =
    await import('../src/server/rooms');
  const { Connection } = await import('../src/server/connection');
  // minimal fake sockets (never used — we do not send)
  const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;
  const a = new Connection(fake(), () => {}, undefined as never);
  const b = new Connection(fake(), () => {}, undefined as never);
  const room = createRoom(0x1234, a);
  expect(room.slotOpen.every(Boolean)).toBe(true);
  expect(a.roomPlayerKey).toBe(0x100); // stable key at create
  expect(isHost(room, a)).toBe(true);

  const j = joinRoom(room.key, 0x1234, '');
  expect('room' in j).toBe(true);
  if ('room' in j) {
    const slot = assignSlot(j.room, b);
    expect(slot).toBe(1);
    expect(b.roomPlayerKey).toBe(0x101);
    expect(isHost(j.room, b)).toBe(false);

    // host closes slot 2 (empty) → assignSlot skips it
    setSlotOpen(j.room, 2, 0);
    expect(j.room.slotOpen[2]).toBe(false);
    const c = new Connection(fake(), () => {}, undefined as never);
    expect(assignSlot(j.room, c)).toBe(3); // slot2 closed → next free open = 3
    const cKey = c.roomPlayerKey;
    // reopen + remove c → later joins reuse open slots
    setSlotOpen(j.room, 2, 1);
    const gone = removeMember(j.room, c);
    expect(gone).toEqual({ slot: 3, playerKey: cKey });
    expect(c.roomPlayerKey).toBeUndefined();
    expect(c.roomKey).toBeUndefined();
    expect(getRoom(room.key)).toBeDefined();

    // remove everyone → room destroyed
    removeMember(j.room, b);

    const last = removeMember(j.room, a);
    expect(last?.slot).toBe(0);
    expect(getRoom(room.key)).toBeUndefined();
  }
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

test('rooms vote state machine: pass/fail/errors/cancel', async () => {
  const { createRoom, joinRoom, assignSlot, startVote, castVote, cancelVote, removeMember } =
    await import('../src/server/rooms');
  const { Connection } = await import('../src/server/connection');
  const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;
  const a = new Connection(fake(), () => {}, undefined as never);
  const b = new Connection(fake(), () => {}, undefined as never);
  const c = new Connection(fake(), () => {}, undefined as never);
  const room = createRoom(1, a); // a = requester (host, slot0)
  room.members.add(b);
  assignSlot(room, b); // b = target
  room.members.add(c);
  assignSlot(room, c); // c = voter

  const bKey = b.roomPlayerKey ?? 0;
  const aKey = a.roomPlayerKey ?? 0;

  // errors: self / unknown key / active
  expect(startVote(room, a, aKey)).toEqual({ error: 'self' });
  expect(startVote(room, a, 0x777)).toEqual({ error: 'no-target' });
  const s1 = startVote(room, a, bKey);
  expect('error' in s1).toBe(false);
  if (!('error' in s1)) {
    expect(s1.vote).not.toBeNull(); // c must still reply
    // double-start blocked
    expect(startVote(room, a, bKey)).toEqual({ error: 'active' });
    // wrong key / non-pending voter ignored
    expect(castVote(room, a, bKey, 1)).toEqual({ outcome: 'ignored', why: 'not-pending' }); // requester auto-agreed
    expect(castVote(room, b, bKey, 1)).toEqual({ outcome: 'ignored', why: 'not-pending' }); // target not a voter
    expect(castVote(room, c, 0x999, 1)).toEqual({ outcome: 'ignored', why: 'mismatch' });
    // decline → fail
    expect(castVote(room, c, bKey, 0)).toEqual({ outcome: 'fail', vote: s1.vote });
    expect(room.vote).toBeNull();
  }

  // second round: agree → pass
  const s2 = startVote(room, a, bKey);
  expect('error' in s2).toBe(false);
  if (!('error' in s2) && s2.vote) {
    const mid = castVote(room, c, bKey, 1);
    expect(mid).toEqual({ outcome: 'pass', vote: s2.vote });
    expect(room.vote).toBeNull();
  }

  // cancel on leave
  const s3 = startVote(room, a, bKey);
  expect('error' in s3).toBe(false);
  expect(cancelVote(room, 'test')).toBe(true);
  expect(room.vote).toBeNull();
  expect(cancelVote(room, 'test')).toBe(false); // nothing to cancel

  // two-member room: requester + target only → immediate pass (vote === null)
  removeMember(room, c);
  const s4 = startVote(room, a, bKey);
  expect('error' in s4).toBe(false);
  if (!('error' in s4)) expect(s4.vote).toBeNull();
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
