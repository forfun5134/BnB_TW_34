import { expect, test } from 'bun:test';
import { Reader, encodeString, writeScalar } from '../src/net/fieldCodec';
import {
  decodeNexonClub29,
  decodePageActivate293,
  decodePageActivate296,
  decodePageByte320,
  decodeProfile65,
  decodeProfileField292,
  decodeProfileTail295,
  decodeQuestBtn44,
  decodeQuestRow43,
  decodeServerList37,
  decodeServerListTail321,
} from '../src/protocol/profile';
import {
  decodeFindPassword45,
  decodeIdCheck34,
  decodePermission39,
  decodeRegister35,
  decodeRegister36,
  decodeRegister4,
} from '../src/protocol/register';
import { route } from '../src/server/registry';
import { Connection } from '../src/server/connection';
// side-effect: register 4/34/35/36/39/45 handlers
import '../src/server/handlers/register';

const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;

function conn(): { conn: Connection; sent: Uint8Array[] } {
  const c = new Connection(fake(), route, undefined as never);
  c.enterBase();
  const sent: Uint8Array[] = [];
  (c as unknown as { send: (b: Uint8Array) => void }).send = (b) => sent.push(b);
  return { conn: c, sent };
}

test('C→S 4 mode-led variant decodes mode0 (u8,str,u8) (r104/C142)', () => {
  const body = new Uint8Array([
    ...writeScalar(0, 1, 2),
    ...encodeString('newplayer', 2),
    ...writeScalar(1, 1, 2),
  ]);
  const r = new Reader(body);
  expect(decodeRegister4(r, 2)).toEqual({
    variant: 'mode',
    mode: 0,
    ids: ['newplayer'],
    flags: [1],
  });
  expect(r.remaining).toBe(0);
});

test('C→S 4 mode-led variant decodes mode2 (u8,str,u8,str,u8) (r104/C142)', () => {
  const body = new Uint8Array([
    ...writeScalar(2, 1, 2),
    ...encodeString('id-one', 2),
    ...writeScalar(0, 1, 2),
    ...encodeString('id-two', 2),
    ...writeScalar(1, 1, 2),
  ]);
  const r = new Reader(body);
  const req = decodeRegister4(r, 2);
  expect(req.variant).toBe('mode');
  if (req.variant !== 'mode') return;
  expect(req.mode).toBe(2);
  expect(req.ids).toEqual(['id-one', 'id-two']);
  expect(req.flags).toEqual([0, 1]);
  expect(r.remaining).toBe(0);
});

test('C→S 4 password variant decodes str×5 + u8 + str×2 (r104/C142)', () => {
  const strs = ['alpha', 'beta', 'gamma', 'delta', 'eps'];
  const body = new Uint8Array([
    ...encodeString(strs[0]!, 2),
    ...encodeString(strs[1]!, 2),
    ...encodeString(strs[2]!, 2),
    ...encodeString(strs[3]!, 2),
    ...encodeString(strs[4]!, 2),
    ...writeScalar(1, 1, 2),
    ...encodeString('srv-a', 2),
    ...encodeString('srv-b', 2),
  ]);
  const r = new Reader(body);
  const req = decodeRegister4(r, 2);
  expect(req.variant).toBe('password');
  if (req.variant !== 'password') return;
  expect(req.strs).toEqual([...strs, 'srv-a', 'srv-b']);
  expect(req.flagEq4).toBe(1);
  expect(r.remaining).toBe(0);
});

test('C→S 34 id check decodes u8 which + str id (r104/C142)', () => {
  const body = new Uint8Array([...writeScalar(1, 1, 2), ...encodeString('someone', 2)]);
  const r = new Reader(body);
  expect(decodeIdCheck34(r, 2)).toEqual({ which: 1, id: 'someone' });
  expect(r.remaining).toBe(0);
});

test('C→S 35 PTW submit decodes str×5 + u8 + str×2 (r104/C142)', () => {
  const body = new Uint8Array([
    ...encodeString('a', 2),
    ...encodeString('b', 2),
    ...encodeString('c', 2),
    ...encodeString('d', 2),
    ...encodeString('e', 2),
    ...writeScalar(0, 1, 2),
    ...encodeString('s1', 2),
    ...encodeString('s2', 2),
  ]);
  const r = new Reader(body);
  expect(decodeRegister35(r, 2)).toEqual({
    strs: ['a', 'b', 'c', 'd', 'e', 's1', 's2'],
    flagEq4: 0,
  });
  expect(r.remaining).toBe(0);
});

test('C→S 36 decodes str + str + u8 (r104/C142)', () => {
  const body = new Uint8Array([
    ...encodeString('x', 2),
    ...encodeString('y', 2),
    ...writeScalar(1, 1, 2),
  ]);
  const r = new Reader(body);
  expect(decodeRegister36(r, 2)).toEqual({ s1: 'x', s2: 'y', flag: 1 });
  expect(r.remaining).toBe(0);
});

test('C→S 45 find-password decodes str×3 (TW flag(64)=0 → plain middle) (r104/C142)', () => {
  const body = new Uint8Array([
    ...encodeString('account', 2),
    ...encodeString('plainpw', 2),
    ...encodeString('mail@example', 2),
  ]);
  const r = new Reader(body);
  expect(decodeFindPassword45(r, 2)).toEqual({
    s1: 'account',
    s2: 'plainpw',
    s3: 'mail@example',
  });
  expect(r.remaining).toBe(0);
});

test('C→S 39 permission request decodes u8(0) (r104/C142)', () => {
  const r = new Reader(writeScalar(0, 1, 2));
  expect(decodePermission39(r, 2)).toEqual({ code: 0 });
  expect(r.remaining).toBe(0);
});

test('registration family routes as record-only with no reply (r104)', () => {
  const { conn: c, sent } = conn();
  route(c, 4, new Reader(new Uint8Array([
    ...writeScalar(0, 1, 2), ...encodeString('id', 2), ...writeScalar(0, 1, 2),
  ])));
  route(c, 34, new Reader(new Uint8Array([...writeScalar(0, 1, 2), ...encodeString('id', 2)])));
  route(c, 35, new Reader(new Uint8Array([
    ...encodeString('a', 2), ...encodeString('b', 2), ...encodeString('c', 2),
    ...encodeString('d', 2), ...encodeString('e', 2),
    ...writeScalar(0, 1, 2), ...encodeString('s1', 2), ...encodeString('s2', 2),
  ])));
  route(c, 36, new Reader(new Uint8Array([
    ...encodeString('x', 2), ...encodeString('y', 2), ...writeScalar(0, 1, 2),
  ])));
  route(c, 45, new Reader(new Uint8Array([
    ...encodeString('a', 2), ...encodeString('b', 2), ...encodeString('c', 2),
  ])));
  route(c, 39, new Reader(writeScalar(0, 1, 2)));
  expect(sent.length).toBe(0);
});

// --- C144 profile / dialog / window decoders ---------------------------------

test('C→S 29 NexonClub submit decodes id + secret (r105/C144)', () => {
  const body = new Uint8Array([
    ...encodeString('clubid', 2),
    ...encodeString('pw-or-md5', 2),
  ]);
  const r = new Reader(body);
  expect(decodeNexonClub29(r, 2)).toEqual({ id: 'clubid', secret: 'pw-or-md5' });
  expect(r.remaining).toBe(0);
});

test('C→S 37 server-list upload decodes mode + n×(str,u32) + tail (r105/C144)', () => {
  const body = new Uint8Array([
    ...writeScalar(2, 1, 2),
    ...writeScalar(2, 1, 2),
    ...encodeString('tw-a', 2),
    ...writeScalar(11, 4, 2),
    ...encodeString('tw-b', 2),
    ...writeScalar(22, 4, 2),
    ...writeScalar(1, 1, 2),
    ...writeScalar(34, 4, 2),
  ]);
  const r = new Reader(body);
  expect(decodeServerList37(r, 2)).toEqual({
    mode: 2,
    entries: [
      { name: 'tw-a', id: 11 },
      { name: 'tw-b', id: 22 },
    ],
    b: 1,
    c: 34,
  });
  expect(r.remaining).toBe(0);
});

test('C→S 43/44 quest window pair decodes u8+u32+u32 (r105/C144)', () => {
  const body = new Uint8Array([
    ...writeScalar(1, 1, 2),
    ...writeScalar(501, 4, 2),
    ...writeScalar(3, 4, 2),
  ]);
  const r1 = new Reader(body);
  expect(decodeQuestRow43(r1, 2)).toEqual({ state: 1, questId: 501, row: 3 });
  expect(r1.remaining).toBe(0);
  const r2 = new Reader(body);
  expect(decodeQuestBtn44(r2, 2)).toEqual({ state: 1, questId: 501, isBtn1052: 3 });
  expect(r2.remaining).toBe(0);
});

test('C→S 65 profile upload decodes 9 fields (r105/C144)', () => {
  const body = new Uint8Array([
    ...writeScalar(5, 1, 2),
    ...encodeString('s1', 2),
    ...encodeString('s2', 2),
    ...writeScalar(1, 1, 2),
    ...encodeString('s3', 2),
    ...writeScalar(0, 1, 2),
    ...encodeString('s4', 2),
    ...encodeString('s5', 2),
    ...writeScalar(9, 1, 2),
  ]);
  const r = new Reader(body);
  expect(decodeProfile65(r, 2)).toEqual({
    a: 5, s1: 's1', s2: 's2', b: 1, s3: 's3', c: 0, s4: 's4', s5: 's5', d: 9,
  });
  expect(r.remaining).toBe(0);
});

test('C→S 292/293/296 str decoders + 295 u8,str + 320 u8 + 321 empty (r105/C144)', () => {
  const r292 = new Reader(encodeString('field-value', 2));
  expect(decodeProfileField292(r292, 2)).toEqual({ value: 'field-value' });
  expect(r292.remaining).toBe(0);
  const r293 = new Reader(encodeString('page-id', 2));
  expect(decodePageActivate293(r293, 2)).toEqual({ page: 'page-id' });
  const r296 = new Reader(encodeString('page-id', 2));
  expect(decodePageActivate296(r296, 2)).toEqual({ page: 'page-id' });
  const r295 = new Reader(new Uint8Array([...writeScalar(1, 1, 2), ...encodeString('v', 2)]));
  expect(decodeProfileTail295(r295, 2)).toEqual({ a: 1, value: 'v' });
  expect(r295.remaining).toBe(0);
  const r320 = new Reader(writeScalar(7, 1, 2));
  expect(decodePageByte320(r320, 2)).toEqual({ value: 7 });
  const r321 = new Reader(new Uint8Array(0));
  expect(decodeServerListTail321(r321, 2)).toEqual({});
  expect(r321.remaining).toBe(0);
});

test('C144 family routes as record-only with no reply (r105)', () => {
  const { conn: c, sent } = conn();
  route(c, 29, new Reader(new Uint8Array([...encodeString('i', 2), ...encodeString('p', 2)])));
  route(c, 37, new Reader(new Uint8Array([
    ...writeScalar(0, 1, 2), ...writeScalar(0, 1, 2),
    ...writeScalar(1, 1, 2), ...writeScalar(2, 4, 2),
  ])));
  route(c, 43, new Reader(new Uint8Array([
    ...writeScalar(0, 1, 2), ...writeScalar(1, 4, 2), ...writeScalar(0, 4, 2),
  ])));
  route(c, 44, new Reader(new Uint8Array([
    ...writeScalar(0, 1, 2), ...writeScalar(1, 4, 2), ...writeScalar(1, 4, 2),
  ])));
  route(c, 65, new Reader(new Uint8Array([
    ...writeScalar(0, 1, 2), ...encodeString('a', 2), ...encodeString('b', 2),
    ...writeScalar(0, 1, 2), ...encodeString('c', 2), ...writeScalar(0, 1, 2),
    ...encodeString('d', 2), ...encodeString('e', 2), ...writeScalar(0, 1, 2),
  ])));
  route(c, 292, new Reader(encodeString('v', 2)));
  route(c, 293, new Reader(encodeString('p', 2)));
  route(c, 295, new Reader(new Uint8Array([...writeScalar(0, 1, 2), ...encodeString('v', 2)])));
  route(c, 296, new Reader(encodeString('p', 2)));
  route(c, 320, new Reader(writeScalar(1, 1, 2)));
  route(c, 321, new Reader(new Uint8Array(0)));
  expect(sent.length).toBe(0);
});
