import { expect, test } from 'bun:test';
import { Reader, encodeString, writeScalar } from '../src/net/fieldCodec';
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
