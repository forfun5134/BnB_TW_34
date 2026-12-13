import { expect, test } from 'bun:test';
import { Reader, decodeString, encodeString, readScalar, writeScalar } from '../src/net/fieldCodec';
import {
  buildChatLine20,
  decodeAsk22,
  decodeChatBatch16,
  decodeChatChannel47,
  decodeChatCmd364,
  decodeChatSend97,
  decodeClubModal325,
  decodeDirected20,
  decodeStageCode71,
  decodeStageReq68,
} from '../src/protocol/chat';
import { decodeMarketState98 } from '../src/protocol/market';
import { Connection } from '../src/server/connection';
import { route } from '../src/server/registry';
import { assignSlot, createRoom, joinRoom } from '../src/server/rooms';
import { trackConn, untrackConn } from '../src/server/handlers/chat';
// side-effect: register97 handler
import '../src/server/handlers/chat';
import '../src/server/handlers/session';

const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;

function conn(accountId: string): { conn: Connection; sent: Uint8Array[] } {
  const c = new Connection(fake(), route, undefined as never);
  c.accountId = accountId;
  c.enterBase();
  const sent: Uint8Array[] = [];
  (c as unknown as { send: (b: Uint8Array) => void }).send = (b) => sent.push(b);
  return { conn: c, sent };
}

test('C→S 97 chat decode + S→C 20 line byte-exact (r102/C133)', () => {
  const body = encodeString('hello world', 2);
  const r = new Reader(body);
  expect(decodeChatSend97(r, 2)).toEqual({ text: 'hello world' });
  expect(r.remaining).toBe(0);

  const line = buildChatLine20(3, 'alice', 'hello world');
  const rr = new Reader(line);
  expect(readScalar(rr, 2, 3)).toBe(20);
  expect(decodeString(rr, 3)).toBe('alice : hello world');
  expect(readScalar(rr, 1, 3)).toBe(0); // u8 flag = normal chat (C79)
  expect(rr.remaining).toBe(0);
});

test('C→S 97 room broadcast: members get S→C 20, sender does not (r102/C133)', () => {
  const a = conn('alice');
  const b = conn('bob');
  const room = createRoom(0x5150, a.conn);
  const j = joinRoom(room.key, 0x5150, '');
  expect('room' in j).toBe(true);
  if (!('room' in j)) return;
  // mimic the C→S 76 handler: members.add + roomKey + slot
  j.room.members.add(b.conn);
  b.conn.roomKey = j.room.key;
  assignSlot(j.room, b.conn);

  route(a.conn, 97, new Reader(encodeString('hi bob', 2)));
  expect(b.sent.length).toBe(1);
  const rr = new Reader(b.sent[0]);
  expect(readScalar(rr, 2, 3)).toBe(20);
  expect(decodeString(rr, 3)).toBe('alice : hi bob');
  expect(readScalar(rr, 1, 3)).toBe(0);
  expect(a.sent.length).toBe(0); // client self-renders its own line (sub_4CF61D)
});

test('C→S 97 lobby broadcast: other logged-in Base conns only (r102/C133)', () => {
  const a = conn('alice');
  const b = conn('bob');
  trackConn(a.conn);
  trackConn(b.conn);
  try {
    route(a.conn, 97, new Reader(encodeString('lobby hi', 2)));
    expect(b.sent.length).toBe(1);
    expect(a.sent.length).toBe(0);
    const rr = new Reader(b.sent[0]);
    expect(readScalar(rr, 2, 3)).toBe(20);
    expect(decodeString(rr, 3)).toBe('alice : lobby hi');
  } finally {
    untrackConn(a.conn);
    untrackConn(b.conn);
  }
});

test('C→S 98 market state decodes u8 and replies nothing (r102/C135)', () => {
  const { conn: c, sent } = conn('m');
  route(c, 98, new Reader(new Uint8Array([1])));
  expect(sent.length).toBe(0); // record-only — no S→C 98 counterpart
});

test('C→S 16 batch decodes u8 n + n×str with full consumption (r104/C140)', () => {
  const body = new Uint8Array([
    ...writeScalar(2, 1, 2),
    ...encodeString('first', 2),
    ...encodeString('second', 2),
  ]);
  const r = new Reader(body);
  expect(decodeChatBatch16(r, 2)).toEqual({ items: ['first', 'second'] });
  expect(r.remaining).toBe(0);
});

test('C→S 47 channel-mode decodes u32 + u8 n + n×str (r104/C140)', () => {
  const body = new Uint8Array([
    ...writeScalar(0x11223344, 4, 2),
    ...writeScalar(1, 1, 2),
    ...encodeString('channel text', 2),
  ]);
  const r = new Reader(body);
  expect(decodeChatChannel47(r, 2)).toEqual({
    channel: 0x11223344,
    items: ['channel text'],
  });
  expect(r.remaining).toBe(0);
});

test('C→S 20 directed submit decodes target + text (r104/C140)', () => {
  const body = new Uint8Array([
    ...encodeString('bob', 2),
    ...encodeString('private hello', 2),
  ]);
  const r = new Reader(body);
  expect(decodeDirected20(r, 2)).toEqual({ target: 'bob', text: 'private hello' });
  expect(r.remaining).toBe(0);
});

test('C→S 22 AskExchange decodes u8 + str (r104/C141)', () => {
  const body = new Uint8Array([...writeScalar(3, 1, 2), ...encodeString('carol', 2)]);
  const r = new Reader(body);
  expect(decodeAsk22(r, 2)).toEqual({ code: 3, name: 'carol' });
  expect(r.remaining).toBe(0);
});

test('C→S 68 pending request decodes its str (r104/C141)', () => {
  const r = new Reader(encodeString('query target', 2));
  expect(decodeStageReq68(r, 2)).toEqual({ payload: 'query target' });
  expect(r.remaining).toBe(0);
});

test('C→S 71 decodes its single u8 (r104/C141)', () => {
  const r = new Reader(writeScalar(7, 1, 2));
  expect(decodeStageCode71(r, 2)).toEqual({ code: 7 });
  expect(r.remaining).toBe(0);
});

test('C→S 16/47/20/22/68/71 route as record-only with no reply (r104)', () => {
  const { conn: c, sent } = conn('r104');
  route(c, 16, new Reader(new Uint8Array([...writeScalar(1, 1, 2), ...encodeString('x', 2)])));
  route(c, 47, new Reader(new Uint8Array([
    ...writeScalar(1, 4, 2), ...writeScalar(1, 1, 2), ...encodeString('y', 2),
  ])));
  route(c, 20, new Reader(new Uint8Array([...encodeString('t', 2), ...encodeString('z', 2)])));
  route(c, 22, new Reader(new Uint8Array([...writeScalar(0, 1, 2), ...encodeString('n', 2)])));
  route(c, 68, new Reader(encodeString('p', 2)));
  route(c, 71, new Reader(writeScalar(1, 1, 2)));
  expect(sent.length).toBe(0);
});

test('C→S 325/364 chat-stage pair decodes two strs (r105/C146)', () => {
  const body = new Uint8Array([
    ...encodeString('registry0', 2),
    ...encodeString('user-input', 2),
  ]);
  const r1 = new Reader(body);
  expect(decodeClubModal325(r1, 2)).toEqual({ list0: 'registry0', input: 'user-input' });
  expect(r1.remaining).toBe(0);
  const r2 = new Reader(body);
  expect(decodeChatCmd364(r2, 2)).toEqual({ a: 'registry0', b: 'user-input' });
  expect(r2.remaining).toBe(0);
});

test('C→S 325/364 route as record-only (r105)', () => {
  const { conn: c, sent } = conn('r105');
  const body = new Uint8Array([...encodeString('x', 2), ...encodeString('y', 2)]);
  route(c, 325, new Reader(body));
  route(c, 364, new Reader(body));
  expect(sent.length).toBe(0);
});
