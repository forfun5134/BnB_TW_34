import { expect, test } from 'bun:test';
import { Reader, decodeString, encodeString, readScalar } from '../src/net/fieldCodec';
import { buildChatLine20, decodeChatSend97 } from '../src/protocol/chat';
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
