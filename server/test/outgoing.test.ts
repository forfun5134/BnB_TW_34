import { expect, test } from 'bun:test';
import { Reader } from '../src/protocol/table.ts';
import {
  chatLines, serverListUpdate, selectServerStatus, serverStatus, userInfoEmpty, SERVER_STATUS_OK,
  timebomb,
} from '../src/protocol/outgoing.ts';

test('id 30 chat payload is u16 count + count str16 lines', () => {
  const r = new Reader(chatLines(['a', 'bb']), true);
  expect(r.u16()).toBe(2);
  expect(r.str()).toBe('a');
  expect(r.str()).toBe('bb');
  expect(r.remaining).toBe(0);
});

test('id 12 server list carries its own length, as CMultiServer expects', () => {
  const buf = serverListUpdate([7, 9, 11]);
  const r = new Reader(buf, true);
  expect(r.u16()).toBe(3);
  expect([r.u16(), r.u16(), r.u16()]).toEqual([7, 9, 11]);
  expect(r.remaining).toBe(0);
});

test('id 50 and id 7 are single-field replies', () => {
  expect(new Reader(serverStatus(SERVER_STATUS_OK), true).u8()).toBe(14);
  const sel = new Reader(selectServerStatus(0x1234), true);
  expect(sel.u32()).toBe(0x1234);
  expect(sel.remaining).toBe(0);
});

test('id 73 count = 0 is four bytes', () => {
  expect(userInfoEmpty().length).toBe(4);
  expect(new Reader(userInfoEmpty(), true).u32()).toBe(0);
});

test('id 186 only carries the extra u32 for kind 2/3', () => {
  expect(timebomb(1).length).toBe(4);
  const r = new Reader(timebomb(2, 0x55), true);
  expect(r.u32()).toBe(2);
  expect(r.u32()).toBe(0x55);
  expect(r.remaining).toBe(0);
});
