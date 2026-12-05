import { expect, test } from 'bun:test';
import { Reader, Writer } from '../src/protocol/table.ts';
import { openSmartStream } from '../src/protocol/cistream.ts';
import {
  chatLines, chatLineRaw, serverListUpdate, marketResult, statusByte, selectServerStatus, serverStatus, userInfoEmpty, SERVER_STATUS_OK,
  timebomb, notice, loginSuccess, loginSuccessV5, loginForbidden, loginNewUser,
  checkIdResult, registerResult, serverListAbsent, userInfoSingle,
  SIGNAL_ONLY, signal,
} from '../src/protocol/outgoing.ts';
import { decodePayload } from '../src/protocol/decode.ts';
import { guildResult } from '../src/handlers/guild.ts';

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
  const sel = new Reader(selectServerStatus(1, 0x1234), true);
  expect(sel.u32()).toBe(1);      // slot index (0 or 1)
  expect(sel.u32()).toBe(0x1234); // value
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

test('id 39 notice is a stored smart stream, not a str16', () => {
  const payload = notice('hello');
  // u32 body length, then the body starting with the 0x18 magic
  const r = new Reader(payload, true);
  const bodyLen = r.u32();
  const body = r.bytes(bodyLen);
  expect(r.remaining).toBe(0);
  expect(body[0]).toBe(0x18);
  const restLen = ((body[1] << 24) | (body[2] << 16) | (body[3] << 8) | body[4]) >>> 0;
  expect(restLen).toBe(1 + 5); // flag byte + "hello"
  expect(body[5]).toBe(0);     // stored
  expect(new TextDecoder().decode(body.subarray(6))).toBe('hello');
});

test('smart stream round-trips through the reader', () => {
  const s = openSmartStream(notice('welcome'), true);
  expect(new TextDecoder().decode(s.bytes(s.remaining))).toBe('welcome');
});

test('deflated smart stream round-trips', () => {
  const text = 'x'.repeat(200) + ' compressed notice';
  const payload = notice(text, true);
  const r = new Reader(payload, true);
  const body = r.bytes(r.u32());
  expect(body[5]).toBe(1); // zlib flag
  const s = openSmartStream(payload, true);
  expect(new TextDecoder().decode(s.bytes(s.remaining))).toBe(text);
});

test('stored smart stream has exactly the bytes sub_7238D0 memcpy()s', () => {
  // sub_724640 checks only `body[0] == 0x18` and passes `body + 5` with
  // `rest` bytes to sub_7238D0; for flag 0 that function does
  // `len = rest - 1; memcpy(dst, p + 1, len)`.  So one flag byte, then the
  // payload verbatim — no compression, no extra header.
  const text = 'plain notice';
  const data = new TextEncoder().encode(text);
  const r = new Reader(notice(text), true);
  const body = r.bytes(r.u32());
  const rest = ((body[1] << 24) | (body[2] << 16) | (body[3] << 8) | body[4]) >>> 0;
  expect(body.length).toBe(5 + rest);
  expect(body[5]).toBe(0);
  expect(rest - 1).toBe(data.length);
  expect(new TextDecoder().decode(body.subarray(6, 6 + rest - 1))).toBe(text);
});

test('smart stream rejects a wrong magic byte the way the client does', () => {
  const bad = new Writer(true).u32(3).bytes(new Uint8Array([0x19, 1, 2])).finish();
  expect(() => openSmartStream(bad, true)).toThrow('wrong magic number');
});

test('id 4 login success read order matches sub_5CFA34', () => {
  const r = new Reader(loginSuccess(3, 'acct', [
    { id: 11, level: 7, name: 'bob', extra: ['g', 't', 'p'] },
  ]), true);
  expect(r.u8()).toBe(0);   // version gate closed
  expect(r.u8()).toBe(0);   // dword_8D1AC0 + 88
  expect(r.u16()).toBe(3);  // server index
  expect(r.str()).toBe('acct');
  expect(r.u8()).toBe(1);   // one character
  expect(r.u32()).toBe(11); // id
  expect(r.u32()).toBe(11); // skin
  expect(r.str()).toBe('bob');
  expect(r.str()).toBe('g');
  expect(r.str()).toBe('t');
  expect(r.u8()).toBe(0);
  expect(r.str()).toBe('p');
  expect(r.u32()).toBe(7);  // level
  expect(r.u8()).toBe(0);
  expect(r.u16()).toBe(0);
  expect(r.u8()).toBe(0);
  expect(r.u32()).toBe(0);
  expect(r.u8()).toBe(0);   // + 292
  expect(r.u8()).toBe(0);   // version >= 8 block, empty
  expect(r.u8()).toBe(0);   // + 368
  expect(r.u16()).toBe(0);  // + 512
  expect(r.remaining).toBe(0);
});

test('loginSuccessV5 only differs by the two gated bytes', () => {
  const a = loginSuccess(0, 'x', []);
  const b = loginSuccessV5(0, 'x', [], 7, 9);
  expect(b.length).toBe(a.length + 2);
  expect(b[0]).toBe(a[0]);
  const r = new Reader(b, true);
  r.u8();
  expect(r.u8()).toBe(7);
  expect(r.u8()).toBe(9);
  expect(r.u8()).toBe(0); // dword_8D1AC0 + 88
});

test('id 4 error variants carry the fields their branch reads', () => {
  const forbidden = new Reader(loginForbidden(20260101, 0), true);
  expect(forbidden.u8()).toBe(4);
  expect(forbidden.u8()).toBe(0);
  expect(forbidden.u16()).toBe(20260101 & 0xffff); // u16 truncation of the date
  expect(forbidden.u16()).toBe(0);

  const nu = new Reader(loginNewUser([1, 2, 3]), true);
  expect(nu.u8()).toBe(5);
  expect(nu.u8()).toBe(3);
  expect([nu.u8(), nu.u8(), nu.u8()]).toEqual([1, 2, 3]);
  expect(nu.remaining).toBe(0);
});

test('decodePayload reports how well the recovered schema fits', () => {
  // An id with an empty body: schema [] and payload [] -> exact.
  expect(decodePayload(16, new Uint8Array(0)).quality).toBe('no-schema');

  // id 9 is ONE u32.  sub_4DB48D builds it with a single sub_720A80 and flushes
  // immediately; the second u32 this test used to expect came from id 82, whose
  // writer was concatenated onto id 9's entry by the old extractor.
  const w = new Writer(true).u32(4096).finish();
  const d = decodePayload(9, w);
  expect(d.quality).toBe('exact');
  expect(d.fields.map((f) => f.value)).toEqual([4096]);

  // One extra field's worth of payload -> 'trailing'.
  const long = new Writer(true).u32(4096).u32(1).finish();
  const t = decodePayload(9, long);
  expect(t.quality).toBe('trailing');
  expect(t.leftover).toBe(4);

  // Half a payload -> 'ran-out' (the client would behave like this too).
  // id 9 is a single u32 now, so "half" has to be shorter than 4 bytes.
  expect(decodePayload(9, new Uint8Array([1, 2])).quality).toBe('ran-out');
});

test('id 43 check-id reply only carries the extra u8 on success', () => {
  // sub_5CE66D reads the status, and only on status 0 reads one more u8.
  const ok = new Reader(checkIdResult(0, 1), true);
  expect(ok.u8()).toBe(0);
  expect(ok.u8()).toBe(1);
  expect(ok.remaining).toBe(0);

  const exists = new Reader(checkIdResult(1), true);
  expect(exists.u8()).toBe(1);
  expect(exists.remaining).toBe(0);
});

test('id 44 register reply is a single status byte', () => {
  const r = new Reader(registerResult(2), true);
  expect(r.u8()).toBe(2);
  expect(r.remaining).toBe(0);
});

test('id 7 success carries the str16 that case 14 reads', () => {
  // CSelectServerStage::sub_5D7652: switch(status) { case 14: sub_7236A0(a2, Str) ... }
  const ok = new Reader(serverStatus(SERVER_STATUS_OK), true);
  expect(ok.u8()).toBe(14);
  expect(ok.str()).toBe('');
  expect(ok.remaining).toBe(0);

  // A failure status stops after the u8 - sending a string there would be
  // misinterpreted as the next packet's payload.
  const nope = new Reader(serverStatus(0), true);
  expect(nope.u8()).toBe(0);
  expect(nope.remaining).toBe(0);
});

test('id 10 "no list" is u8 0, not an empty payload', () => {
  // sub_65CE39 reads a u8 first; only when it is non-zero does it expect a
  // CISmartStream.  An empty payload would leave that read to fail instead.
  const p = serverListAbsent();
  const r = new Reader(p, true);
  expect(r.u8()).toBe(0);
  expect(r.remaining).toBe(0);
});

test('id 12 carries the count the client compares against', () => {
  const r = new Reader(serverListUpdate([1, 0, 3]), true);
  expect(r.u16()).toBe(3);
  expect([r.u16(), r.u16(), r.u16()]).toEqual([1, 0, 3]);
  expect(r.remaining).toBe(0);
});

test('id 73 single record is a self-consistent 153-byte walk', () => {
  // The layout is the 34-field order from sub_4374A5 (docs/02 §3.1.2) with the
  // three version gates closed.  A wrong field ORDER still yields plausible
  // looking bytes, so the check here is that an independent walk of the same
  // order consumes the payload exactly.
  const p = userInfoSingle({ name: 'Hana', level: 7, index: 2, guild: 'G',
                             title: 'T', partner: 'P' });
  expect(p.length).toBe(153);
  const r = new Reader(p, true);
  expect(r.u32()).toBe(1);                    // #1 count
  expect(r.u32()).toBe(0);                    // #2
  expect(r.str()).toBe('Hana');               // #4
  expect(r.u8()).toBe(0);                     // #5
  expect(r.str()).toBe('G');                  // #6
  expect(r.str()).toBe('P');                  // #7
  expect(r.u8()).toBe(2);                     // #8
  for (let i = 0; i < 6; i++) expect(r.u32()).toBe(0);   // #10
  r.u8(); r.u32();
  expect(r.str()).toBe('T');                  // #13
  r.u16(); r.str(); r.u32(); r.u32(); r.u8();
  for (let i = 0; i < 7; i++) r.u32();        // #19
  r.u32(); r.u32(); r.str(); r.u16();         // #21-#24
  r.str(); r.str(); r.str();                  // #25
  r.u32(); r.u32();                           // #26
  expect([r.u32(), r.u32(), r.u8()]).toEqual([0, 7, 0]);  // #27 carries the level
  r.u32(); r.u32(); r.u32(); r.u8(); r.str(); r.u32();    // #28-#33
  r.str(); r.str();                           // #34
  expect(r.remaining).toBe(0);
});

test('id 73 with no character stays the 4-byte empty list', () => {
  const p = userInfoEmpty();
  expect(p.length).toBe(4);
  expect(new Reader(p, true).u32()).toBe(0);
});

test('the signal-only list only contains ids the dump shows with no fields', async () => {
  // A subset check, not equality.  "empty field list in incoming2.json" is NOT
  // the same as "the handler reads nothing": ids 20 and 64 also come out empty
  // because our extractor failed on them (20 reads two str16, 64 reads a u16).
  // So the dump can only bound the claim one way - an id we send with no
  // payload must at least look field-free there.
  const raw = JSON.parse(await Bun.file('../tools/incoming2.json').text()) as
    Record<string, { fields: unknown[] }>;
  const empty = new Set(Object.keys(raw).filter((p) => raw[p].fields.length === 0).map(Number));
  for (const pid of SIGNAL_ONLY) expect(empty.has(pid)).toBe(true);
});

test('known reader ids are kept out of the signal-only list', () => {
  // These have a recovered reader with fields even though the dump shows none,
  // so an empty payload would be wrong for them.  Pinned so a future
  // regeneration cannot quietly widen the list.
  const readsFields = [4, 5, 7, 12, 20, 45, 50, 64, 73];
  for (const pid of readsFields) expect(SIGNAL_ONLY).not.toContain(pid);
});

test('every signal-only id has a reader body with no reads in it', async () => {
  // The claim "the client reads nothing" is only justified for a handler whose
  // body we actually recovered.  `inline`/`vtbl+N` mean no body, so those ids
  // must never appear - verified here against the dump rather than trusted.
  const raw = JSON.parse(await Bun.file('../tools/incoming2.json').text()) as
    Record<string, { handler: string }>;
  for (const pid of SIGNAL_ONLY) {
    const h = raw[String(pid)]?.handler ?? '';
    expect(h.startsWith('sub_')).toBe(true);
  }
});

test('no id on the signal-only list has a callee that reads the payload', async () => {
  // The check that would have caught six wrong entries in one shot.  Looking at
  // the handler body alone is not enough: 10/78/81/261/262/283/286 were on this
  // list while a *callee* read the entire payload, and 266's count was read by
  // its caller.  Sending those empty is the id-7 failure mode again.
  //
  // tools/reach_reads.py walks the call graph and only follows a callee that is
  // actually handed the stream, so it does not invent reads from unrelated code.
  const root = new URL('../../', import.meta.url).pathname;
  const raw = JSON.parse(await Bun.file('../tools/incoming2.json').text()) as
    Record<string, { handler: string }>;
  const ids = SIGNAL_ONLY.map((p) => String(p));
  const proc = Bun.spawnSync({
    cmd: ['python3', 'tools/reach_reads.py', ...ids],
    cwd: root, stdout: 'pipe', stderr: 'pipe',
  });
  const out = proc.stdout.toString() + proc.stderr.toString();
  expect(proc.exitCode).toBe(0);
  // Any id whose body is silent but whose callee reads shows up in this report.
  for (const pid of ids) {
    const line = out.split('\n').find((l) => l.startsWith(`${pid} `)) ?? '';
    expect(line).not.toContain('callee does');
    expect(raw[pid]?.handler.startsWith('sub_')).toBe(true);
  }
}, 120_000);

test('id 20 is one chat line plus a flag, and refuses a // command line', () => {
  // The independent walk: the payload must be consumed exactly, with nothing
  // left over, by the reader sequence sub_4D1115 performs.
  const p = chatLineRaw('hello there', 1);
  const r = new Reader(p, true);
  expect(r.str()).toBe('hello there');
  expect(r.u8()).toBe(1);
  expect(r.remaining).toBe(0);

  // sub_44CEC8(Str, "//") && more-bytes-buffered -> the client reads a SECOND
  // str16 that we would not have sent, so the builder must refuse.
  expect(() => chatLineRaw('//who')).toThrow();
});

test('signal() refuses an id whose reader expects fields', () => {
  // This is the id-7 failure mode in one line: an empty payload where the
  // client reads a field leaves it reading past the end.
  expect(() => signal(7)).toThrow();
  expect(() => signal(12)).toThrow();
  expect(signal(15).length).toBe(0);
});

test('market replies never report success 0 as "connected"', () => {
  // The client prints UMCannotConnectToUserMarket when the leading status byte
  // is 0, so a bare ack would tell the player the auction house is down.  A
  // server with no market says "connected, nothing listed": 1 with an empty list.
  const r = marketResult(1);
  const walk = new Reader(r, true);
  expect(walk.u8()).toBe(1);      // ok / connected
  expect(walk.u8()).toBe(0);      // detail
  expect(walk.u16()).toBe(0);     // code
  expect(walk.u8()).toBe(0);      // row count closes the packet
  expect(walk.remaining).toBe(0);

  const sb = new Reader(statusByte(0), true);
  expect(sb.remaining).toBe(1);
  expect(sb.u8()).toBe(0);        // exactly one byte, nothing else
  expect(sb.remaining).toBe(0);
});

test('guild result uses the 3-field shape and never claims success', () => {
  // sub_596A60/sub_596D8D read exactly u8, u32, u8.  Status 0 is rendered by
  // the client as "NotGuildMember", so 0 can never be a success value.
  const p = guildResult(1, 0, 0);
  const r = new Reader(p, true);
  expect(r.u8()).toBe(1);
  expect(r.u32()).toBe(0);
  expect(r.u8()).toBe(0);
  expect(r.remaining).toBe(0);
  expect(p.length).toBe(6);
});
