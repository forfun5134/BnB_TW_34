import { afterAll, beforeAll, expect, test } from 'bun:test';
import { buildPacket, parsePacket, DEGREE, type Parsed } from '../src/protocol/wire.ts';
import { Writer, Reader } from '../src/protocol/table.ts';
import type { Subprocess } from 'bun';

const PORT = 7801;
let proc: Subprocess;
let log = '';

beforeAll(async () => {
  proc = Bun.spawn([process.execPath, 'run', 'src/main.ts'], {
    cwd: new URL('..', import.meta.url).pathname,
    env: { ...process.env, BNB_PORT: String(PORT), BNB_DB: '', BNB_TRACE: '1' },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const dec = new TextDecoder();
  const pump = async (stream: ReadableStream<Uint8Array>) => {
    const reader = stream.getReader();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      log += dec.decode(value);
    }
  };
  void pump(proc.stdout as ReadableStream<Uint8Array>);
  void pump(proc.stderr as ReadableStream<Uint8Array>);
  const deadline = Date.now() + 8000;
  while (!log.includes('listening')) {
    if (Date.now() > deadline) throw new Error('server did not start: ' + log);
    await new Promise((r) => setTimeout(r, 25));
  }
});

afterAll(() => {
  proc?.kill();
});

/** Minimal retail-client stand-in: own key state, reads id/payload pairs. */
class TestClient {
  private sock!: import('bun').Socket<Record<string, never>>;
  private sendKeyState = 40;
  private recvKeyState = 40;
  private keyIdx = 0;
  readonly packets: Parsed[] = [];
  private waiters: (() => void)[] = [];

  async connect() {
    let resolveReady!: () => void;
    const ready = new Promise<void>((r) => (resolveReady = r));
    this.sock = await Bun.connect({
      hostname: '127.0.0.1',
      port: PORT,
      socket: {
        data: (_s, chunk) => {
          this.buf = concat(this.buf, new Uint8Array(chunk));
          for (;;) {
            if (this.buf.length < 5) break;
            let pkt: Parsed | null;
            try {
              pkt = parsePacket(this.buf, DEGREE.CRC8, this.recvKeyState);
            } catch {
              break;
            }
            if (!pkt) break;
            if (!this.handshakeDone) {
              this.keyIdx = ((this.buf[0] ^ (102 + this.recvKeyState)) - 231) & 0xff;
              this.handshakeDone = true;
            }
            this.recvKeyState = (this.recvKeyState + 3) & 0xff;
            this.packets.push(pkt);
            this.buf = this.buf.subarray(pkt.consumed);
            this.waiters.splice(0).forEach((w) => w());
          }
        },
        open: () => resolveReady(),
        close: () => {},
        error: () => {},
      },
    });
    await ready;
  }

  private buf: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
  private handshakeDone = false;

  send(pid: number, payload: Uint8Array<ArrayBufferLike> = new Uint8Array(0)) {
    const b0 = ((this.keyIdx + 231) ^ (192 + this.sendKeyState)) & 0xff;
    const wire = buildPacket(pid, payload, { degree: DEGREE.CRC8, keystate: this.sendKeyState, headerByte: b0 });
    this.sendKeyState = (this.sendKeyState + 3) & 0xff;
    this.sock.write(wire);
  }

  async waitFor(pid: number, timeoutMs = 3000): Promise<Parsed> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const hit = this.packets.find((p) => p.pid === pid);
      if (hit) return hit;
      if (Date.now() > deadline) throw new Error(`timeout waiting for id ${pid}; got ${this.packets.map((p) => p.pid)}`);
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, 50);
        this.waiters.push(() => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }

  close() {
    this.sock.end();
  }
}

function concat(a: Uint8Array<ArrayBufferLike>, b: Uint8Array<ArrayBufferLike>): Uint8Array<ArrayBufferLike> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

test('client can connect, log in and receive user info', async () => {
  const c = new TestClient();
  await c.connect();

  // id 4: u8 mode, str16 account, str16 password, then trailing zeroed fields
  const password = 'credential-leak-regression-sentinel';
  const payload = new Writer(true).u8(0).str('alice').str(password).finish();
  c.send(4, payload);

  const login = await c.waitFor(4);
  expect(new Reader(login.payload, true).u8()).toBe(0); // status ok
  // A real socket login must still succeed, while the observation view never
  // exposes credentials to either trace or the HTTP event endpoint.
  const eventsText = await fetch(`http://127.0.0.1:${PORT + 1}/api/events?n=500`).then((r) => r.text());
  expect(eventsText).not.toContain(password);
  expect(eventsText).toContain('[REDACTED]');
  for (const n of ['0', '-1']) {
    const empty = await fetch(`http://127.0.0.1:${PORT + 1}/api/events?n=${n}`).then((r) => r.json()) as { events: unknown[] };
    expect(empty.events).toEqual([]);
  }
  expect(log).not.toContain(password);


  // id 39 must be a smart stream (0x18 magic), otherwise the retail client
  // throws "[CISmartStream::SetBuffer] wrong magic number"
  const note = await c.waitFor(39);
  const nr = new Reader(note.payload, true);
  const body = nr.bytes(nr.u32());
  expect(body[0]).toBe(0x18);

  const userInfo = await c.waitFor(73);
  expect(new Reader(userInfo.payload, true).u32()).toBe(0); // PUserInfoResult count = 0

  // chat round-trip: id 20 in, id 30 out (u16 count + str16 lines)
  c.send(20, new Writer(true).str('hello').str('').finish());
  const chat = await c.waitFor(30);
  const cr = new Reader(chat.payload, true);
  expect(cr.u16()).toBe(1);
  expect(cr.str()).toContain('hello');

  // keepalive answers with the same id
  c.send(64);
  await c.waitFor(64);

  c.close();
});

test('wrong password is rejected without closing the connection', async () => {
  const c = new TestClient();
  await c.connect();
  // create the account first with a good login
  c.send(4, new Writer(true).u8(0).str('bob').str('right').finish());
  expect(new Reader((await c.waitFor(4)).payload, true).u8()).toBe(0);

  const c2 = new TestClient();
  await c2.connect();
  c2.send(4, new Writer(true).u8(0).str('bob').str('wrong').finish());
  const res = await c2.waitFor(4);
  expect(new Reader(res.payload, true).u8()).toBe(3); // LOGIN_STATUS.UNKNOWN
  c.close();
  c2.close();
});

test('login success carries the character list in id 4', async () => {
  const c = new TestClient();
  await c.connect();
  // create the account (auto-create) then a character through the store
  c.send(4, new Writer(true).u8(0).str('carol').str('pw').finish());
  await c.waitFor(4);

  // second login on a fresh connection: the account already exists
  const c2 = new TestClient();
  await c2.connect();
  c2.send(4, new Writer(true).u8(0).str('carol').str('pw').finish());
  const res = await c2.waitFor(4);
  const r = new Reader(res.payload, true);
  expect(r.u8()).toBe(0);        // status ok
  expect(r.u8()).toBe(0);        // flag
  expect(r.u16()).toBe(0);       // server index
  expect(r.str()).toBe('carol'); // account name
  expect(r.u8()).toBe(0);        // character count
  c.close();
  c2.close();
});

test('account check and registration ids answer with the right shapes', async () => {
  const c = new TestClient();
  await c.connect();

  // 43 carries (u8, u8); we always answer ErrAlreadyId so the client stops at
  // "account exists" rather than entering a registration flow.
  c.send(43, new Writer(true).u8(0).u8(0).finish());
  const chk = await c.waitFor(43);
  const cr = new Reader(chk.payload, true);
  expect(cr.u8()).toBe(1);      // ErrAlreadyId
  expect(cr.remaining).toBe(0); // status 1 carries no extra flag

  // 44 registers: echo the status back as a single byte.
  c.send(44, new Writer(true).u8(2).finish());
  const reg = await c.waitFor(44);
  expect(new Reader(reg.payload, true).u8()).toBe(2);

  // The session must still work afterwards.
  c.send(64);
  await c.waitFor(64);
  c.close();
});

test('market and guild ids answer over a real socket', async () => {
  // These four were verified from the client's own strings (UMSuccess… /
  // UMCannotConnectToUserMarket / NoSearchResult), so they are worth checking
  // through the actual wire rather than in a registry stub: the payload has to
  // survive framing and masking and still be read the way sub_596A60 does.
  const c = new TestClient();
  await c.connect();

  // 284 register item -> 328 market result
  c.send(284, new Writer(true).u32(1).finish());
  const r328 = await c.waitFor(328);
  const m = new Reader(r328.payload, true);
  expect(m.u8()).toBe(1);      // connected/ok - 0 prints "Cannot connect"
  expect(m.u8()).toBe(0);
  expect(m.u16()).toBe(0);
  expect(m.u8()).toBe(0);      // empty list closes the packet
  expect(m.remaining).toBe(0);

  // 280 open market -> 98 one status byte
  c.send(280);
  const r98 = await c.waitFor(98);
  expect(r98.payload.length).toBe(1);

  // 353 guild query -> 353 result, u8 status 1 (explicit failure, never 0)
  c.send(353, new Writer(true).str('G').str('P').finish());
  const g = await c.waitFor(353);
  const gr = new Reader(g.payload, true);
  expect(gr.u8()).toBe(1);
  expect(gr.u32()).toBe(0);
  expect(gr.u8()).toBe(0);
  expect(gr.remaining).toBe(0);

  // The session must still be usable.
  c.send(64);
  await c.waitFor(64);
  c.close();
});

test('a known id with no handler is recorded, not answered', async () => {
  const c = new TestClient();
  await c.connect();
  c.send(4, new Writer(true).u8(0).str('dave').str('pw').finish());
  await c.waitFor(4);

  // id 50 (server selection) is a real server->client id with no server-side
  // handler yet.  The session must log it rather than echo something back:
  // an unsolicited reply here would look like a server-list update.
  const before = c.packets.length;
  c.send(50, new Writer(true).u32(0).u32(3).finish());
  await new Promise((r) => setTimeout(r, 250));
  const after = c.packets.slice(before).map((p) => p.pid);
  expect(after).not.toContain(50);

  // And the session is still healthy.
  c.send(64);
  await c.waitFor(64);
  c.close();
});

test('an unhandled client id shows up in the session stats', async () => {
  const c = new TestClient();
  await c.connect();
  c.send(4, new Writer(true).u8(0).str('frank').str('pw').finish());
  await c.waitFor(4);

  // 12 is a genuine bidirectional id with a recovered empty client sender;
  // lacking a handler must not be mislabelled as wrong-direction traffic.
  c.send(12);
  // 50 is receive-only in the recovered tables: retain the direction warning.
  c.send(50, new Writer(true).u32(0).u32(1).finish());
  await new Promise((r) => setTimeout(r, 250));

  const stats = await fetch(`http://127.0.0.1:${PORT + 1}/api/stats`).then((r) => r.json()) as {
    unhandled: number[];
    unrouted: Record<string, number[]>;
  };
  expect(stats.unhandled).toContain(50);
  expect(stats.unhandled).toContain(12);
  expect(stats.unrouted['no-handler']).toContain(12);
  expect(stats.unrouted['server-client-id'] ?? []).not.toContain(12);
  // id 50 is in the RECEIVE table, so the reason is the specific one: the
  // client sent an id the table says the server should be sending.
  expect(stats.unrouted['server-client-id']).toContain(50);
  c.close();
});

test('an id outside both tables is reported as a plain missing handler', async () => {
  const c = new TestClient();
  await c.connect();
  c.send(4, new Writer(true).u8(0).str('gary').str('pw').finish());
  await c.waitFor(4);

  // 2000 is in neither table.
  c.send(2000, new Uint8Array(0));
  await new Promise((r) => setTimeout(r, 250));

  const stats = await fetch(`http://127.0.0.1:${PORT + 1}/api/stats`).then((r) => r.json()) as {
    unrouted: Record<string, number[]>;
  };
  expect(stats.unrouted['no-handler']).toContain(2000);
  expect(stats.unrouted['server-client-id'] ?? []).not.toContain(2000);
  c.close();
});

test('id 7 success reply carries the str16 that case 14 reads', async () => {
  const c = new TestClient();
  await c.connect();
  c.send(7, new Uint8Array(0));
  const res = await c.waitFor(7);
  const r = new Reader(res.payload, true);
  expect(r.u8()).toBe(14);
  expect(r.str()).toBe('');
  expect(r.remaining).toBe(0);
  c.close();
});

test('pushGaps is based on what was actually sent, not on handlers', async () => {
  // ids 12 and 39 are sent without ever having a handler.  A handler-based
  // list used to report them as gaps, which is wrong in a way that would send
  // someone chasing a non-problem.
  const c = new TestClient();
  await c.connect();
  c.send(4, new Writer(true).u8(0).str('kai').str('pw').finish());
  await c.waitFor(4);
  await c.waitFor(39);   // login sends a notice

  const stats = await fetch(`http://127.0.0.1:${PORT + 1}/api/stats`).then((r) => r.json()) as {
    pushGaps: number[];
  };
  expect(stats.pushGaps).not.toContain(39);
  expect(stats.pushGaps).toContain(10);   // never sent by us
  c.close();
});
