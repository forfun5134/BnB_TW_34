// 端到端冒烟测试：用本仓库自己的编解码器伪装成客户端，跑登录 → 大厅 → 聊天 → 心跳 → 回声。

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';

import { loadConfig } from '../src/config.ts';
import { setLevel } from '../src/log.ts';
import { Store } from '../src/db.ts';
import { Listener } from '../src/net/listener.ts';
import {
  FrameSplitter,
  buildConnectFrame,
  buildGameFrame,
  frameLength,
  parseConnectFrame,
  parseGameFrame,
} from '../src/codec/frame.ts';
import { Writer } from '../src/codec/bytes.ts';
import { readSsd, readStringTable, unpackBlob } from '../src/codec/ssd.ts';

setLevel('error');

type Frame = { opcode: number; payload: Uint8Array };

class Client {
  readonly connect: Frame[] = [];
  readonly game: Frame[] = [];
  private readonly sock: import('node:net').Socket;
  private readonly cs = new FrameSplitter(0, 0, 'connect');
  private raw = new Uint8Array(0);
  /** 与客户端一致：收到 opcode 2 之后把入站 degree 切到 3（docs/08 §6） */
  degree: 0 | 3 = 0;
  connectPhase = true;

  constructor(sock: import('node:net').Socket) {
    this.sock = sock;
    sock.on('data', (chunk) => {
      const buf = new Uint8Array(chunk);
      if (this.connectPhase) {
        for (const f of this.cs.push(buf)) this.connect.push(parseConnectFrame(f, 0));
        return;
      }
      const merged = new Uint8Array(this.raw.length + buf.length);
      merged.set(this.raw, 0);
      merged.set(buf, this.raw.length);
      this.raw = merged;
      for (;;) {
        const need = frameLength(this.raw, this.degree);
        if (need === -1 || need === 0 || this.raw.length < need) break;
        const frame = this.raw.subarray(0, need);
        const parsed = parseGameFrame(frame, this.degree, 0);
        this.game.push(parsed);
        this.raw = this.raw.subarray(need);
        if (parsed.opcode === 2) this.degree = 3; // 客户端 sub_626F1D: vtbl[7](3)
      }
    });
  }

  sendConnect(op: number, body = new Uint8Array(0)): void {
    this.sock.write(Buffer.from(buildConnectFrame(op, body, 0)));
  }

  sendGame(op: number, w: Writer): void {
    this.sock.write(Buffer.from(buildGameFrame(op, w.bytes(), { degree: 2, key36: 0 })));
  }

  close(): void {
    this.sock.destroy();
  }
}

function connectTo(port: number): Promise<import('node:net').Socket> {
  return new Promise((resolve, reject) => {
    const s = connect({ host: '127.0.0.1', port }, () => resolve(s));
    s.once('error', reject);
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** 轮询等待条件成立，避免大包（opcode 2 压缩表 ~82 KB）在慢机上超时。 */
async function until(cond: () => boolean, ms = 5000, step = 25): Promise<boolean> {
  const deadline = Date.now() + ms;
  for (;;) {
    if (cond()) return true;
    if (Date.now() > deadline) return false;
    await sleep(step);
  }
}

test('Connect 监听器：收到 C2S 登录上报后下发 192 序列', async () => {
  const cfg = { ...loadConfig(), port: 0, host: '127.0.0.1', dbPath: ':memory:', key36: 0 };
  const store = new Store(':memory:');
  const listener = new Listener(cfg, store, 'connect');
  await listener.start();
  try {
    const c = new Client(await connectTo(listener.port));
    await sleep(100);
    // 客户端在 Connect 阶段发 u8 opcode 0 触发登录
    c.connectPhase = false;
    c.sendConnect(0);
    await sleep(300);
    const ops = c.game.map((f) => f.opcode);
    assert.ok(ops.includes(192), `expect 192 in ${ops}`);
    c.close();
  } finally {
    await listener.stop();
    store.close();
  }
});

test('Game 通道：登录推送 192→2→1→51，频道、聊天、心跳、回声', async () => {
  const cfg = { ...loadConfig(), port: 0, host: '127.0.0.1', dbPath: ':memory:', key36: 0 };
  const store = new Store(':memory:');
  const listener = new Listener(cfg, store, 'game');
  await listener.start();
  try {
    const c = new Client(await connectTo(listener.port));
    await sleep(100);
    c.connectPhase = false; // 忽略服务端首帧（Game 监听器不下发 connect 帧）

    // 登录上报（6 × u32）
    c.sendGame(0, new Writer().u32(1).u32(2).u32(3).u32(4).u32(0xabc).u32(0));
    await sleep(250);
    const ops = c.game.map((f) => f.opcode);
    for (const want of [192, 2]) assert.ok(ops.includes(want), `expect ${want} in ${ops}`);
    // 192/2 是 degree 0；收到 2 之后客户端切到 degree 3，故 1/51 用 degree 3 解析
    const ops3 = c.game.map((f) => f.opcode);
    for (const want of [1, 51]) assert.ok(ops3.includes(want), `expect ${want} in ${ops3}`);
    // 登录成功后必须紧跟 S2C 78（docs/10）：客户端回上行 9/82 的触发器
    assert.ok(ops3.includes(78), `expect 78 in ${ops3}`);

    // 192 的 payload = u8 存在标志 + blob(u32 长度 + 0x18 魔数 ...)
    const acc = c.game.find((f) => f.opcode === 192)!;
    assert.equal(acc.payload[0], 1);
    {
      const blobLen = ((acc.payload[1] << 24) | (acc.payload[2] << 16) | (acc.payload[3] << 8) | acc.payload[4]) >>> 0;
      assert.ok(blobLen > 5);
      assert.equal(acc.payload[5], 0x18, 'blob 魔数');
      assert.equal(acc.payload.length, 1 + 4 + blobLen);
    }

    // 频道请求
    c.game.length = 0;
    c.sendGame(4, new Writer().u8(1).u16(1));
    await sleep(200);
    // 频道表是 **10**（docs/12 自动表校正；旧文档误记为 11）
    assert.ok(c.game.map((f) => f.opcode).includes(10), `expect 10 in ${c.game.map((f) => f.opcode)}`);
    {
      // S2C 11 = 频道表：u8 present(0=用本地 channel2_??.ssd) + blob（docs/11 §1）
      const ch = c.game.find((f) => f.opcode === 10)!;
      assert.equal(ch.payload[0], 0, 'present 应为 0');
      assert.equal(ch.payload[5], 0x18, 'blob 魔数');
      const { payload } = unpackBlob(ch.payload.subarray(1), true);
      assert.equal(payload.length, 2);
    }
    {
      // S2C 12 = u16 BE count + count×u16，无字符串（docs/11 §2）
      const us = c.game.find((f) => f.opcode === 12)!;
      const n = (us.payload[0] << 8) | us.payload[1];
      assert.equal(n, 8);
      assert.equal(us.payload.length, 2 + 2 * n);
    }

    // 聊天
    c.game.length = 0;
    c.sendGame(21, new Writer().u8(0).str('hello'));
    await sleep(200);
    const chat = c.game.find((f) => f.opcode === 250);
    assert.ok(chat, 'expect S2C 250');
    {
      // u8 a, u8 b, u8 c, u16(保留), str 名字, str 内容
      const p = chat!.payload;
      let o = 5;
      const n1 = (p[o] << 8) | p[o + 1];
      o += 2 + n1;
      const n2 = (p[o] << 8) | p[o + 1];
      assert.equal(Buffer.from(p.subarray(o + 2, o + 2 + n2)).toString('latin1'), 'hello');
    }

    // 心跳
    c.game.length = 0;
    c.sendGame(13, new Writer().u32(1).u32(2).u32(3).u32(4));
    await sleep(200);
    assert.ok(c.game.map((f) => f.opcode).includes(78));

    // 回声
    c.game.length = 0;
    c.sendGame(363, new Writer().u32(0x11223344));
    await sleep(200);
    const echo = c.game.find((f) => f.opcode === 363);
    assert.ok(echo);
    const p = echo!.payload;
    assert.equal((((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0), 0x11223344);

    c.close();
  } finally {
    await listener.stop();
    store.close();
  }
});

test('首字节错误 → 连接被服务端关闭', async () => {
  const cfg = { ...loadConfig(), port: 0, host: '127.0.0.1', dbPath: ':memory:', key36: 0 };
  const store = new Store(':memory:');
  const listener = new Listener(cfg, store, 'game');
  await listener.start();
  try {
    const sock = await connectTo(listener.port);
    const closed = new Promise<void>((resolve) => sock.once('close', () => resolve()));
    const bad = buildGameFrame(363, new Writer().u32(1).bytes(), { degree: 2, key36: 0 });
    bad[0] ^= 0xff;
    sock.write(Buffer.from(bad));
    await closed;
  } finally {
    await listener.stop();
    store.close();
  }
});

test('登录 opcode 2 可整表下发（压缩 blob 解出 5335 条字串表）', async () => {
  process.env.BNB_STRING_TABLE = 'full';
  const cfg = { ...loadConfig(), port: 0, host: '127.0.0.1', dbPath: ':memory:', key36: 0 };
  const store = new Store(':memory:');
  const listener = new Listener(cfg, store, 'game');
  await listener.start();
  try {
    const c = new Client(await connectTo(listener.port));
    await sleep(100);
    c.connectPhase = false;
    c.sendGame(0, new Writer().u32(1).u32(2).u32(3).u32(4).u32(0xabc).u32(0));
    const got = await until(() => c.game.some((x) => x.opcode === 2));
    const f = c.game.find((x) => x.opcode === 2);
    assert.ok(got && f, '应收到 opcode 2');
    assert.equal(f!.payload[0], 1);
    // degree 0 的包长字段只有 u16（sub_7219D0 case 0）→ 单包 payload ≤ 65535，
    // 整表压缩后 82 KB 放不下，只能尽量塞满 + 压缩下发。
    // payload = u8 present | u32 BE blobLen | 0x18 | u32 LE (5+compLen) | 0x01 | u32 LE rawLen | zlib
    assert.equal(f!.payload[5], 0x18, 'blob 魔数');
    assert.equal(f!.payload[10], 1, '压缩标志');
    assert.ok(f!.payload.length <= 0xffff, `payload ${f!.payload.length} 应 ≤ 65535`);
    const { payload } = unpackBlob(f!.payload.subarray(1), true);
    const table = readStringTable(payload);
    assert.ok(table.count > 4000, `至少塞进 4000 条，实际 ${table.count}`);
    assert.ok(table.count <= 5335);
    // 前若干条键与本地文件一致
    const local = readStringTable(readSsd('../csysstr.ssd').data);
    assert.equal(table.entries[0].key, local.entries[0].key);
    c.close();
  } finally {
    await listener.stop();
    store.close();
    delete process.env.BNB_STRING_TABLE;
  }
});

test('S2C 186（PTimebombServer）：state 决定是否追加第二个 u32', async () => {
  const { encodeS2C, S2C } = await import('../src/proto/s2c.ts');
  const a = encodeS2C(S2C.Timebomb, { state: 0 });
  assert.equal(a.length, 4);
  assert.equal(new DataView(a.buffer, a.byteOffset).getUint32(0), 0);
  const b = encodeS2C(S2C.Timebomb, { state: 2, extra: 7 });
  assert.equal(b.length, 8);
  const dv = new DataView(b.buffer, b.byteOffset);
  assert.equal(dv.getUint32(0), 2);
  assert.equal(dv.getUint32(4), 7);
  // state 3 同样带尾字段（reader: (state-2) <= 1）
  assert.equal(encodeS2C(S2C.Timebomb, { state: 3, extra: 1 }).length, 8);
  // state 4 不带
  assert.equal(encodeS2C(S2C.Timebomb, { state: 4 }).length, 4);
});
