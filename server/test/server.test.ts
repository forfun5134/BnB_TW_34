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
  parseConnectFrame,
  parseGameFrame,
} from '../src/codec/frame.ts';
import { Writer } from '../src/codec/bytes.ts';

setLevel('error');

type Frame = { opcode: number; payload: Uint8Array };

class Client {
  readonly connect: Frame[] = [];
  readonly game: Frame[] = [];
  private readonly sock: import('node:net').Socket;
  private readonly cs = new FrameSplitter(0, 0, 'connect');
  private readonly gs = new FrameSplitter(0, 0, 'game');

  constructor(sock: import('node:net').Socket) {
    this.sock = sock;
    sock.on('data', (chunk) => {
      for (const f of this.cs.push(new Uint8Array(chunk))) this.connect.push(parseConnectFrame(f, 0));
      for (const f of this.gs.push(new Uint8Array(chunk))) this.game.push(parseGameFrame(f, 0, 0));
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

test('Connect 通道：服务端先发首帧，随后应答登录与服务器表', async () => {
  const cfg = { ...loadConfig(), port: 0, host: '127.0.0.1', dbPath: ':memory:', key36: 0 };
  const store = new Store(':memory:');
  const listener = new Listener(cfg, store, 'connect');
  await listener.start();
  try {
    const c = new Client(await connectTo(listener.port));
    await sleep(150);
    assert.equal(c.connect[0]?.opcode, 0, '服务端应先发 Connect op0');
    assert.equal(c.connect[0].payload.length > 0, true);

    c.sendConnect(0);
    await sleep(200);
    const ops = c.connect.map((f) => f.opcode);
    assert.ok(ops.includes(1), `expect 1 in ${ops}`);
    assert.ok(ops.includes(51), `expect 51 in ${ops}`);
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

    // 登录上报（6 × u32）
    c.sendGame(0, new Writer().u32(1).u32(2).u32(3).u32(4).u32(0xabc).u32(0));
    await sleep(250);
    const ops = c.game.map((f) => f.opcode);
    for (const want of [192, 2, 1, 51]) assert.ok(ops.includes(want), `expect ${want} in ${ops}`);

    // 角色名回显（S2C 192 的最后一个字段是 str）
    const acc = c.game.find((f) => f.opcode === 192)!;
    assert.ok(acc.payload.length > 8);

    // 频道请求
    c.game.length = 0;
    c.sendGame(4, new Writer().u8(1).u16(1));
    await sleep(200);
    assert.ok(c.game.map((f) => f.opcode).includes(11), `expect 11 in ${c.game.map((f) => f.opcode)}`);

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
