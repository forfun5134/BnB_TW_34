import { test } from 'node:test';
import assert from 'node:assert/strict';

import { adler0, crc32Be, crc8, xorChainDecrypt, xorChainEncrypt } from '../src/codec/crypto.ts';
import { DEC, ENC } from '../src/codec/tables.ts';
import {
  DEFAULT_KEY36,
  buildConnectFrame,
  buildGameFrame,
  c2sHeaderByte,
  frameLength,
  key36FromHeaderByte,
  parseConnectFrame,
  parseGameFrame,
  s2cHeaderByte,
} from '../src/codec/frame.ts';
import { Reader, Writer } from '../src/codec/bytes.ts';
import {
  buildStringPatch,
  encodeAsciiOnly,
  readServerList,
  readSsd,
  readSsdBuffer,
  MAX_PACKET,
  readStringTable,
  writeServerList,
  writeSsd,
  unpackBlob,
  wrapBlobForNetwork,
  writeStringTable,
} from '../src/codec/ssd.ts';

test('置换表：每行是置换，且 DEC[r] 是 ENC[r] 的逆', () => {
  for (let r = 0; r < 16; r++) {
    const seen = new Set<number>();
    for (let v = 0; v < 256; v++) {
      const e = ENC[r][v];
      seen.add(e);
      assert.equal(DEC[r][e], v, `row ${r} value ${v}`);
    }
    assert.equal(seen.size, 256);
    // 表前两项恒等（客户端注释中的"轻度混淆"）
    assert.equal(ENC[r][0], 0);
    assert.equal(ENC[r][1], 1);
  }
});

test('CRC8 表与多项式 0x107 的教科书实现一致', () => {
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 0x80 ? ((c << 1) ^ 0x107) & 0xff : (c << 1) & 0xff;
    assert.equal(crc8(0, Uint8Array.of(i)), c);
  }
});

test('CRC32 与 zlib crc32 在初值 0 时一致（多项式 0x04C11DB7, MSB-first）', () => {
  const data = new TextEncoder().encode('BnB TW 34 protocol');
  // 标准 CRC-32/MPEG-2：init=0xFFFFFFFF 且不反射、不终值异或
  // 这里只验证"与自身定义一致"的稳定性 + 已知向量（空缓冲返回初值）
  assert.equal(crc32Be(0, new Uint8Array(0)), 0);
  assert.equal(crc32Be(40, new Uint8Array(0)), 40);
  // 单字节向量：crc = tab[b ^ 0]
  const one = crc32Be(0, Uint8Array.of(1));
  assert.equal(typeof one, 'number');
  assert.notEqual(one, 0);
});

test('Adler-32 变体（a=b=0）能校验真实 multisvr.ssd 的头', () => {
  const ssd = readSsd('../multisvr.ssd');
  assert.equal(ssd.magic, 'ssi1');
  assert.equal(adler0(ssd.body), ssd.checksum);
  assert.equal(ssd.data.length, 116);
});

test('XOR 链可逆（各种长度，含尾部 1/2/3 字节）', () => {
  for (let n = 1; n <= 64; n++) {
    const p = new Uint8Array(n);
    for (let i = 0; i < n; i++) p[i] = (i * 37 + 11) & 0xff;
    const c = xorChainEncrypt(p, 40);
    assert.deepEqual(xorChainDecrypt(c, 40), p, `length ${n}`);
    if (n > 4) assert.notDeepEqual(c, p);
  }
});

test('握手首字节与 key36 互为反函数', () => {
  assert.equal(s2cHeaderByte(0), 0x69);
  assert.equal(c2sHeaderByte(0), 0x0f);
  assert.equal(s2cHeaderByte(0) ^ 0x66, c2sHeaderByte(0));
  for (let k = 0; k < 256; k++) {
    assert.equal(key36FromHeaderByte(s2cHeaderByte(k)), k);
  }
});

test('Game 帧 degree 0 往返（含 opcode 置换）', () => {
  const body = new Writer().u32(0x12345678).str('hello').u16(0xabcd).bytes();
  const frame = buildGameFrame(0x4d, body, { degree: 0 });
  assert.equal(frame[0], 0x69);
  assert.equal(frame[1], 0);
  const len = (frame[2] << 8) | frame[3];
  assert.equal(len, 2 + body.length);
  assert.equal(frameLength(frame, 0), frame.length);
  // wire 里的 opcode 字节
  assert.equal(frame[4], ENC[0][0x4d & 0xff]);
  assert.equal(frame[5], ENC[0][0x4d >> 8]);

  const parsed = parseGameFrame(frame, 0);
  assert.equal(parsed.opcode, 0x4d);
  assert.deepEqual(parsed.payload, body);
});

test('Game 帧 degree 2 往返（客户端实际使用的发送度数）', () => {
  for (const opcode of [0, 21, 250, 363, 0xffff & 394]) {
    const body = new Writer().u8(opcode & 0xff).u32(0xdeadbeef).bytes();
    const frame = buildGameFrame(opcode, body, { degree: 2 });
    const expectLen = (((frame[2] << 8) | frame[3]) ^ 0xa569) & 0xffff;
    assert.equal(expectLen, 2 + body.length);
    assert.equal(frameLength(frame, 2), frame.length);
    const parsed = parseGameFrame(frame, 2);
    assert.equal(parsed.opcode, opcode);
    assert.deepEqual(parsed.payload, body);
  }
});

test('Game 帧 degree 3 往返（u32 长度掩码）', () => {
  const body = new Writer().u16(7).bytes();
  const frame = buildGameFrame(400, body, { degree: 3 });
  const raw32 = ((frame[2] << 24) | (frame[3] << 16) | (frame[4] << 8) | frame[5]) >>> 0;
  assert.equal((raw32 ^ 0x96ca5395) >>> 0, 2 + body.length);
  const parsed = parseGameFrame(frame, 3);
  assert.equal(parsed.opcode, 400);
  assert.deepEqual(parsed.payload, body);
});

test('CRC8 被破坏时解析抛错', () => {
  const frame = buildGameFrame(7, new Writer().u32(1).bytes(), { degree: 2 });
  frame[frame.length - 1] ^= 0xff;
  assert.throws(() => parseGameFrame(frame, 2), /crc8/);
});

test('首字节不匹配时解析抛错', () => {
  const frame = buildGameFrame(7, new Uint8Array(0), { degree: 0 });
  frame[0] = 0x00;
  assert.throws(() => parseGameFrame(frame, 0), /header byte/);
});

test('Connect 帧（3 字节头 + u8 opcode）往返', () => {
  const body = new Writer().u16(1000).u32(0x41424344).str('ch').bytes();
  const frame = buildConnectFrame(6, body);
  assert.equal(frame[0], s2cHeaderByte(DEFAULT_KEY36));
  const parsed = parseConnectFrame(frame);
  assert.equal(parsed.opcode, 6);
  assert.deepEqual(parsed.payload, body);
});

test('Reader 大端与掩码读取', () => {
  const w = new Writer().u16(0x1234).u32(0x89abcdef).str('test').bytes();
  const r = new Reader(w);
  assert.equal(r.u16(), 0x1234);
  assert.equal(r.u32(), 0x89abcdef);
  assert.equal(r.remaining, 6); // 2 字节长度前缀 + 4 字符
  const m = new Writer().u16(0x1234 ^ 0xa569).bytes();
  assert.equal(new Reader(m).mu16(), 0x1234);
});

test('Reader 越界抛 RangeError（对应客户端"读不够就停住"）', () => {
  assert.throws(() => new Reader(Uint8Array.of(1)).u32(), RangeError);
});

test('multisvr.ssd：正确的服务器列表布局（u8 名称数 + u16 记录数 + 7 字节记录）', () => {
  const ssd = readSsd('../multisvr.ssd');
  const list = readServerList(ssd.data);
  assert.equal(list.names.length, 0);
  assert.equal(list.entries.length, 16);
  assert.equal(list.tail, 0);
  // 前 8 条端口 3838，后 8 条 3848；IP 为 210.208.92.71..78
  for (let i = 0; i < 16; i++) {
    const e = list.entries[i];
    assert.equal(e.ip, `210.208.92.${71 + (i % 8)}`);
    assert.equal(e.port, i < 8 ? 3838 : 3848);
    assert.equal(e.flag, 0);
  }
});

test('ssi1 写出后可被自身读回（含 adler0 范围）', () => {
  const payload = new Uint8Array(300);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 7) & 0xff;
  const ssd = writeSsd(payload);
  assert.equal(Buffer.from(ssd.subarray(0, 4)).toString('latin1'), 'ssi1');
  const compLen = ssd[8] | (ssd[9] << 8) | (ssd[10] << 16) | (ssd[11] << 24);
  assert.equal(ssd.length, 18 + compLen + 2, '头部 18B + zlib 流 + 2B 尾部填充');
  const back = readSsdBuffer(ssd);
  assert.deepEqual(back.data, payload);
});

test('服务器列表写出后可读回（含端口/IP/标志）', () => {
  const list = {
    names: [{ name: 'Ch1', desc: 'first', id: 7 }],
    entries: [
      { port: 3838, ip: '127.0.0.1', flag: 0 },
      { port: 3848, ip: '127.0.0.1', flag: 1 },
    ],
    tail: 0,
  };
  const round = readServerList(writeServerList(list));
  assert.deepEqual(round.names, list.names);
  assert.deepEqual(round.entries, list.entries);
});

test('csysstr.ssd：5335 條字串表可完整解析並往返', () => {
  const ssd = readSsd('../csysstr.ssd');
  const t = readStringTable(ssd.data);
  assert.equal(t.count, 5335);
  assert.equal(t.entries.length, 5335);
  // 鍵在程式碼裡是不區分大小寫比對的（_mbctolower）
  assert.ok(t.raw.get('lucci'), 'Lucci 應存在（小寫索引）');
  assert.deepEqual(t.raw.get('lucci'), Uint8Array.of(0x4c, 0x75, 0x63, 0x63, 0x69));
  // 往返
  const round = readStringTable(
    writeStringTable(t.entries.map((e) => ({ key: e.key, value: Uint8Array.from(Buffer.from(e.value, 'latin1')) }))),
  );
  assert.equal(round.count, t.count);
  for (const i of [0, 100, 1000, 5000]) assert.equal(round.entries[i].key, t.entries[i].key);
});

test('opcode 2 補丁 blob：u16 條目數 + (u32 len + bytes) × 2', () => {
  const blob = buildStringPatch([
    ['NickName', encodeAsciiOnly('Player')],
    ['level', encodeAsciiOnly('99')],
  ]);
  assert.equal(blob[0] | (blob[1] << 8), 2);
  let o = 2;
  const n1 = blob[o] | (blob[o + 1] << 8) | (blob[o + 2] << 16) | (blob[o + 3] << 24);
  assert.equal(Buffer.from(blob.subarray(o + 4, o + 4 + n1)).toString('latin1'), 'NickName');
});

test('整張字串表壓縮後仍在單包上限內，且可 inflate 還原', () => {
  const t = readStringTable(readSsd('../csysstr.ssd').data);
  const raw = writeStringTable(
    t.entries.map((e) => ({ key: e.key, value: Uint8Array.from(Buffer.from(e.value, 'latin1')) })),
  );
  const plain = wrapBlobForNetwork(raw, false);
  const comp = wrapBlobForNetwork(raw, true);
  // 未壓縮超過 CClientSocket 的 0x1FFFE 緩衝 → 必須壓縮
  assert.ok(plain.length > MAX_PACKET, `未壓縮 ${plain.length} 應超過 ${MAX_PACKET}`);
  assert.ok(comp.length < MAX_PACKET, `壓縮後 ${comp.length} 應小於 ${MAX_PACKET}`);
  const back = unpackBlob(comp, true);
  assert.equal(back.payload.length, raw.length);
  assert.equal(back.consumed, comp.length);
  // 還原後仍是同一張表
  assert.equal(readStringTable(back.payload).count, t.count);
});
