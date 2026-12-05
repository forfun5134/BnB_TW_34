// ssi1 容器（*.ssd）读写。对应 CA.exe：
//   读 sub_7238D0 / sub_724640（CISmartStream::SetBuffer，魔数 0x18）
//   写 sub_7239D0
// 文件布局： "ssi1" + adler32(4,LE) + compLen(4,LE) + 0x0001(2,LE) + rawLen(4,LE) + zlib + 0x0000(2)
// 校验范围：magic 之后的全部字节（含尾部填充），用 adler0（初值 a=b=0）。
// 详见 docs/02-加密原语.md §5

import { readFileSync } from 'node:fs';
import { deflateSync, inflateSync } from 'node:zlib';

import { adler0 } from './crypto.ts';

export const SSI_MAGIC = 'ssi1';
export const BLOB_MAGIC = 0x18;

export type Ssd = {
  magic: string;
  checksum: number;
  compLen: number;
  version: number;
  rawLen: number;
  /** 校验对象：从偏移 8 到文件末尾的全部字节 */
  body: Uint8Array;
  /** 解压后的负载 */
  data: Uint8Array;
};

function u32le(b: Uint8Array, o: number): number {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

function u16le(b: Uint8Array, o: number): number {
  return b[o] | (b[o + 1] << 8);
}

export function readSsd(path: string): Ssd {
  const file = new Uint8Array(readFileSync(path));
  const magic = Buffer.from(file.subarray(0, 4)).toString('latin1');
  if (magic !== SSI_MAGIC) throw new Error(`bad ssd magic: ${magic}`);
  const checksum = u32le(file, 4);
  const compLen = u32le(file, 8);
  const version = u16le(file, 12);
  const rawLen = u32le(file, 14);
  const body = file.subarray(8); // 校验范围 = 从长度字段起（含尾部填充），不含 magic 与校验本身
  if (adler0(body) !== checksum) throw new Error('ssd checksum mismatch');
  const stream = file.subarray(18, 18 + compLen);
  const data = new Uint8Array(inflateSync(stream));
  if (data.length !== rawLen) throw new Error(`ssd rawLen mismatch: ${data.length} != ${rawLen}`);
  return { magic, checksum, compLen, version, rawLen, body, data };
}

/** 写出 ssi1 容器（zlib level 9，与原版一致） */
export function writeSsd(data: Uint8Array): Uint8Array {
  const compressed = new Uint8Array(deflateSync(data, { level: 9 }));
  const out = new Uint8Array(18 + compressed.length + 2);
  out.set(Buffer.from(SSI_MAGIC, 'latin1'), 0);
  out[8] = compressed.length & 0xff;
  out[9] = (compressed.length >>> 8) & 0xff;
  out[10] = (compressed.length >>> 16) & 0xff;
  out[11] = (compressed.length >>> 24) & 0xff;
  out[12] = 0x01; // version 0x0001（实测所有官方文件均为 1）
  out[13] = 0x00;
  out[14] = data.length & 0xff;
  out[15] = (data.length >>> 8) & 0xff;
  out[16] = (data.length >>> 16) & 0xff;
  out[17] = (data.length >>> 24) & 0xff;
  out.set(compressed, 18);
  const body = out.subarray(8); // 与读取一致：从偏移 8 起
  const sum = adler0(body);
  out[4] = sum & 0xff;
  out[5] = (sum >>> 8) & 0xff;
  out[6] = (sum >>> 16) & 0xff;
  out[7] = (sum >>> 24) & 0xff;
  return out;
}

// ---------------------------------------------------------------------------
// 服务器列表（multisvr.ssd）
// ---------------------------------------------------------------------------

export type ServerEntry = { port: number; ip: string; flag: number };

/**
 * 解压后布局：u8 count，然后 count × 7 字节 { u16 LE port, IPv4 4 字节, u8 flag }
 * 实测：flags 0xFE 组端口 18430..20222（步长 256），flags 0x08 组 18184..19976。
 */
export function readServerList(data: Uint8Array): ServerEntry[] {
  const count = data[0];
  const out: ServerEntry[] = [];
  for (let i = 0; i < count; i++) {
    const o = 1 + i * 7;
    const port = u16le(data, o);
    const ip = `${data[o + 2]}.${data[o + 3]}.${data[o + 4]}.${data[o + 5]}`;
    out.push({ port, ip, flag: data[o + 6] });
  }
  return out;
}

export function writeServerList(entries: ServerEntry[]): Uint8Array {
  const out = new Uint8Array(1 + entries.length * 7);
  out[0] = entries.length;
  entries.forEach((e, i) => {
    const o = 1 + i * 7;
    out[o] = e.port & 0xff;
    out[o + 1] = (e.port >>> 8) & 0xff;
    const parts = e.ip.split('.').map(Number);
    out[o + 2] = parts[0] & 0xff;
    out[o + 3] = parts[1] & 0xff;
    out[o + 4] = parts[2] & 0xff;
    out[o + 5] = parts[3] & 0xff;
    out[o + 6] = e.flag & 0xff;
  });
  return out;
}

/** 生成一份指向本机的 multisvr.ssd（8 个"频道"，与原版结构一致） */
export function buildLocalServerListSsd(host: string, basePort: number): Uint8Array {
  const entries: ServerEntry[] = [];
  for (let i = 0; i < 8; i++) entries.push({ port: basePort + i * 256, ip: host, flag: 0xfe });
  for (let i = 0; i < 8; i++) entries.push({ port: basePort - 246 + i * 256, ip: host, flag: 0x08 });
  return writeSsd(writeServerList(entries));
}

// ---------------------------------------------------------------------------
// CISmartStream blob（网络内嵌二进制块）
// ---------------------------------------------------------------------------

/** 打包 blob： [0x18][u32 len][flag][payload]；flag=0 原始，flag=1 压缩 */
export function packBlob(payload: Uint8Array, compress = false): Uint8Array {
  if (!compress) {
    const out = new Uint8Array(6 + payload.length);
    out[0] = BLOB_MAGIC;
    out[1] = (payload.length + 1) & 0xff;
    out[2] = ((payload.length + 1) >>> 8) & 0xff;
    out[3] = ((payload.length + 1) >>> 16) & 0xff;
    out[4] = ((payload.length + 1) >>> 24) & 0xff;
    out[5] = 0;
    out.set(payload, 6);
    return out;
  }
  const comp = new Uint8Array(deflateSync(payload, { level: 9 }));
  const out = new Uint8Array(10 + comp.length);
  out[0] = BLOB_MAGIC;
  out[1] = (comp.length + 5) & 0xff;
  out[2] = ((comp.length + 5) >>> 8) & 0xff;
  out[3] = ((comp.length + 5) >>> 16) & 0xff;
  out[4] = ((comp.length + 5) >>> 24) & 0xff;
  out[5] = 1;
  out[6] = payload.length & 0xff;
  out[7] = (payload.length >>> 8) & 0xff;
  out[8] = (payload.length >>> 16) & 0xff;
  out[9] = (payload.length >>> 24) & 0xff;
  out.set(comp, 10);
  return out;
}

/** 解开 blob（对应 sub_724640 / sub_7238D0） */
export function unpackBlob(blob: Uint8Array): Uint8Array {
  if (blob[0] !== BLOB_MAGIC) throw new Error('blob: wrong magic number');
  const len = u32le(blob, 1);
  if (blob.length < 5 + len) throw new Error('blob: truncated');
  const flag = blob[5];
  if (flag === 0) return blob.subarray(6, 5 + len);
  if (flag !== 1) throw new Error(`blob: unknown flag ${flag}`);
  const rawLen = u32le(blob, 6);
  const out = new Uint8Array(inflateSync(blob.subarray(10, 5 + len)));
  if (out.length !== rawLen) throw new Error('blob: rawLen mismatch');
  return out;
}

