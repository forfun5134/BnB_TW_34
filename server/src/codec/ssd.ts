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
  return readSsdBuffer(new Uint8Array(readFileSync(path)));
}

export function readSsdBuffer(file: Uint8Array): Ssd {
  file = new Uint8Array(file);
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
export type ServerList = { names: { name: string; desc: string; id: number }[]; entries: ServerEntry[]; tail: number };

/**
 * 解压后布局（对应 sub_6606F1 的读取顺序）：
 *   u8   nameCount            → nameCount × { str 名称, str 描述, u32 id }
 *   u16  LE recCount          → recCount × { IPv4 4 字节, u16 LE 端口, u8 标志 }
 *   u8   tail                 （写入 CMultiServer+11）
 *
 * 实测 multisvr.ssd（116 字节）：nameCount=0，recCount=16，端口 **3838**（8 条）/ **3848**（8 条），
 * IP 210.208.92.71–78，标志全 0，tail=0。3838 与 CMultiServer 构造里的默认端口 `*(this+100)=3838` 一致。
 */
export function readServerList(data: Uint8Array): ServerList {
  let o = 0;
  const nameCount = data[o++];
  const names: { name: string; desc: string; id: number }[] = [];
  for (let i = 0; i < nameCount; i++) {
    const n1 = u16le(data, o);
    o += 2;
    const name = Buffer.from(data.subarray(o, o + n1)).toString('latin1');
    o += n1;
    const n2 = u16le(data, o);
    o += 2;
    const desc = Buffer.from(data.subarray(o, o + n2)).toString('latin1');
    o += n2;
    const id = u32le(data, o);
    o += 4;
    names.push({ name, desc, id });
  }
  const recCount = u16le(data, o);
  o += 2;
  const entries: ServerEntry[] = [];
  for (let i = 0; i < recCount; i++) {
    const ip = `${data[o]}.${data[o + 1]}.${data[o + 2]}.${data[o + 3]}`;
    const port = u16le(data, o + 4);
    const flag = data[o + 6];
    entries.push({ port, ip, flag });
    o += 7;
  }
  const tail = o < data.length ? data[o] : 0;
  return { names, entries, tail };
}

export function writeServerList(list: ServerList): Uint8Array {
  const parts: number[] = [];
  parts.push(list.names.length & 0xff);
  for (const n of list.names) {
    const nb = Buffer.from(n.name, 'latin1');
    parts.push(nb.length & 0xff, (nb.length >>> 8) & 0xff, ...nb); // 长度是小端（sub_724A50 = memcpy 原生序）
    const db = Buffer.from(n.desc, 'latin1');
    parts.push(db.length & 0xff, (db.length >>> 8) & 0xff, ...db);
    parts.push(n.id & 0xff, (n.id >>> 8) & 0xff, (n.id >>> 16) & 0xff, (n.id >>> 24) & 0xff);
  }
  parts.push(list.entries.length & 0xff, (list.entries.length >>> 8) & 0xff); // u16 LE
  for (const e of list.entries) {
    const p = e.ip.split('.').map(Number);
    parts.push(p[0] & 0xff, p[1] & 0xff, p[2] & 0xff, p[3] & 0xff, e.port & 0xff, (e.port >>> 8) & 0xff, e.flag & 0xff);
  }
  parts.push(list.tail & 0xff);
  return Uint8Array.from(parts);
}

/** 生成一份指向本机的 multisvr.ssd：两组各 8 个"频道"，与原版结构一致（端口 +10） */
export function buildLocalServerListSsd(host: string, basePort: number): Uint8Array {
  const entries: ServerEntry[] = [];
  for (let i = 0; i < 8; i++) entries.push({ port: basePort, ip: host, flag: 0 });
  for (let i = 0; i < 8; i++) entries.push({ port: basePort + 10, ip: host, flag: 0 });
  return writeSsd(writeServerList({ names: [], entries, tail: 0 }));
}

// ---------------------------------------------------------------------------
// CISmartStream blob（网络内嵌二进制块）
// ---------------------------------------------------------------------------

/** 打包 blob： [0x18][u32 len][flag][payload]；flag=0 原始，flag=1 压缩 */
export function packBlob(payload: Uint8Array, compress = false): Uint8Array {
  if (!compress) {
    // sub_7239D0 未压缩分支：[0x18][u32 LE = payloadLen+1][0x00][payload]，总长 payloadLen+6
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

/**
 * 解开 blob（对应 sub_721BE0 读 4 字节外层长度 → sub_724640 → sub_7238D0）。
 * @param withOuterLength 外层还有 4 字节长度前缀（网络包里的 `sub_722A70` 路径）
 */
export function unpackBlob(blob: Uint8Array, withOuterLength = false): { payload: Uint8Array; consumed: number } {
  const base = withOuterLength ? 4 : 0;
  if (blob[base] !== BLOB_MAGIC) throw new Error('blob: wrong magic number');
  const len = u32le(blob, base + 1);          // payload 总长（含 flag 字节）
  if (blob.length < base + 5 + len) throw new Error('blob: truncated');
  const flag = blob[base + 5];
  let payload: Uint8Array;
  if (flag === 0) {
    payload = blob.subarray(base + 6, base + 5 + len);
  } else if (flag === 1) {
    const rawLen = u32le(blob, base + 6);
    payload = new Uint8Array(inflateSync(blob.subarray(base + 10, base + 5 + len)));
    if (payload.length !== rawLen) throw new Error('blob: rawLen mismatch');
  } else {
    throw new Error(`blob: unknown flag ${flagged(flag)}`);
  }
  return { payload, consumed: base + 5 + len };
}

function flagged(v: number): number {
  return v;
}

/** 把 blob 包成"网络字段"形式：u32 BE 外层长度 + blob（对应 sub_7216B0 / sub_722A70 的写侧） */
export function wrapBlobForNetwork(payload: Uint8Array, compress = false): Uint8Array {
  const blob = packBlob(payload, compress);
  const out = new Uint8Array(4 + blob.length);
  out[0] = (blob.length >>> 24) & 0xff;
  out[1] = (blob.length >>> 16) & 0xff;
  out[2] = (blob.length >>> 8) & 0xff;
  out[3] = blob.length & 0xff;
  out.set(blob, 4);
  return out;
}


// ---------------------------------------------------------------------------
// 字串表（csysstr.ssd / CStringMan）
// ---------------------------------------------------------------------------

/**
 * 兩個不同的上限，別混用：
 * - `MAX_PACKET` = 0x1FFFE：CClientSocket 的收發緩衝大小
 *   （sub_5FB053 → `CPacketSocket::possible_ctor_or_dtor(this, 0x1FFFEu, 0xC000u, …)`）。
 * - `MAX_PAYLOAD_DEG0` = 0xFFFF：**degree 0 的長度欄位只有 u16**
 *   （sub_7219D0 case 0：`(u16)sub_6F2720(a2+2) + 4`），所以單包 payload 實際上限是 65535。
 *   登录阶段全部走 degree 0 → 65535 才是真上限。
 */
export const MAX_PACKET = 0x1fffe;
export const MAX_PAYLOAD_DEG0 = 0xffff;

/** 壓縮 blob 後、整包（u8 present + u32 長 + blob）仍能放進 degree 0 嗎 */
export function fitsDegree0(payload: Uint8Array): boolean {
  return 1 + wrapBlobForNetwork(payload, true).length <= MAX_PAYLOAD_DEG0;
}

export type StringTableEntry = { key: string; value: string };
export type StringTable = {
  count: number;
  entries: StringTableEntry[];
  /** key -> raw value bytes（值保留原始位元組，供需要時自行解碼） */
  raw: Map<string, Uint8Array>;
};

/**
 * 解析 csysstr.ssd 的解壓內容：
 *   u16 LE 條目數，然後 N × { u32 LE 鍵長, 鍵, u32 LE 值長, 值 }
 * 鍵的比對是大小寫不敏感的（客戶端一律 _mbctolower，見 sub_6F1980 / sub_657E73）。
 * 值為 CP949/EUC-KR 位元組，不是 UTF-8。
 */
export function readStringTable(data: Uint8Array): StringTable {
  const count = u16le(data, 0);
  let o = 2;
  const entries: StringTableEntry[] = [];
  const raw = new Map<string, Uint8Array>();
  for (let i = 0; i < count; i++) {
    const kn = u32le(data, o);
    o += 4;
    const key = Buffer.from(data.subarray(o, o + kn)).toString('latin1');
    o += kn;
    const vn = u32le(data, o);
    o += 4;
    const value = data.subarray(o, o + vn);
    o += vn;
    entries.push({ key, value: Buffer.from(value).toString('latin1') });
    raw.set(key.toLowerCase(), value);
  }
  return { count, entries, raw };
}

/** 打包字串表（與 readStringTable 對稱；值請傳原始位元組） */
export function writeStringTable(entries: { key: string; value: Uint8Array }[]): Uint8Array {
  const parts: number[] = [entries.length & 0xff, (entries.length >>> 8) & 0xff];
  const pushU32 = (v: number) => parts.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
  for (const e of entries) {
    const kb = Buffer.from(e.key, 'latin1');
    pushU32(kb.length);
    parts.push(...kb);
    pushU32(e.value.length);
    parts.push(...e.value);
  }
  return Uint8Array.from(parts);
}

/**
 * 以 CP949（EUC-KR）把字串編碼成位元組，用於產生 csysstr.ssd 或 opcode 2 的補丁。
 * Node 內建 TextDecoder 只支援解碼，編碼需自備表；這裡用 `Buffer.from(s, 'latin1')`
 * 僅對 ASCII 安全，非 ASCII 請先在離線階段用 iconv 轉好再傳入位元組。
 */
export function encodeAsciiOnly(s: string): Uint8Array {
  for (const ch of s) {
    if (ch.charCodeAt(0) > 0x7e) throw new Error('encodeAsciiOnly: 非 ASCII 字元，請離線轉成 CP949 位元組');
  }
  return Uint8Array.from(Buffer.from(s, 'latin1'));
}

/**
 * 產生 opcode 2 的鍵值補丁 blob 內容：u16 LE 條目數 + N × (str 鍵, str 值)
 * 所有字串長度都是 **u32 LE**（與 csysstr.ssd 一致）。
 */
export function buildStringPatch(pairs: [string, Uint8Array][]): Uint8Array {
  return writeStringTable(pairs.map(([key, value]) => ({ key, value })));
}

/**
 * 整張字串表（226,599 B）走 opcode 2 時必須壓縮：未壓縮會超過 MAX_PACKET。
 * 壓縮分支（flag=1）的 blob 佈局 = [0x18][u32 LE (5+compLen)][0x01][u32 LE rawLen][zlib]，
 * 對應 sub_7238D0 → sub_6DE570(a1, &rawLen, ptr, compLen) 的 inflate 路徑。
 */
/**
 * 取字串表的前 n 條（bisect）使其壓縮後仍能塞進 degree 0 的單包。
 * 客戶端本地已有完整 csysstr.ssd，缺的鍵會沿用本地值，所以截斷是安全的。
 */
export function fitStringTable(
  entries: { key: string; value: Uint8Array }[],
): { payload: Uint8Array; used: number; dropped: number } {
  const build = (n: number) => writeStringTable(entries.slice(0, n));
  if (fitsDegree0(build(entries.length))) {
    return { payload: build(entries.length), used: entries.length, dropped: 0 };
  }
  let lo = 0;
  let hi = entries.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (fitsDegree0(build(mid))) lo = mid;
    else hi = mid - 1;
  }
  return { payload: build(lo), used: lo, dropped: entries.length - lo };
}
