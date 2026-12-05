// 加密原语（全部有 CA.exe 对应实现，见 docs/02-加密原语.md）
//
//   crc32Be    <-> sub_6F2360 (建表) / sub_6F2400 (计算)   poly 0x04C11DB7, MSB-first
//   crc8       <-> sub_6F24F0 / sub_6F2590                  poly 0x107,      MSB-first
//   adler0     <-> sub_6E12D0（初值 a=b=0 的变体）
//   xorChainEncrypt / xorChainDecrypt <-> sub_720F10 / sub_720FB0

const CRC32_POLY = 0x04c11db7;
const CRC8_POLY = 0x107;

/** sub_6F2360：8 次 MSB 移位，最高位为 1 则异或 poly */
function buildCrc32Table(): Int32Array {
  const t = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i << 24;
    for (let k = 0; k < 8; k++) c = (c & 0x80000000) !== 0 ? ((c << 1) ^ CRC32_POLY) | 0 : (c << 1) | 0;
    t[i] = c;
  }
  return t;
}

function buildCrc8Table(): Uint8Array {
  const t = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i & 0xff;
    for (let k = 0; k < 8; k++) c = (c & 0x80) !== 0 ? ((c << 1) ^ CRC8_POLY) & 0xff : (c << 1) & 0xff;
    t[i] = c;
  }
  return t;
}

export const CRC32_TAB = buildCrc32Table();
export const CRC8_TAB = buildCrc8Table();

/** sub_6F2400：crc = tab[(crc>>>24) ^ byte] ^ (crc<<8)，初值由调用方给（协议里恒 40） */
export function crc32Be(init: number, buf: Uint8Array): number {
  let c = init | 0;
  for (let i = 0; i < buf.length; i++) c = (CRC32_TAB[((c >>> 24) ^ buf[i]) & 0xff] ^ (c << 8)) | 0;
  return c >>> 0;
}

/** sub_6F2590：r = tab[r ^ byte]，初值由调用方给（协议里恒 40） */
export function crc8(init: number, buf: Uint8Array): number {
  let r = init & 0xff;
  for (let i = 0; i < buf.length; i++) r = CRC8_TAB[r ^ buf[i]];
  return r & 0xff;
}

/** sub_6E12D0(a1=0, …)：Adler-32 变体，a 与 b 的初值都是 0 */
export function adler0(buf: Uint8Array): number {
  let a = 0;
  let b = 0;
  for (let i = 0; i < buf.length; i++) {
    a = (a + buf[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

export const CHAIN_KEY = 0x53351d9c;
export const CHAIN_STEP = 1674226915; // 0x63CAAE3

function wordAt(b: Uint8Array, i: number): number {
  return ((b[i * 4] << 24) | (b[i * 4 + 1] << 16) | (b[i * 4 + 2] << 8) | b[i * 4 + 3]) >>> 0;
}

function putWord(b: Uint8Array, i: number, v: number): void {
  b[i * 4] = (v >>> 24) & 0xff;
  b[i * 4 + 1] = (v >>> 16) & 0xff;
  b[i * 4 + 2] = (v >>> 8) & 0xff;
  b[i * 4 + 3] = v & 0xff;
}

/**
 * sub_720F10（加密）。
 *   k = key ^ 0x53351D9C
 *   c[0] = k ^ p[0];  对 i>0：k -= 0x63CAAE3; c[i] = k ^ p[i] ^ p[i-1]
 *   尾部 j（0..2）：c[4w+j] = p[4w+j] ^ p[4w-4+j]
 * 最后一个 32 位明文块按**内存字节序**取（见 02 文件 §3.1），等价于"与往前 4 字节的明文字节异或"。
 */
export function xorChainEncrypt(plain: Uint8Array, key: number): Uint8Array {
  const len = plain.length;
  const out = new Uint8Array(len);
  const w = len >>> 2;
  const tail = len & 3;
  let k = (key ^ CHAIN_KEY) >>> 0;
  let prev = 0;
  for (let i = 0; i < w; i++) {
    const p = wordAt(plain, i);
    const c = i === 0 ? (k ^ p) >>> 0 : (k ^ p ^ prev) >>> 0;
    putWord(out, i, c);
    prev = p;
    k = (k - CHAIN_STEP) >>> 0;
  }
  for (let j = 0; j < tail; j++) out[w * 4 + j] = plain[w * 4 + j] ^ plain[w * 4 - 4 + j];
  return out;
}

/** sub_720FB0（解密）：p[i] = k ^ c[i] ^ p[i-1]；尾部同样与已解出的明文字节异或 */
export function xorChainDecrypt(cipher: Uint8Array, key: number): Uint8Array {
  const len = cipher.length;
  const out = new Uint8Array(len);
  const w = len >>> 2;
  const tail = len & 3;
  let k = (key ^ CHAIN_KEY) >>> 0;
  let prev = 0;
  for (let i = 0; i < w; i++) {
    const c = wordAt(cipher, i);
    const p = i === 0 ? (k ^ c) >>> 0 : (k ^ c ^ prev) >>> 0;
    putWord(out, i, p);
    prev = p;
    k = (k - CHAIN_STEP) >>> 0;
  }
  for (let j = 0; j < tail; j++) out[w * 4 + j] = cipher[w * 4 + j] ^ out[w * 4 - 4 + j];
  return out;
}
