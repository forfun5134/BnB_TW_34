// 帧封装/解析。对应 CA.exe：
//   发送 sub_721230（Game）/ sub_721E00（Connect）
//   帧长 sub_720A00（Game 发）/ sub_7219D0（Game 收）/ sub_720D40（Connect 发）/ sub_722560（Connect 收）
//   拆帧 sub_7217C0（Game）/ sub_722370（Connect）
//   首字节 sub_724F30（校验）/ sub_724FA0（写）
//
// 详见 docs/01-传输层-帧格式与加密度.md

import { crc32Be, crc8, xorChainDecrypt, xorChainEncrypt } from './crypto.ts';
import { DEC, ENC } from './tables.ts';

export const MAX_PACKET = 0x1fffe;
export const DEFAULT_SEND_BUF = 0xc000;

/** 协议里恒定的三个参数（来自 CClientSocket ctor：sub_724EB0(102,192,231) / sub_724ED0(40,40,3,3)） */
export const K = {
  hdrAddA: 102, // socket+40
  hdrAddB: 192, // socket+44
  hdrAddC: 231, // socket+48
  chainKey: 40, // socket+52 / +56
  crcSeed: 40,
} as const;

/** 服务端推荐值：key36 = 0 → S2C 首字节 0x69，C2S 首字节 0x0F，置换表用第 0 行 */
export const DEFAULT_KEY36 = 0;

export type Degree = 0 | 1 | 2 | 3;

function mask16(v: number): number {
  return (v ^ 0xa569) & 0xffff;
}

function mask32(v: number): number {
  return (v ^ 0x96ca5395) >>> 0;
}

/** sub_724F30：客户端期望的"服务端发来的首字节" */
export function s2cHeaderByte(key36: number): number {
  return ((key36 + K.hdrAddC) ^ (K.hdrAddA + K.chainKey)) & 0xff; // (k36+231) ^ 142
}

/** sub_724FA0：客户端自己发送的首字节 */
export function c2sHeaderByte(key36: number): number {
  return ((key36 + K.hdrAddC) ^ (K.hdrAddB + K.chainKey)) & 0xff; // (k36+231) ^ 232
}

/** 由收到的首字节反推 key36：key36 = (byte ^ 142) - 231 (mod 256) */
export function key36FromHeaderByte(byte: number): number {
  return ((byte ^ (K.hdrAddA + K.chainKey)) - K.hdrAddC + 256) & 0xff;
}

/** 帧总长（含帧头与校验尾部）；返回 -1 表示"数据不足以判定"，0 表示非法 */
export function frameLength(buf: Uint8Array, degree: Degree): number {
  switch (degree) {
    case 0:
      if (buf.length < 4) return -1;
      return ((buf[2] << 8) | buf[3]) + 4;
    case 1:
      if (buf.length < 8) return -1;
      return mask16((buf[2] << 8) | buf[3]) + 8;
    case 2:
      if (buf.length < 5) return -1;
      return mask16((buf[2] << 8) | buf[3]) + 5;
    case 3:
      if (buf.length < 7) return -1;
      return mask32(((buf[2] << 24) | (buf[3] << 16) | (buf[4] << 8) | buf[5]) >>> 0) + 7;
  }
}

/** 各 degree 的 payload 起始偏移与固定开销（与 sub_721230 / sub_7217C0 一致） */
const LAYOUT: Record<Degree, { offset: number; overhead: number }> = {
  0: { offset: 4, overhead: 4 },
  1: { offset: 4, overhead: 8 },
  2: { offset: 4, overhead: 5 },
  3: { offset: 6, overhead: 7 },
};

export type BuildOptions = {
  degree?: Degree;
  key36?: number;
  /** 是否对 opcode 做置换（客户端仅对 degree 0 检查该开关；服务端恒开） */
  scramble?: boolean;
};

/**
 * 组 Game 通道帧（服务端 → 客户端）。
 * degree 0：明文 payload，opcode 置换；1/2：掩码长度 + XOR 链 + CRC8；3：掩码 u32 长度 + XOR 链 + CRC8。
 * 注意：客户端解析入站包时 degree 恒取 socket+8（=0），**服务端只能发 degree 0**；
 *      其余分支保留用于单元测试与将来兼容。
 */
export function buildGameFrame(opcode: number, body: Uint8Array, opts: BuildOptions = {}): Uint8Array {
  const degree = opts.degree ?? 0;
  const key36 = opts.key36 ?? DEFAULT_KEY36;
  const row = key36 & 0x0f;
  const scramble = opts.scramble ?? true;
  const { offset, overhead } = LAYOUT[degree];

  // payload：2 字节 opcode（+ 业务字段）
  const payload = new Uint8Array(2 + body.length);
  payload.set(body, 2);
  if (scramble) {
    // 发送 sub_721230 case 0：wire[0]=enc[msgType 低字节]，wire[1]=enc[msgType 高字节]
    // 接收 sub_7217C0 case 0：opcode = (dec[wire[1]] << 8) + dec[wire[0]]
    payload[0] = ENC[row][opcode & 0xff];
    payload[1] = ENC[row][(opcode >> 8) & 0xff];
  } else {
    payload[0] = (opcode >> 8) & 0xff;
    payload[1] = opcode & 0xff;
  }

  const total = payload.length + overhead;
  const out = new Uint8Array(total);
  out[0] = s2cHeaderByte(key36);
  out[1] = 0; // 客户端不读不写，恒 0

  switch (degree) {
    case 0:
      out[2] = (payload.length >> 8) & 0xff;
      out[3] = payload.length & 0xff;
      out.set(payload, offset);
      break;
    case 1: {
      const v = mask16(payload.length);
      out[2] = (v >> 8) & 0xff;
      out[3] = v & 0xff;
      out.set(xorChainEncrypt(payload, K.chainKey), offset);
      // CRC32 覆盖**明文**
      const c = crc32Be(K.crcSeed, payload);
      out[total - 4] = (c >>> 24) & 0xff;
      out[total - 3] = (c >>> 16) & 0xff;
      out[total - 2] = (c >>> 8) & 0xff;
      out[total - 1] = c & 0xff;
      break;
    }
    case 2: {
      const v = mask16(payload.length);
      out[2] = (v >> 8) & 0xff;
      out[3] = v & 0xff;
      out.set(xorChainEncrypt(payload, K.chainKey), offset);
      out[total - 1] = crc8(K.crcSeed, payload);
      break;
    }
    case 3: {
      const v = mask32(payload.length);
      out[2] = (v >>> 24) & 0xff;
      out[3] = (v >>> 16) & 0xff;
      out[4] = (v >>> 8) & 0xff;
      out[5] = v & 0xff;
      out.set(xorChainEncrypt(payload, K.chainKey), offset);
      out[total - 1] = crc8(K.crcSeed, payload);
      break;
    }
  }
  return out;
}

/** 组 Connect 通道帧（3 字节头 + u8 opcode），见 sub_721E00 / sub_722370 */
export function buildConnectFrame(opcode: number, body: Uint8Array, key36 = DEFAULT_KEY36): Uint8Array {
  const payload = new Uint8Array(1 + body.length);
  payload[0] = opcode & 0xff;
  payload.set(body, 1);
  const out = new Uint8Array(3 + payload.length);
  out[0] = s2cHeaderByte(key36);
  out[1] = (payload.length >> 8) & 0xff;
  out[2] = payload.length & 0xff;
  out.set(payload, 3);
  return out;
}

export type Parsed = { opcode: number; payload: Uint8Array };

export class FrameError extends Error {}

/**
 * 解析客户端 → 服务端的帧。**必须**传入完整一帧（长度由 frameLength 决定）。
 * degree 由服务端自行决定（客户端只用 2，UDP 用 0）。
 */
export function parseGameFrame(buf: Uint8Array, degree: Degree = 2, key36 = DEFAULT_KEY36): Parsed {
  const row = key36 & 0x0f;
  const { offset, overhead } = LAYOUT[degree];
  const total = frameLength(buf, degree);
  if (total <= 0) throw new FrameError(`invalid frame length (deg ${degree})`);
  if (buf.length < total) throw new FrameError(`need ${total} bytes, got ${buf.length}`);

  // sub_724F30：首字节校验
  const expect = s2cHeaderByte(key36);
  if (buf[0] !== expect) throw new FrameError(`header byte 0x${buf[0].toString(16)} != 0x${expect.toString(16)}`);

  const payloadLen = total - overhead;
  let plain: Uint8Array;
  switch (degree) {
    case 0:
      plain = buf.subarray(offset, offset + payloadLen);
      break;
    case 1: {
      const c = ((buf[total - 4] << 24) | (buf[total - 3] << 16) | (buf[total - 2] << 8) | buf[total - 1]) >>> 0;
      plain = xorChainDecrypt(buf.subarray(offset, offset + payloadLen), K.chainKey);
      if (crc32Be(K.crcSeed, plain) !== c) throw new FrameError('crc32 mismatch');
      break;
    }
    case 2:
    case 3: {
      plain = xorChainDecrypt(buf.subarray(offset, offset + payloadLen), K.chainKey);
      if (crc8(K.crcSeed, plain) !== buf[total - 1]) throw new FrameError('crc8 mismatch');
      break;
    }
  }

  // opcode 反置换（客户端 sub_7217C0：低 = dec[plain[0]]，高 = dec[plain[1]]）
  const opcode = ((DEC[row][plain[1]] << 8) | DEC[row][plain[0]]) & 0xffff;
  return { opcode, payload: plain.subarray(2) };
}

/** 解析 Connect 通道帧（3 字节头 + u8 opcode） */
export function parseConnectFrame(buf: Uint8Array, key36 = DEFAULT_KEY36): Parsed {
  if (buf.length < 3) throw new FrameError('need 3 bytes of connect header');
  const len = (buf[1] << 8) | buf[2];
  if (buf.length < 3 + len) throw new FrameError(`need ${3 + len} bytes, got ${buf.length}`);
  const expect = s2cHeaderByte(key36);
  if (buf[0] !== expect) throw new FrameError('connect header byte mismatch');
  const payload = buf.subarray(3, 3 + len);
  return { opcode: payload[0], payload: payload.subarray(1) };
}

/** Connect 通道帧长：3 字节头 + u16 明文长度 */
export function connectFrameLength(buf: Uint8Array): number {
  if (buf.length < 3) return -1;
  return 3 + ((buf[1] << 8) | buf[2]);
}

export type SplitterKind = 'game' | 'connect';

/** 累积缓冲：从字节流里不断切出完整帧 */
export class FrameSplitter {
  private buf: Uint8Array = new Uint8Array(0);

  private readonly degree: Degree;
  private readonly key36: number;
  private readonly kind: SplitterKind;

  constructor(degree: Degree, key36: number, kind: SplitterKind = 'game') {
    this.degree = degree;
    this.key36 = key36;
    this.kind = kind;
  }

  private frameLen(b: Uint8Array): number {
    return this.kind === 'connect' ? connectFrameLength(b) : frameLength(b, this.degree);
  }

  push(chunk: Uint8Array): Uint8Array[] {
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf, 0);
    merged.set(chunk, this.buf.length);
    this.buf = merged;

    const frames: Uint8Array[] = [];
    for (;;) {
      const need = this.frameLen(this.buf);
      if (need === -1) break; // 头还没收全
      if (need === 0 || need > MAX_PACKET) throw new FrameError(`bad frame length ${need}`);
      if (this.buf.length < need) break;
      frames.push(this.buf.subarray(0, need));
      this.buf = this.buf.subarray(need);
    }
    return frames;
  }
}
