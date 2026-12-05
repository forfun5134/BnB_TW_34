// 关键 C2S 包的字段解析。字段顺序见 docs/06-客户端上行包目录.md / docs/_c2s_table.md。
// 未实现的 opcode 一律返回 { raw } —— 客户端字段少写不会崩，服务端同理。

import { Reader } from '../codec/bytes.ts';

export type ParsedC2S = Record<string, unknown> & { raw: Uint8Array };

function safe<T>(fn: () => T, fallback: T): T {
  try {
    return fn();
  } catch {
    return fallback;
  }
}

export function parseC2S(opcode: number, payload: Uint8Array): ParsedC2S {
  const r = new Reader(payload);
  switch (opcode) {
    // 登录上报（docs/06 §2.1）：6 × u32，后两个受能力位控制
    case 0:
      return {
        accountId: safe(() => r.u32(), 0),
        version: safe(() => r.u32(), 0),
        version2: safe(() => r.u32(), 0),
        channelId: safe(() => r.u32(), 0),
        uid: safe(() => r.u32(), 0),
        extra: safe(() => r.u32(), 0),
        raw: payload,
      };

    // 服务器表上报（docs/06 §2.4）：u8 count + N × (str, u32)
    case 6: {
      const count = safe(() => r.u8(), 0);
      const list: { name: string; id: number }[] = [];
      for (let i = 0; i < count; i++) {
        const name = safe(() => r.str(), '');
        const id = safe(() => r.u32(), 0);
        list.push({ name, id });
      }
      return { list, raw: payload };
    }

    // 会话 id（docs/06 §2.5）
    case 9:
      return { sessionId: safe(() => r.u32(), 0), raw: payload };

    // 心跳（docs/06 §2.6）
    case 13:
      return {
        time: safe(() => r.u32(), 0),
        a: safe(() => r.u32(), 0),
        b: safe(() => r.u32(), 0),
        c: safe(() => r.u32(), 0),
        raw: payload,
      };

    // 频道请求（docs/06 §2.3）
    case 4:
      return { a: safe(() => r.u8(), 0), b: safe(() => r.u16(), 0), raw: payload };

    // 聊天：u8 频道 + str 内容
    case 21: {
      const channel = safe(() => r.u8(), 0);
      const text = safe(() => r.str(), '');
      return { channel, text, raw: payload };
    }

    // 回声
    case 363:
      return { token: safe(() => r.u32(), 0), raw: payload };

    // 服务器列表（docs/06 §2.8）：u8 count + N×(len1+bytes, len2+bytes)
    case 31: {
      const count = safe(() => r.u8(), 0);
      const entries: { a: Uint8Array; b: Uint8Array }[] = [];
      for (let i = 0; i < count; i++) {
        const a = safe(() => r.blob(), new Uint8Array(0));
        const b = safe(() => r.blob(), new Uint8Array(0));
        entries.push({ a, b });
      }
      return { entries, raw: payload };
    }

    default:
      return { raw: payload };
  }
}
