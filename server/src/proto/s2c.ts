// 服务端下发包编码器。字段顺序严格按 docs/05-服务端下发包目录.md。
// 未列出的 opcode 不存在；每个编码器返回纯业务字段（不含 opcode）。

import { Writer } from '../codec/bytes.ts';
import { wrapBlobForNetwork } from '../codec/ssd.ts';

export type Encoder = (w: Writer, p: any) => void;

export const S2C = {
  ChannelInfo: 11,
  ChannelUsers: 12,
  RoomSnapshot: 16,
  StageBlob: 65,
  StageBlob2: 66,
  LobbyStateA: 68,
  LobbyStateB: 72,
  UserInfo: 73,
  /** 78：心跳应答（客户端 13 → 78）也是登录成功后的第一批触发包（docs/10） */
  HeartbeatAck: 78,
  ChannelRefresh: 79,
  Signal81: 81,
  Basic82: 83,
  Basic93: 93,
  NpcState: 117,
  Timebomb: 186,
  Basic237: 237,
  Basic240: 240,
  Basic248: 248,
  ChatNormal: 250,
  ChatPrivate: 251,
  ChatParty: 252,
  ChatNotice: 253,
  ChatEnd: 254,
  Signal256: 256,
  Basic267: 267,
  Basic268: 268,
  Callback269: 269,
  MarketError: 280,
  GuildJoinFail: 298,
  GuildEvent: 306,
  GuildInvite: 311,
  GuildInviteRefused: 315,
  Signal317: 317,
  Basic319: 319,
  Basic320: 320,
  Signal321: 321,
  Echo: 363,
  Basic365: 365,
  Signal367: 367,
  ItemBoxOpen: 384,
  ItemBoxClose: 385,
  ItemBoxRefresh: 386,
  // 登录引导（由 CNetworkFacade 同步等待，见 docs/03 §3.2）
  LoginAccount: 192,
  LoginUserInfo: 2,
  LoginServerInfo: 1,
  LoginDone: 51,
} as const;

const enc: Record<number, Encoder> = {
  /**
   * S2C 11 = **频道表**（docs/11 §1）：`u8 present` + blob(u16 n + n×13 字段)。
   * present=0 时客户端读本地 `channel2_??.ssd`（安全默认）。
   * 布局必须逐字节精确，否则客户端抛 `not enough decode buffer`。
   */
  [S2C.ChannelInfo]: (w, p: { payload?: Uint8Array; present?: number }) => {
    w.u8(p.present ?? 0).raw(wrapBlobForNetwork(p.payload ?? new Uint8Array([0, 0])));
  },
  /** S2C 12 = 频道成员状态字节（docs/11 §2）：u16 BE count + count×u8，无字符串 */
  [S2C.ChannelUsers]: (w, p: { users: number[] }) => {
    w.u16(p.users.length);
    for (const u of p.users) w.u8(u);
  },
  /**
   * S2C 16 = 天梯/等级刷新（docs/11 §3），**不是房间快照**。
   * 后三个 u32 会触发客户端覆写 fxstock.ini / packagemap.ini / stringtable.ini，
   * 必须填客户端自己上报的版本号；MVP 默认不发。
   */
  [S2C.RoomSnapshot]: (w, p: { a: number; b: number; c: number; d: number[] }) => {
    w.u8(p.a).u8(p.b).u8(p.c);
    for (let i = 0; i < 5; i++) w.u32(p.d[i] ?? 0);
  },
  [S2C.StageBlob]: (w, p: { blob: Uint8Array }) => {
    w.blob(p.blob);
  },
  [S2C.StageBlob2]: (w, p: { blob: Uint8Array }) => {
    w.blob(p.blob);
  },
  [S2C.LobbyStateA]: (w, p: { a: number; b: number }) => {
    w.u8(p.a).u16(p.b);
  },
  [S2C.LobbyStateB]: (w, p: { a: number; b: number }) => {
    w.u8(p.a).u16(p.b);
  },
  [S2C.HeartbeatAck]: () => {},
  [S2C.ChannelRefresh]: (w, p: { channelId: number }) => {
    w.u32(p.channelId);
  },
  [S2C.Signal81]: () => {},
  [S2C.Basic82]: (w, p: { a: number; b: number }) => {
    w.u8(p.a).u32(p.b);
  },
  [S2C.Basic93]: (w, p: { a: number; b: number; s: string }) => {
    w.u8(p.a).u32(p.b).str(p.s);
  },
  [S2C.NpcState]: (w, p: { a: number; b: number; c: number }) => {
    w.u8(p.a).u8(p.b).u8(p.c);
  },
  [S2C.Basic237]: (w, p: { v: number[] }) => {
    for (let i = 0; i < 5; i++) w.u16(p.v[i] ?? 0);
  },
  [S2C.Basic240]: (w, p: { a: number }) => {
    w.u8(p.a);
  },
  [S2C.Basic248]: (w, p: { a: number; b: number; c: number }) => {
    w.u8(p.a).u8(p.b).u32(p.c);
  },
  [S2C.ChatNormal]: (w, p: { a: number; b: number; c: number; name: string; text: string }) => {
    w.u8(p.a).u8(p.b).u8(p.c).u16(0).str(p.name).str(p.text);
  },
  [S2C.ChatPrivate]: (w, p: { a: number; b: number; name: string; text: string }) => {
    w.u8(p.a).u8(p.b).str(p.name).str(p.text);
  },
  [S2C.ChatParty]: (w, p: { a: number; b: number; c: number; name: string; text: string }) => {
    w.u8(p.a).u8(p.b).u8(p.c).str(p.name).str(p.text);
  },
  [S2C.ChatNotice]: (w, p: { a: number; b: number; text: string }) => {
    w.u8(p.a).u8(p.b).str(p.text);
  },
  [S2C.ChatEnd]: (w, p: { a: number }) => {
    w.u8(p.a);
  },
  [S2C.Signal256]: () => {},
  [S2C.Basic267]: (w, p: { a: number }) => {
    w.u8(p.a);
  },
  [S2C.Basic268]: (w, p: { a: number; b: number; c: number; d: number }) => {
    w.u8(p.a).u8(p.b).u8(p.c).u32(p.d);
  },
  [S2C.Callback269]: (w, p: { a: number }) => {
    w.u16(p.a);
  },
  [S2C.MarketError]: (w, p: { code: number }) => {
    w.u8(p.code);
  },
  [S2C.GuildJoinFail]: (w, p: { a: number; b: number; c: number; d: number; s: string }) => {
    w.u8(p.a).u8(p.b).u32(p.c).u32(p.d).str(p.s);
  },
  [S2C.GuildEvent]: (w, p: any) => {
    w.u8(p.a).u16(p.b).u16(p.c);
    for (let i = 0; i < 5; i++) w.u32(p.v?.[i] ?? 0);
    for (let i = 0; i < 4; i++) w.str(p.s?.[i] ?? '');
  },
  [S2C.GuildInvite]: (w, p: { a: number; b: number; s: string[] }) => {
    w.u32(p.a).u32(p.b);
    for (let i = 0; i < 3; i++) w.str(p.s[i] ?? '');
  },
  [S2C.GuildInviteRefused]: (w, p: { a: number; s: string }) => {
    w.u8(p.a).str(p.s);
  },
  [S2C.Signal317]: () => {},
  [S2C.Basic319]: (w, p: { a: number; b: number; c: number }) => {
    w.u16(p.a).u32(p.b).u32(p.c);
  },
  [S2C.Basic320]: (w, p: { a: number; b: number; c: number; d: number }) => {
    w.u16(p.a).u32(p.b).u32(p.c).u32(p.d);
  },
  [S2C.Signal321]: () => {},
  [S2C.Echo]: (w, p: { token: number }) => {
    w.u32(p.token);
  },
  [S2C.Basic365]: (w, p: any) => {
    w.u8(p.a).u8(p.b).u8(p.c).u16(p.d).u32(p.e).u32(p.f).u32(p.g);
  },
  [S2C.Signal367]: () => {},
  [S2C.ItemBoxOpen]: () => {},
  [S2C.ItemBoxClose]: () => {},
  [S2C.ItemBoxRefresh]: () => {},

  // ---- 登录引导：全部是「u8 存在标志 + CISmartStream blob」 ----
  // 依据 docs/08：sub_4BBE30 / sub_65814A / sub_64F1EA / sub_660D5A 的第一件事都是 sub_7228C0 读 u8。
  [S2C.LoginAccount]: (w, p: { payload?: Uint8Array; present?: number }) => {
    w.u8(p.present ?? 1).raw(wrapBlobForNetwork(p.payload ?? new Uint8Array([0, 0])));
  },
  [S2C.LoginUserInfo]: (w, p: { payload?: Uint8Array; present?: number; compress?: boolean }) => {
    // sub_657FB5：u32 LE 条目数 + N × (str key, str value)（详见 docs/09）
    // 整表 226,599 B 时未压缩超出 0x1FFFE，须走压缩分支（82 KB）。
    w.u8(p.present ?? 1).raw(wrapBlobForNetwork(p.payload ?? new Uint8Array([0, 0]), p.compress ?? false));
  },
  [S2C.LoginServerInfo]: (w, p: { lists?: Uint8Array[]; present?: number }) => {
    // sub_660D5A：每段 = u8(1) + blob；flag68 关闭时只有一段
    const lists = p.lists ?? [new Uint8Array([0, 0, 0])];
    for (const l of lists) w.u8(p.present ?? 1).raw(wrapBlobForNetwork(l));
  },
  [S2C.LoginDone]: (w, p: { payload?: Uint8Array; present?: number }) => {
    w.u8(p.present ?? 1).raw(wrapBlobForNetwork(p.payload ?? new Uint8Array([0, 0])));
  },

  // ---- Connect 通道（u8 opcode） ----
  [0]: (w, p: { result: number; accountId: number; charId: number; name: string }) => {
    w.u16(p.result).u32(p.accountId).u32(p.charId).str(p.name);
  },

};

export function encodeS2C(opcode: number, payload?: unknown): Uint8Array {
  const fn = enc[opcode];
  if (!fn) throw new Error(`S2C: unknown opcode ${opcode}`);
  const w = new Writer();
  fn(w, payload ?? {});
  return w.bytes();
}

export function isKnownS2C(opcode: number): boolean {
  return opcode in enc;
}
