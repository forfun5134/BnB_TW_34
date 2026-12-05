// 服务端下发包编码器。字段顺序严格按 docs/05-服务端下发包目录.md。
// 未列出的 opcode 不存在；每个编码器返回纯业务字段（不含 opcode）。

import { Writer } from '../codec/bytes.ts';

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
  [S2C.ChannelInfo]: (w, p: { channelId: number }) => {
    w.u32(p.channelId);
  },
  [S2C.ChannelUsers]: (w, p: { users: number[] }) => {
    w.u16(p.users.length);
    for (const u of p.users) w.u8(u);
  },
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

  // ---- Connect 通道（u8 opcode） ----
  [0]: (w, p: { result: number; accountId: number; charId: number; name: string }) => {
    w.u16(p.result).u32(p.accountId).u32(p.charId).str(p.name);
  },

  // ---- 登录引导 ----
  [S2C.LoginAccount]: (w, p: { result: number; accountId: number; charId: number; name: string }) => {
    w.u16(p.result).u32(p.accountId).u32(p.charId).str(p.name);
  },
  [S2C.LoginUserInfo]: (w, p: any) => {
    // 【推断】最小实现：result=0 + 若干 u32 + 两个字符串（见 docs/05 §3.1）
    w.u16(p.result ?? 0)
      .u16(p.serverId ?? 1)
      .u32(p.accountUid ?? 0)
      .u32(p.charUid ?? 0)
      .u32(0)
      .u32(0)
      .str(p.charName ?? 'GM')
      .str(p.guildName ?? '');
  },
  [S2C.LoginServerInfo]: (w, p: { channels: { name: string; id: number; port: number }[] }) => {
    w.u8(p.channels.length);
    for (const c of p.channels) w.str(c.name).u32(c.id).u16(c.port);
  },
  [S2C.LoginDone]: (w, p: { code?: number }) => {
    w.u32(p.code ?? 0);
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
