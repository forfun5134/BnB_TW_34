// 服务端下发包编码器。字段顺序严格按 docs/05-服务端下发包目录.md。
// 未列出的 opcode 不存在；每个编码器返回纯业务字段（不含 opcode）。

import { Writer } from '../codec/bytes.ts';
import { wrapBlobForNetwork } from '../codec/ssd.ts';

export type Encoder = (w: Writer, p: any) => void;

export const S2C = {
  // ---- 频道 ----
  /** 10 = 频道表（docs/11 §1，自动表已校正：旧文档误记为 11） */
  ChannelInfo: 10,
  /** 12 = 频道成员状态字节 */
  ChannelUsers: 12,
  /** 79 = 频道切换确认 */
  ChannelRefresh: 79,

  // ---- 大廳 / 天梯 ----
  /** 16 = 天梯/等级刷新（会触发客户端覆写 fxstock.ini 等，MVP 不发） */
  LadderInfo: 16,
  /** 13 → 78：登录成功后必须由服务端主动推（docs/10） */
  HeartbeatAck: 78,
  /** 81 = 纯信号，转发给 CUserLadder 处理 */
  Signal81: 81,

  // ---- Stage / 游戏内 blob ----
  StageBlob: 65,
  StageBlob2: 66,
  /** 69 / 72 = 用户/地图分块（u16 n + u8 m + m×子结构） */
  UserBlockA: 69,
  UserBlockB: 72,

  // ---- 旧文档里被记错的三个（保留兼容名） ----
  /** @deprecated 10 */
  LobbyStateA: 10,
  /** 13 = 心跳应答的 handler（slot48），不是 72 */
  HeartbeatOk: 13,
  /**
   * 73 = 玩家资料（`PUserInfoResult`）。**不走 sub_4E1393 的 switch**，
   * 而走类型化工厂 `CPacketCreatorImpl<PUserInfoResult,enGameServerPacket,73>`（docs/05 §4.2）。
   * 59 个字段 + 3 处标志位门控，MVP 不发。
   */
  UserInfo: 73,
  /**
   * 186 = 时间炸弹状态（`PTimebombServer`）：`u32 state`，state∈{2,3} 时再读一个 u32。
   * 同样走类型化工厂。
   */
  Timebomb: 186,
  Signal82: 82,
  Basic83: 91,
  Basic93: 124,
  NpcState: 125,
  Basic237: 237,
  Basic240: 240,
  Basic248: 248,

  // ---- 聊天 ----
  ChatNormal: 250,
  ChatPrivate: 251,
  ChatParty: 252,
  ChatNotice: 253,
  ChatEnd: 254,
  Signal256: 256,

  // ---- 其它 ----
  Basic267: 267,
  Basic268: 268,
  Callback269: 269,
  MarketError: 280,
  GuildJoinFail: 298,
  GuildEvent: 306,
  GuildInvite: 311,
  GuildInviteRefused: 315,
  Signal317: 317,
  Basic318: 318,
  Basic319: 319,
  Basic320: 320,
  /** 322 = 下行触发「客户端回 C2S 363」的回声往返 */
  EchoRelay: 322,
  Echo: 363,
  Basic364: 364,
  /** 365/366/367 = 物品箱 打开/关闭/刷新（旧文档误记为 384–386） */
  ItemBoxOpen: 365,
  ItemBoxClose: 366,
  ItemBoxRefresh: 367,

  // ---- 登录引导（由 CNetworkFacade 同步等待，见 docs/03 §3.2） ----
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
  /**
   * S2C 12 = 频道成员状态（docs/11 §2）：`u16 count` + `count × u16`。
   * count 必须**恰好等于**客户端的频道表条数，否则整包被静默丢弃。
   */
  [S2C.ChannelUsers]: (w, p: { users: number[] }) => {
    w.u16(p.users.length);
    for (const u of p.users) w.u16(u);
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
  [S2C.LobbyStateB]: (w, p: { a: number; b: number }) => {
    w.u8(p.a).u16(p.b);
  },
  [S2C.HeartbeatAck]: () => {},
  [S2C.ChannelRefresh]: (w, p: { channelId: number }) => {
    w.u32(p.channelId);
  },
  [S2C.Signal81]: () => {},
  /** 91 = u8 u32 → sub_676A78(索引, 值) */
  /**
   * 186 = 时间炸弹状态：`u32 state`，仅当 state ∈ {2,3} 时追加 `u32`。
   * 来源 `PTimebombServer::sub_43852F`（docs/05 §4.2）。
   */
  [S2C.Timebomb]: (w, p: { state: number; extra?: number }) => {
    w.u32(p.state);
    if (p.state === 2 || p.state === 3) w.u32(p.extra ?? 0);
  },
  [S2C.Basic83]: (w, p: { a: number; b: number }) => {
    w.u8(p.a).u32(p.b);
  },
  /** 124 = u8 u32 str */
  [S2C.Basic93]: (w, p: { a: number; b: number; s: string }) => {
    w.u8(p.a).u32(p.b).str(p.s);
  },
  /** 125 = u8 u8 u8（sub_4DB54F 逐项 写 用户/状态对） */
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
  /** 267 = u8 */
  [S2C.Basic267]: (w, p: { a: number }) => {
    w.u8(p.a);
  },
  /** 268 = str u8 u32 u8 u8 */
  [S2C.Basic268]: (w, p: { s: string; a: number; b: number; c: number; d: number }) => {
    w.str(p.s).u8(p.a).u32(p.b).u8(p.c).u8(p.d);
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
