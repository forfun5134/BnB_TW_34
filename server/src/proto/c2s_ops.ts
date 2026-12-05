// 常用 C2S opcode 常量（全量清单见 src/proto/c2s.ts 的 C2S_OPCODES）

export const C2S = {
  LoginReport: 0,
  ServerListRequest: 6,
  /** 9：请求崩溃转储分片（u32 偏移）— 见 docs/10，不是「切会话」 */
  CrashDumpRequest: 9,
  /** 8：崩溃转储分片上传（u8 flag + u32 长度 + 数据）— 见 docs/10 */
  CrashDumpChunk: 8,
  Heartbeat: 13,
  ChannelRequest: 4,
  Chat: 21,
  ServerListUpload: 31,
  Echo: 363,
  UdpTick: 2,
  Udp7: 7,
  Udp8: 8,
  Udp10: 10,
  Udp11: 11,
  SelectChannel: 51,
  /** 82：纯信号（收到 S2C 78 后回发） */
  Signal82: 82,
  Unknown98: 98,
} as const;

