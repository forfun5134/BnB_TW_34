// Protocol opcodes — from the dispatch ledger (C68–C118 evidence).
// S→C = server sends; C→S = client sends.

/** Connect handshake (H=1 frames) — versionOrStatus −1/−2 branches (C109). */
export const CONNECT = {
  /** server → client first reply; extension order: u8 lead, str text, u32 dynamicAssetState, flag(4) */
  VERSION_OK: 0,
  VERSION_MISMATCH: -1,
  SERVER_FULL_OR_REJECT: -2,
} as const;

/** S→C TCP opcodes used by the server (subset with full schema evidence). */
export const S2C = {
  CHANNEL_LIST: 10, // channel cache (C108: schema 65CCC7)
  CHANNEL_LIST_ALT: 79, // gated by cache stamp (4DB449)
  QUEST_CONFIG: 78, // quest config table (C114)
  USER_INFO_RESULT: 73, // typed PUserInfoResult (C73)
  SET_PLAYER: 103, // create/replace slot player (C76)
  REMOVE_PLAYER: 104,
  MAP_SYNC: 115, // switch to Game: map + player state (C116)
  MAP_SYNC_ALT: 368,
  GAME_INIT: 137, // shared return family 51DE10
  GAME_INIT_UDP: 369, // cfg(56) UDP peer reset first
  GAME_INIT_EXTRA: 171,
  GAME_RESULT: 151, // result decode entry (C110)
  RETURN_TO_ROOM: 156, // 6214E5 gate (C116)
  ROOM_INFO: 86, // u8 valid → NotValidRoomInfo (C107)
  TRANSFER: 18, // eventCacheStamp SmartStream (match-lifecycle)
} as const;

/** C→S opcodes the server consumes. */
export const C2S = {
  CONNECT: 0, // handshake
  LOGIN: 2, // Base login request (flows L170: degree 2; r84 smoke verified)
  SELECT_CHANNEL: 5, // u8 selector + u32 ordinal (flows §4)
  REDIRECT_ACK: 6, // post-redirect player table (flows redirect-tx6-builders)
  CACHE_REFRESH: 9, // u32 stamp, no documented reply
  EVENT_148: 148, // u8 event, u32 elapsedMs, u8 managerAttr (gameplay §2.3)
  EVENT_150: 150, // u8 event (gameplay §2.3)
  CHAT: 20,
  READY: 114, // Start pending (L114 row)
  START: 115,
  CREATE_ROOM: 80,
  JOIN_ROOM: 81,
  ROOM_FIELD: 83, // Prepare room field modify (match-lifecycle §1)
  BAN_VOTE: 112, // BanAgree
  TRANSFER_REQ: 7, // transfer family (C98)
  UDP_CHECK: 3, // CheckUDP (C93)
} as const;
