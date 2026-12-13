// Protocol opcodes — the implemented wire surface (C68–C131 evidence).
// S→C = server sends; C→S = client sends. Cross-checked by test/opcodes.test.ts:
// every registered handler ∈ C2S, and each S→C builder below starts with its
// table value. Entries marked "ext" document the evidenced universe the client
// understands but this server does not push/consume yet.

/** Connect handshake (H=1 frames) — versionOrStatus −1/−2 branches (C109). */
export const CONNECT = {
  /** server → client first reply; extension order: u8 lead, str text, u32 dynamicAssetState, flag(4) */
  VERSION_OK: 0,
  VERSION_MISMATCH: -1,
  SERVER_FULL_OR_REJECT: -2,
} as const;

/** S→C opcodes the server sends (or the client-side gated variants it knows). */
export const S2C = {
  LOGIN_REPLY: 4, // Base login status reply (buildLoginReply; flows §3)
  REDIRECT: 7, // post-select redirect to a new IP/port (buildRedirect7)
  CHANNEL_LIST: 10, // channel cache (C108: schema 65CCC7)
  SELECT_RESULT: 13, // select-6 reply: packed/option/a/b (flows §4)
  TRANSFER: 18, // ext: eventCacheStamp SmartStream (match-lifecycle)
  USER_INFO_RESULT: 73, // ext: typed PUserInfoResult (C73) — our login reply is 4
  QUEST_CONFIG: 78, // ext: quest config table (C114) — not pushed
  CHANNEL_LIST_ALT: 79, // ext: gated by cache stamp (4DB449) — we send plain 10
  CREATE_RESULT: 82, // create-room result (gameplay §1)
  JOIN_RESULT: 83, // join-room result (manual/invite/type128)
  FIND_EMPTY: 84, // auto-join result (C122)
  ROOM_INFO: 86, // u8 valid → NotValidRoomInfo (C107/C122)
  PREPARE_FIELD: 94, // room-field echo to all members (match-lifecycle §1)
  CHAT_LINE: 20, // chat line: str "sender : text" + u8 0 (C79/C133)
  SET_PLAYER: 103, // create/replace slot player (C76)
  REMOVE_PLAYER: 104,
  SLOT_UPDATE: 105, // ready/attr slot update (C85)
  CHAR_SEL_RESULT: 107, // nibble update broadcast (C87)
  CHAR_SEL_UPDATE: 108, // selection update broadcast (C88)
  SLOT_TOGGLE: 109, // open/close broadcast (C90)
  MAP_UPDATE: 111, // map change broadcast (C86)
  BAN_PROMPT: 112, // ban-vote prompt to the requester (C91)
  BAN_RESULT: 113, // ban/kick result (C92)
  START_ACK: 114, // Start ack — S→C, distinct from C→S 93
  MAP_SYNC: 115, // switch to Game: map + player state (C116)
  BAN_NOTICE: 118, // chief-ban notice (C69)
  BAN_CAUSE: 119, // ban cause (C69)
  GAME_INIT: 137, // Game start init, shared return family 51DE10 (C121)
  GAME_RESULT: 151, // settlement result — buildSettlement151 (C110+C128, default path)
  RETURN_TO_ROOM: 156, // return directive u8 sessionAttr — buildReturn156 (C129)
  GAME_INIT_EXTRA: 171, // ext — 已決不做
  MAP_SYNC_ALT: 368, // ext: cfg(56) variant — 已決不做
  GAME_INIT_UDP: 369, // ext: cfg(56) UDP peer reset first — 已決不做
  PWD_RESULT: 231, // password-change result u8,u16,u8 (C124) — buildPwdResult231
  LADDER_WAIT: 120, // empty: client sets pending=7 LadderWait (C127) — buildLadderWait120
  LADDER_CANCEL: 121, // empty: clears pending=7 (C127) — buildLadderCancel121
  LIST_DATA: 322, // u32 low16 len + blob (C125; content = empty, E08/U09 boundary)
} as const;

/** C→S opcodes the server consumes (Base registry + connect/UDP layers). */
export const C2S = {
  CONNECT: 0, // connect-phase handshake (router.ts)
  LOGIN: 2, // Base login request (flows L170: degree 2; r84 smoke verified)
  UDP_CHECK: 3, // CheckUDP probe (C93, udp.ts)
  CRASH_INFO: 7, // str crash-info upload (C145) — record-only
  CRASH_DUMP: 8, // u8 kind + u32 n [+ blob] dump chunk (C145) — record-only
  SYSTEM_INFO: 11, // u8 ok [+ 5×str,u32,u32] system info (C145) — record-only
  REGISTER_SUBMIT: 4, // registration submit, dual mode/password shape (C142) — record-only
  SELECT_CHANNEL: 5, // u8 selector + u32 ordinal (flows §4)
  REDIRECT_ACK: 6, // post-redirect player table (flows redirect-tx6-builders)
  CACHE_REFRESH: 9, // u32 stamp, no documented reply
  JUMP_ACK: 12, // empty jump/transfer confirm ×3 sites (C143) — record-only
  TIME_SYNC: 13, // u32×3 time sync; cfg(53)=0 TW → no 4th field (C143) — record-only
  CHAT_BATCH: 16, // u8 n + n×str submit/batch list (C140) — record-only
  CHAT_DIRECT: 20, // str target + str text directed submit (C140) — record-only
  ASK_EXCHANGE: 22, // u8 code + str name (Ch_BtAskExchange row button, C141) — record-only
  NEXON_CLUB: 29, // str id + str pw-or-md5 (CNexonClubDlg, C144) — record-only
  SERVER_LIST: 37, // u8,u8,n×(str,u32),u8,u32 server-list upload (C144) — record-only
  QUEST_ROW: 43, // u8 + u32 + u32 CQuestWnd row action (C144) — record-only
  QUEST_BTN: 44, // u8 + u32 + u32 CQuestWnd button 263/264 (C144) — record-only
  ID_CHECK: 34, // u8 which + str id (CNewUserWithPTDlg, C142) — record-only
  REGISTER_PTW: 35, // str×5 + u8 + str×2 (CNewUserWithPTDlg, C142) — record-only
  REGISTER_ALT: 36, // str + str + u8 (CNewUserWithPTDlg, C142) — record-only
  PERMISSION_REQ: 39, // u8(0) (CPermissionMan region, C142) — record-only
  FIND_PASSWORD: 45, // str×3, middle = plain pw (flag(64)=0 TW) (C142) — record-only
  PROFILE_UPLOAD: 65, // 9-field profile upload (C144) — record-only
  LOBBY_SELECT: 67, // u16 idx + u32 id lobby list select (C145) — record-only
  SELECT_SUBMIT: 81, // u16 + u32 server/channel select, pending-set w/ 12 (C145) — record-only
  CACHE_REBUILD: 108, // 7-field CGameMsgCache slot rebuild (C44/C146) — record-only
  CACHE_REBUILD2: 135, // sibling rebuild, rec8=u8 (C146; send-index空包誤記勘正) — record-only
  CHAT_CHANNEL: 47, // u32 channel + u8 n + n×str channel-mode submit (C140) — record-only
  STAGE_CONFIRM: 264, // empty stage confirm, cfg(14)+state79 (C146) — record-only
  PROFILE_FIELD: 292, // str PUserInfoResult follow-up (C144) — record-only
  PAGE_ACTIVATE: 293, // str page id, triple-send head w/ 68+296 (C144) — record-only
  PROFILE_TAIL: 295, // u8 + str conditional profile tail (C144) — record-only
  PAGE_ACTIVATE2: 296, // str page id, triple-send tail (C144) — record-only
  STAGE_PING: 306, // u8(0) per list entry at CStage init (C146) — record-only
  PAGE_BYTE: 320, // u8 page-switch byte (C144) — record-only
  SERVER_LIST_TAIL: 321, // empty tail after 37 mode==2 (C144) — record-only
  CLUB_MODAL: 325, // str list0 + str input, CNexonClubDlg OK (C146) — record-only
  CHAT_CMD: 364, // str + str CChatStage command, cfg-bit gated (C146) — record-only
  STAGE_REQ: 68, // str one-shot pending request (C141) — record-only
  STAGE_CODE: 71, // u8 (C141) — record-only
  LANE_PAIR: 74, // u8 + u8 (C143) — record-only
  JOIN_ROOM: 76, // manual (password first), invite (raw 0x5A), type128 (0x5B)
  AUTO_JOIN: 77, // 找空房: count + choices + joinType (C122)
  LEAVE_ROOM: 78,
  CREATE_ROOM: 80,
  ROOM_FIELD: 83, // Prepare room field modify (match-lifecycle §1)
  READY: 85, // Ready flag + eventCacheStamp (r83 correction: 85, not 114)
  DETAIL_OR_MAP_CHANGE: 86, // dual shape keyed on body length (C122)
  CHAR_SEL: 87, // char-select broadcast request
  CHAR_SEL_CHOICE: 88, // char selection set
  SLOT_CFG: 89, // Prepare AI/strategy slot config u8×4 (C134) — record-only
  SLOT_TOGGLE: 90, // open/close request
  KICK: 91, // kick/ban request (full target playerKey)
  BAN_VOTE: 92, // vote agree/disagree (r92; 112 is the S→C prompt)
  START: 93, // Start (r83 correction: 93, not 115)
  TITLE_REQ: 94, // chat-cmd /rt(방제) title-only change: str, leader-only (C132)
  PRACTICE_SLOT: 96, // Practice slot toggle u8×2, cmds 3600/3700 (C134) — record-only
  CHAT_SEND: 97, // chat message: str text; rate-limit is client-side (C133)
  MARKET_STATE: 98, // UserMarket state announce u8 0/1 (C135) — record-only
  USER_PAGE_A: 64, // CUserMap page request u16 index → S→C 72 fills list A (C136) — record-only
  USER_PAGE_B: 79, // CUserMap page request u16 index → S→C 69 fills list B (C136) — record-only
  ITEM_STATE: 99, // slot item-state list: u8 slot, u16 n, n×u32×3 (C137) — record-only
  EXCHANGE_ACTION: 100, // CExchangeStage action u8 kind 1/2/5 (C138) — record-only
  SHOP_PASS: 101, // CShopNexonPassCheckDlg submission str (C138) — record-only
  MYPAGE_CMD: 103, // CMyPageDialog cmd u8×2 (C139) — record-only; S→C 103 = SET_PLAYER, unrelated
  ADMIN_POPUP: 104, // CAdminPopupDlg option u16+u32+u8 (C139) — record-only; S→C 104 = REMOVE_PLAYER
  USER_RESTRICT: 105, // CUserRestrictDlg Enter/OK str+u16+u8+str+u8 (C139) — record-only; S→C 105 = SLOT_UPDATE
  GAME_SPAWN: 126, // 4×u8 record-only notice (C37)
  EVENT_148: 148, // u8 event, u32 elapsedMs, u8 managerAttr (gameplay §2.3)
  EVENT_150: 150, // u8 event (gameplay §2.3)
  LIST_QUERY: 32, // u8 count + count×(str,u8,u32) key-dialog query (C123) — record-only
  LADDER_WAIT: 120, // empty ladder request → reply S→C 120 (C127)
  LADDER_CANCEL: 121, // empty ladder cancel → reply S→C 121 (C127)
  SETTLE_ACK: 151, // empty Prepare-entered announce (C130) — record-only
  RETURN_REQ: 156, // u16×3 return request → S→C 151+156 (C129)
  STATE_REPORT: 326, // u8,u8 state report (C126) — record-only, S→C 326 cfg(25)=0
  LIST_ACK: 363, // u32 len + blob list ack (C125) — record-only
  BACK_SQUARE: 368, // empty return-to-Square notice (C131) — record-only
} as const;
