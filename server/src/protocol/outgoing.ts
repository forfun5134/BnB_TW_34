import { Writer } from './table.ts';

/**
 * Server -> client packet encoders.
 *
 * Every layout below comes from docs/02 §4-A and the handler bodies that read
 * them.  Ids whose reader is still only partially mapped get the minimum the
 * client needs to take a branch (usually one status byte) — they are listed in
 * docs/03-server-design.md §"未知欄位".
 */

/**
 * id 4 — login result (`CLoginStageChina::sub_5CFA34`).
 *
 * Status byte first: 0 = ok, 1 = ErrLoginNotRegistered, 2 = ErrLoginAlready,
 * 3 = ErrLoginUnknown (the rest of the chain maps to connection-forbidden /
 * reserved-password dialogs).
 */
export function loginResult(status: number): Uint8Array {
  return new Writer(true).u8(status).finish();
}

export interface CharacterInfo {
  id: number;
  level: number;
  name: string;
  /** secondary strings: guild / title / pet, in wire order */
  extra?: [string, string, string];
}

/**
 * id 4 status 0 — the full login success payload (0x5CFA34 @ 410908-411050).
 *
 * ```
 * u8  flag                     (only when version >= 5: two more u8s first)
 * u8  ...
 * u16 serverIndex
 * str16 accountName
 * u8  characterCount
 * characterCount × {
 *   u32 id, u32 skin, str16 name, str16 a, str16 b, u8 c, str16 d,
 *   u32 e, u8 f, u16 g, u8 h, (u16, u16 when version >= 30), u32 i
 * }
 * u8  ..., (version >= 8 extras), u8 ..., u16 ...
 * ```
 *
 * Only the stable part is emitted here: sending a character list with all
 * optional tails zeroed keeps the client's reads in sync for any version.
 */
export function loginSuccess(
  serverIndex: number,
  accountName: string,
  characters: CharacterInfo[],
): Uint8Array {
  const w = new Writer(true);
  w.u8(0);                       // flag / country byte
  w.u8(0);                       // dword_8D1AC0 + 88
  w.u16(serverIndex);
  w.str(accountName);
  w.u8(characters.length);
  for (const c of characters) {
    w.u32(c.id);
    w.u32(c.id);                 // "skin" — the client stores it separately
    w.str(c.name);
    w.str(c.extra?.[0] ?? '');
    w.str(c.extra?.[1] ?? '');
    w.u8(0);
    w.str(c.extra?.[2] ?? '');
    w.u32(c.level);
    w.u8(0);
    w.u16(0);
    w.u8(0);
    w.u32(0);
  }
  w.u8(0);                       // dword_8D1790 + 292
  w.u8(0);                       // + 368
  w.u16(0);                      // + 512
  return w.finish();
}

/**
 * id 7 — server-selection result (`CSelectServerStage::sub_5D7652`).
 *
 * The handler reads exactly one u8 and switches on it:
 *   0 ErrCannotConnect     2 PremiumRecommend   4 ErrVersionMisMatch
 *   5 ErrServerNotActive  11 ErrCheckingServer  12 AdultOnlyCh
 *  13 NexClubRegNotice    14 (ok / proceed)    15 TournamentAlreadyStarted
 *  16 2PCannotEnterTournament
 * Status 14 is the one that lets the client continue.
 */
export const SERVER_STATUS_OK = 14;

export function serverStatus(status: number): Uint8Array {
  return new Writer(true).u8(status).finish();
}

/**
 * id 30 — chat / event log batch (`CChatStage::sub_4CBCAD`).
 *
 * The handler reads `u16 count` and then `count` `str16` lines, appending each
 * one to the chat log and finishing with "--- end of events ---".  That makes
 * this the packet that actually draws text, unlike the base-chain ids that only
 * carry numeric lists.
 */
export function chatLines(lines: string[]): Uint8Array {
  const w = new Writer(true).u16(lines.length);
  for (const line of lines) w.str(line);
  return w.finish();
}

/** Convenience wrapper for the common single-line case. */
export function chat(message: string): Uint8Array {
  return chatLines([message]);
}

/** id 12 — server list / session notice: single u16 (`sub_5CDCEE`). */
export function serverListEntry(kind: number, value: number): Uint8Array {
  return new Writer(true).u16(kind).u16(value).finish();
}

/** id 50 — select-server tick (`CSelectServerStage` reads one u32). */
export function selectServerStatus(status: number): Uint8Array {
  return new Writer(true).u8(status).u32(0).finish();
}

/**
 * id 73 — `PUserInfoResult` (size 0x25C).  The full layout is version-gated,
 * so the safe packet is `u32 count = 0` (docs/00 §3).
 */
export function userInfoEmpty(): Uint8Array {
  return new Writer(true).u32(0).finish();
}

/** id 39 — notice text (`Client_NoticeMsg`), stream payload. */
export function notice(text: string): Uint8Array {
  return new Writer(true).str(text).finish();
}

/** id 65/66/67/… — small "request accepted" style packets: u16 id + u8 status. */
export function ackU16(pid: number, status: number): Uint8Array {
  void pid;
  return new Writer(true).u16(0).u8(status).finish();
}
