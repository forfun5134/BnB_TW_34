import { Writer } from './table.ts';
import { smartBody, smartBodyDeflated, smartStream } from './cistream.ts';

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

/**
 * id 12 — server-list update (`sub_5CDCEE`).
 *
 * `CMultiServer` compares the local table length against `u16 count` and, only
 * on a match, reads `count` more `u16`s and stores them one by one.  Sending a
 * wrong count is therefore a no-op rather than a crash, but it also does nothing
 * useful, so always send the real length.
 */
export function serverListUpdate(values: number[]): Uint8Array {
  const w = new Writer(true).u16(values.length);
  for (const v of values) w.u16(v);
  return w.finish();
}

/** id 12 — single-entry convenience wrapper. */
export function serverListEntry(value: number): Uint8Array {
  return serverListUpdate([value]);
}

/** id 50 — select-server tick (`sub_4DBDE4` reads exactly one u32). */
export function selectServerStatus(status: number): Uint8Array {
  return new Writer(true).u32(status).finish();
}

/**
 * id 73 — `PUserInfoResult` (size 0x25C).  The full layout is version-gated,
 * so the safe packet is `u32 count = 0` (docs/00 §3).
 */
export function userInfoEmpty(): Uint8Array {
  return new Writer(true).u32(0).finish();
}

/**
 * id 186 — `PTimebombServer` (typed packet, reader `sub_43852F`):
 * `u32 kind`, plus a second `u32` only when kind is 2 or 3.
 */
export function timebomb(kind: number, extra = 0): Uint8Array {
  const w = new Writer(true).u32(kind);
  if (kind === 2 || kind === 3) w.u32(extra);
  return w.finish();
}

/**
 * id 39 — notice text (`sub_5CF04C`, `Client_NoticeMsg`).
 *
 * The handler reads the payload with `sub_722A70` into a CISmartStream and then
 * `sub_724C30` (u32 length + bytes) for the string.  So the payload is a
 * smart-stream *container*, not a bare str16 — a str16 here makes the client
 * throw "[CISmartStream::SetBuffer] wrong magic number".
 */
export function notice(text: string, deflate = false): Uint8Array {
  const body = deflate
    ? smartBodyDeflated(new TextEncoder().encode(text))
    : smartBody(new TextEncoder().encode(text));
  return smartStream(body);
}

/** id 11 — session notice: same container, different handler (`sub_5CF0D6`). */
export function sessionNotice(body: Uint8Array): Uint8Array {
  return smartStream(body);
}

/** id 65/66/67/… — small "request accepted" style packets: u16 id + u8 status. */
export function ackU16(pid: number, status: number): Uint8Array {
  void pid;
  return new Writer(true).u16(0).u8(status).finish();
}
