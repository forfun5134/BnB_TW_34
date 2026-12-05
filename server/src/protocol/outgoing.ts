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
 * The handler reads one `u8` and walks a subtraction chain; the values map to:
 *
 * | status | client behaviour |
 * |---|---|
 * | 0 | success (character list follows, see `loginSuccess`) |
 * | 1 | ErrLoginNotRegistered — back to the login form |
 * | 2 | ErrLoginAlready — shows the still-active character, then disconnects |
 * | 3 | ErrLoginUnknown (generic failure) |
 * | 4 | connection forbidden — reads `u8, u16, u16` (`until` date) |
 * | 5 | new-user dialog — reads `u8 n` + n×`u8` |
 * | 6 | nothing (silently ignored) |
 * | 7 | ErrWrongReservedPwd |
 */
export const LOGIN_STATUS = {
  OK: 0,
  NOT_REGISTERED: 1,
  ALREADY: 2,
  UNKNOWN: 3,
  FORBIDDEN: 4,
  NEW_USER: 5,
  IGNORED: 6,
  WRONG_RESERVED_PWD: 7,
} as const;

export function loginResult(status: number): Uint8Array {
  return new Writer(true).u8(status).finish();
}

/** id 4 status 4 — "connection forbidden" (optionally until a date). */
export function loginForbidden(until = 0, untilTime = 0): Uint8Array {
  return new Writer(true).u8(LOGIN_STATUS.FORBIDDEN).u8(0).u16(until).u16(untilTime).finish();
}

/** id 4 status 5 — the client should open its new-user dialog. */
export function loginNewUser(options: number[]): Uint8Array {
  const w = new Writer(true).u8(LOGIN_STATUS.NEW_USER).u8(options.length);
  for (const o of options) w.u8(o);
  return w.finish();
}

export interface CharacterInfo {
  id: number;
  level: number;
  name: string;
  /** secondary strings: guild / title / pet, in wire order */
  extra?: [string, string, string];
}

/**
 * id 4 status 0 — login success, as read by `sub_5CFA34` (offset 410908+).
 *
 * Verified read order (only the `status == 0` branch, and only the reads the
 * client makes unconditionally or behind version gates we can satisfy with
 * zeros):
 *
 * ```
 * [u8 a, u8 b]                    // only when the client's version >= 5
 * u8  c                           // dword_8D1AC0 + 88
 * u16 serverIndex                 // -> dword_8D1790
 * str16 accountName
 * u8  n                           // character count
 * n × {
 *   u32   id
 *   u32   skin                  // second identity the client stores separately
 *   str16 name
 *   str16 guild
 *   str16 title
 *   u8    flag                  // -> CLocalUserInfo+...f[0]
 *   str16 partner
 *   u32   level
 *   u8    sub                   // -> sub_5CD8AE
 *   u16   unknown               // -> sub_676A5F
 *   u8    slot                  // -> sub_676A06
 *   [u16, u16]                  // only when version >= 30  (sub_4DC7EC / sub_4DC7A6)
 *   u32   tail                  // -> sub_6623E7
 * }
 * u8  d                           // dword_8D1790 + 292
 * [version >= 8 payload]          // sub_6631A6: u32 n2 + n2×(u32,u16,u8,str16,u8)
 * u8  e                           // + 368
 * u16 f                           // + 512
 * ```
 *
 * Because the version gates are driven by `init.xml`, the server sends the
 * *lowest* variant (all gate bytes 0) — that is what the client reads when its
 * version table is absent, and it keeps the packet short and unambiguous.
 */
export function loginSuccess(
  serverIndex: number,
  accountName: string,
  characters: CharacterInfo[],
): Uint8Array {
  const w = new Writer(true);
  w.u8(0);                       // version >= 5 gate, left closed
  w.u8(0);                       // dword_8D1AC0 + 88
  w.u16(serverIndex);
  w.str(accountName);
  w.u8(characters.length);
  for (const c of characters) {
    w.u32(c.id);
    w.u32(c.id);                 // skin
    w.str(c.name);
    w.str(c.extra?.[0] ?? '');   // guild
    w.str(c.extra?.[1] ?? '');   // title
    w.u8(0);
    w.str(c.extra?.[2] ?? '');   // partner
    w.u32(c.level);
    w.u8(0);
    w.u16(0);
    w.u8(0);
    w.u32(0);
  }
  w.u8(0);                       // dword_8D1790 + 292
  w.u8(0);                       // version >= 8 payload left empty
  w.u8(0);                       // + 368
  w.u16(0);                      // + 512
  return w.finish();
}

/**
 * id 4 status 0 — the *variant* the retail client shows a character picker
 * with.  Identical to `loginSuccess` except that the version >= 5 gate is open,
 * which makes the client read two extra bytes right after the status byte.
 * Use it only against a client whose init.xml declares version >= 5.
 */
export function loginSuccessV5(
  serverIndex: number,
  accountName: string,
  characters: CharacterInfo[],
  a = 0,
  b = 0,
): Uint8Array {
  const plain = loginSuccess(serverIndex, accountName, characters);
  const out = new Uint8Array(plain.length + 2);
  // status byte (masked) is at 0; insert the two gated bytes after it
  out[0] = plain[0];
  out[1] = (a ^ 0x5a) & 0xff;
  out[2] = (b ^ 0x5a) & 0xff;
  out.set(plain.subarray(1), 3);
  return out;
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

/**
 * id 7 — "may I enter this server?" (`CSelectServerStage::sub_5D7652`).
 *
 * Only the success branch reads more than the status byte: case 14 does
 * `sub_7236A0(a2, Str)` — a str16 — before showing its message, so status 14
 * alone leaves the client reading a string that is not there.  Every other
 * status stops after the u8.
 */
export function serverStatus(status: number, message = ''): Uint8Array {
  const w = new Writer(true).u8(status);
  if (status === SERVER_STATUS_OK) w.str(message);
  return w.finish();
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
 * id 20 — one chat line, the CSessionStage form (`sub_4D1115`).
 *
 * Not to be confused with id 30 (above), which is the CChatStage batch form.
 * This one carries a single line plus a per-line flag:
 *
 *   str16 text, u8 flag
 *
 * and a *second* `str16` only when `text` starts with `//` **and** the client
 * has more bytes buffered (`sub_44CEC8(Str, "//") && a2[6] > a2[7]`). The
 * second string replaces the first, so it is not an extra field to always send
 * — a line that begins with `//` is a client-side command, and sending one with
 * trailing bytes would silently change what the client displays.
 *
 * Flags seen: `sub_6F4FD0(0xFF,0xD8,0)` is picked when the flag is non-zero,
 * i.e. the flag selects a different text colour.
 *
 * The dispatch address is a thunk (`sub_4D91B3` = `jmp 0x4D1115`); the
 * CChatStage table names `sub_4D1115` for the same id, which is how the
 * resolution was confirmed twice over.
 */
export function chatLineRaw(text: string, flag = 0): Uint8Array {
  if (text.startsWith('//')) {
    // A command line would make the client read a second str16 we did not send.
    throw new Error('id 20: a line starting with // makes the client read a second str16');
  }
  return new Writer(true).str(text).u8(flag).finish();
}

/**
 * id 12 — per-server status list (`sub_5CDCEE`).
 *
 * `CMultiServer` compares its own entry count against `u16 count` and, only on
 * an exact match, reads `count` more `u16`s, one per server, and stores each
 * into that server's state cell (`sub_65CFDB` -> `sub_438C73(this+3*i+6149)`).
 * A wrong count is a silent no-op, so `count` must equal the number of servers
 * the client already knows about; `values[i]` is server i's state.
 */
export function serverListUpdate(values: number[]): Uint8Array {
  const w = new Writer(true).u16(values.length);
  for (const v of values) w.u16(v);
  return w.finish();
}

/**
 * id 10 — the whole server list, as a `channel2_??.ssd` smart-stream.
 *
 * `sub_65D2A1` -> `sub_65CE39` reads `u8 haveData`; when it is non-zero the
 * payload continues with a CISmartStream that is decoded and then *written to
 * disk* as `channel2_??.ssd`.  Sending `u8 0` instead makes the client fall
 * back to reading that file — which is the only safe thing a server can do
 * without knowing the file format.  Hence: prefer `u8 0`.
 */
export function serverListAbsent(): Uint8Array {
  return new Writer(true).u8(0).finish();
}

/** id 12 — single-entry convenience wrapper. */
export function serverListEntry(value: number): Uint8Array {
  return serverListUpdate([value]);
}

/**
 * id 50 — per-player slot state (`sub_4DBDE4`).
 *
 * The handler reads **two** u32s: `index` (must be 0 or 1 — slot 0/1 of the
 * player list) and `value`, which `sub_676B6D` stores into that slot.  The
 * earlier "one u32" reading was wrong: a single u32 leaves the second read at
 * zero, which happens to map to slot 0/value 0, so it looks harmless but never
 * updates the right slot.
 */
export function selectServerStatus(index: number, value: number): Uint8Array {
  return new Writer(true).u32(index).u32(value).finish();
}

/**
 * id 73 — `PUserInfoResult` (size 0x25C).  The full layout is version-gated,
 * so the safe packet is `u32 count = 0` (docs/00 §3).
 */
export function userInfoEmpty(): Uint8Array {
  return new Writer(true).u32(0).finish();
}

/** Everything one character selection needs. Optional fields default to 0. */
export interface UserInfoEntry {
  name: string;
  level: number;
  /** slot / class-ish index the client stores at offset 32 */
  index: number;
  guild: string;
  title: string;
  partner: string;
}

/**
 * id 73 with `count = 1` and one full record — the layout from `sub_4374A5`
 * (docs/02 §3.1.2), in wire order.
 *
 * Version gates are exercised the "closed" way: the string at #9 is omitted
 * (`sub_655101(4)` false), the 10-entry block at #20 is omitted (version < 8)
 * and the trailing u32 pair (#35) is omitted (version < 30).  That makes the
 * record 175 bytes instead of 604.  A *shorter* record is safe — the reader
 * stops when the payload ends — while a longer one would leave the client
 * reading bytes we never sent.
 *
 * Order below follows the table exactly; do not "tidy" it into struct order —
 * the offsets jump around because the reader writes into named fields.
 */
export function userInfoSingle(e: UserInfoEntry): Uint8Array {
  const w = new Writer(true);
  w.u32(1);            // #1 count
  w.u32(0);            // #2 status (0 = not the #3 variant)
  w.str(e.name);       // #4  a1+17
  w.u8(0);             // #5  a1+35
  w.str(e.guild);      // #6  a1+109
  w.str(e.partner);    // #7  a1+103
  w.u8(e.index);       // #8  a1+102
  for (let i = 0; i < 6; i++) w.u32(0);  // #10
  w.u8(0);             // #11
  w.u32(0);            // #12
  w.str(e.title);      // #13
  w.u16(0);            // #14
  w.str('');           // #15
  w.u32(0);            // #16
  w.u32(0);            // #17
  w.u8(0);             // #18
  for (let i = 0; i < 7; i++) w.u32(0);  // #19
  w.u32(0);            // #21
  w.u32(0);            // #22
  w.str('');           // #23
  w.u16(0);            // #24
  w.str('').str('').str('');  // #25
  w.u32(0).u32(0);     // #26
  w.u32(0).u32(Math.max(1, e.level)).u8(0); // #27 (middle u32 carries the level)
  w.u32(0);            // #28 (0 -> the extra four u32 are not read)
  w.u32(0);            // #29
  w.u32(0);            // #30
  w.u8(0);             // #31
  w.str('');           // #32
  w.u32(0);            // #33
  w.str('').str('');   // #34
  // #35 is version >= 30 only, and it is a u32 PAIR - not a level field. The
  // level reaches the client through #27's middle u32; inventing a trailing
  // u32 here would be one field too many.
  return w.finish();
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
  // Stored (flag 0) is valid: sub_7238D0 memcpy()s `rest - 1` bytes verbatim
  // when the flag is 0 and never calls inflate.  Compression only buys size.
  const body = deflate
    ? smartBodyDeflated(new TextEncoder().encode(text))
    : smartBody(new TextEncoder().encode(text));
  return smartStream(body);
}

/**
 * id 43 — reply to "is this account name free?" (`sub_5CE66D`).
 *
 *   status 0 ErrIdOk        -> the client reads a second u8 (the flag it passes
 *                              to sub_4B7B44) and continues registration
 *   status 1 ErrAlreadyId   -> "account exists"
 *   status 2 ErrInCheckingId-> "check failed"
 *
 * Only status 0 has a payload after the status byte.
 */
export function checkIdResult(status: number, okFlag = 1): Uint8Array {
  const w = new Writer(true).u8(status);
  if (status === 0) w.u8(okFlag);
  return w.finish();
}

/**
 * id 45 — registration message (`sub_5CEC84`).
 *
 * The client reads `u8 status` unconditionally, then three `str16`s **only when
 * status is 2** (`INCOMING[45].require === 1`).  Sending the strings for any
 * other status leaves them unread, which is harmless but pointless; omitting
 * them for status 2 leaves the client reading past the payload.
 */
export function registrationMessage(status: number, a = '', b = '', c = ''): Uint8Array {
  const w = new Writer(true).u8(status);
  if (status === 2) w.str(a).str(b).str(c);
  return w.finish();
}

/** id 44 — reply to "register this account" (`sub_5CE8B9`): status only. */
export function registerResult(status: number): Uint8Array {
  return new Writer(true).u8(status).finish();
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

/**
 * Server -> client packets that carry no payload at all.
 *
 * `incoming2.json` shows these ids with an empty field list because their
 * handler reads nothing from the packet: `sub_5D81AD` (id 15) only builds a
 * message box, and ids 103/136/257/323 etc. are pure stage transitions.  An
 * empty payload is therefore the complete, correct packet — there is no
 * missing field to agonise over.
 *
 * Each entry below was confirmed by reading the handler body *and everything it
 * calls* and finding no `sub_7228C0`/`sub_722920`/`sub_723xxx` call at all.
 * The callee walk is not optional: six ids used to be on this list because the
 * body itself was silent, while the callee read the whole payload —
 *  10 -> sub_65CE39 (u8 + CISmartStream), 78 -> sub_649EB8 (u32 n + rows),
 *  81/262 -> sub_617874 (u32 n + rows), 261 -> sub_577CA3 (u8),
 *  283/286 -> sub_5DD7C6 / sub_5DD92F (u16 n + rows), 266 -> read by its caller
 * — and sending any of them empty would have been the id-7 failure mode again.
 *
 * Ids such as 13/76/103/136 also show an empty field list in `incoming2.json`,
 * but their handler is `inline`/`vtbl+N`, i.e. no recovered body, so for those
 * "reads nothing" is *unknown*; they stay out.  20 is out for a different
 * reason: the dispatch names sub_4D91B3, which has no definition anywhere in
 * the dump, so there is nothing to inspect.
 *
 * `signal()` therefore also rejects any id that is not on this list, so the
 * unverified ones cannot be sent by accident.
 */
export const SIGNAL_ONLY: readonly number[] = [
  15, 153, 320, 363, 365, 366, 367,
];

/**
 * id 328 — user-market operation result (`u8 ok, u8 detail, u16 code, u8 n`).
 *
 * Sent in answer to several market requests (284/285/286/288).  The client's own
 * strings say what the leading `u8` means: it prints "UMSuccess…" for a non-zero
 * status ("UMSuccessRegisterItemToMarket", "UMSuccessStopSelling",
 * "UMSuccessBuyItem") and "UMCannotConnectToUserMarket" otherwise.  So 0 is the
 * failure wording, not a neutral ack — answering 0 would tell the player the
 * market is unreachable.
 *
 * The trailing `u8` is always read (sub_5DD930 family) and is the row count of
 * whatever list follows, so 0 closes the packet.
 */
export function marketResult(ok = 1, detail = 0, code = 0): Uint8Array {
  return new Writer(true).u8(ok).u8(detail).u16(code).u8(0).finish();
}

/**
 * id 98 — a single market/shop status byte (`u8`), the answer to 280.
 *
 * `sub_7228C0` is the only read, so exactly one byte.  0 is the neutral
 * "nothing to report" value.
 */
export function statusByte(v = 0): Uint8Array {
  return new Writer(true).u8(v).finish();
}

/** An empty payload for a `SIGNAL_ONLY` id.  Throws if the id is not one. */
export function signal(pid: number): Uint8Array {
  if (!SIGNAL_ONLY.includes(pid)) {
    // Guarding rather than trusting: sending an empty payload for an id whose
    // reader expects fields is exactly the bug class that broke id 7.
    throw new Error(`id ${pid} is not a signal-only packet`);
  }
  return new Uint8Array(0);
}

/**
 * id 190 — `sub_4D9264`, read shape `u8`.
 *
 * The single byte selects an entry in a client-side table
 * (`sub_62B617(dword_8D1814, v1, 1)`), i.e. a "which mode" selector, not a
 * count or a flag pair.
 */
export function sessionMode(mode: number): Uint8Array {
  return new Writer(true).u8(mode).finish();
}

/**
 * id 135 — `sub_4D921F`, fixed 8 rows of `{u8, u8}`.
 *
 * The loop bound is the literal 8 (`for (i = 0; i < 8; ++i)`), so there is no
 * count byte; each row writes two independent state bytes for table slot `i`.
 */
export function sessionSlots(rows: readonly (readonly [number, number])[]): Uint8Array {
  const w = new Writer(true);
  for (let i = 0; i < 8; i++) {
    const row = rows[i];
    w.u8(row ? row[0] : 0).u8(row ? row[1] : 0);
  }
  return w.finish();
}
