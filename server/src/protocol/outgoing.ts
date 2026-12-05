import { Writer } from './table.ts';

/**
 * Server -> client packet encoders.
 *
 * Every layout below comes from docs/02 §4-A and the handler bodies that read
 * them.  Ids whose reader is still only partially mapped get the minimum the
 * client needs to take a branch (usually one status byte) — they are listed in
 * docs/03-server-design.md §"未知欄位".
 */

/** id 4 — login result (`CLoginStageChina::sub_5CFA34` reads a u8 selector). */
export function loginResult(status: number): Uint8Array {
  return new Writer(true).u8(status).finish();
}

/** id 7 — version / connect check (`CSelectServerStage::sub_5D7652`). */
export function versionCheck(status: number, version: number, port: number): Uint8Array {
  return new Writer(true).u8(status).u32(version).u16(port).finish();
}

/**
 * id 10 — chat line (`CChatStage` path).  Reader is `str16`-ish: the client
 * prints the message verbatim, so one str16 is always safe.
 */
export function chat(message: string): Uint8Array {
  return new Writer(true).str(message).finish();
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
