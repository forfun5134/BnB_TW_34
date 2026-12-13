// Profile / dialog / window command codecs (C144 evidence) — eleven
// record-only C→S messages gathered around the profile managers, quest
// window and page switcher. No S→C counterpart is evidenced for any.
//
// Family map (all verified at the build sites):
//   29  CNexonClubDlg Enter/7002 submit — `str id, str pw` where the second
//       str is the plain password or its MD5 hex digest gated by
//       sub_655101(64)=flag(64) (TW region=8 → flag(64)=0 → plain; same
//       gate as C→S 45). One-shot: sets this+371=1 after send.
//   37  server-list upload — `u8 mode, u8 n, n×(str name, u32 id), u8 b,
//       u32 c` (dword_8D1810 registry; send-index's flat reading was lossy).
//   321 empty tail sent by the same builder right after 37 when mode==2.
//   43  CQuestWnd row action — `u8 state, u32 questId, u32 row` (row<20;
//       marks this+18*row+116=1). 44 = CQuestWnd button 263/264 —
//       `u8 state, u32 questId, u32 isBtn1052` (same this+304 byte).
//   65  profile upload (sub_598BB3, 9 fields) gated by vtable+148 && sub_59665D;
//       295 = conditional 2-field tail (same packet buffer) when
//       sub_595A5F(this+50076).
//   292 PUserInfoResult follow-up (CGameServerPacketHandler::sub_4DDDCB) —
//       `str` profile field copied from the incoming record (this+3928);
//       its write of this+4144 feeds 65's u8(+4144) on the same object.
//   293/68/296 triple-send inside sub_58D1EB (page activation from
//       sub_59521E case5): all three carry the SAME `str` page id
//       (this+3069); 296 additionally gated by this+3065==0. C→S 68's
//       second sender refines C143 (chat sub_4CC4B0 remains the first).
//   320 sub_57780C stdcall — single `u8` (page-switch byte from
//       sub_59521E's this+30992).
import { Reader, decodeString, readScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** C→S `29` — `str id, str pw-or-md5` (TW: plain; flag(64)=0). */
export function decodeNexonClub29(
  r: Reader, degree: Degree,
): { id: string; secret: string } {
  return { id: decodeString(r, degree), secret: decodeString(r, degree) };
}

/** C→S `37` — `u8 mode, u8 n, n×(str,u32), u8 b, u32 c`. */
export function decodeServerList37(
  r: Reader, degree: Degree,
): { mode: number; entries: { name: string; id: number }[]; b: number; c: number } {
  const mode = readScalar(r, 1, degree);
  const n = readScalar(r, 1, degree);
  const entries: { name: string; id: number }[] = [];
  for (let i = 0; i < n; i++) {
    entries.push({ name: decodeString(r, degree), id: readScalar(r, 4, degree) });
  }
  return { mode, entries, b: readScalar(r, 1, degree), c: readScalar(r, 4, degree) };
}

/** C→S `43` — `u8 state, u32 questId, u32 row`. */
export function decodeQuestRow43(
  r: Reader, degree: Degree,
): { state: number; questId: number; row: number } {
  return {
    state: readScalar(r, 1, degree),
    questId: readScalar(r, 4, degree),
    row: readScalar(r, 4, degree),
  };
}

/** C→S `44` — `u8 state, u32 questId, u32 isBtn1052`. */
export function decodeQuestBtn44(
  r: Reader, degree: Degree,
): { state: number; questId: number; isBtn1052: number } {
  return {
    state: readScalar(r, 1, degree),
    questId: readScalar(r, 4, degree),
    isBtn1052: readScalar(r, 4, degree),
  };
}

/** C→S `65` — nine fields: `u8, str, str, u8, str, u8, str, str, u8`. */
export function decodeProfile65(
  r: Reader, degree: Degree,
): { a: number; s1: string; s2: string; b: number; s3: string; c: number; s4: string; s5: string; d: number } {
  return {
    a: readScalar(r, 1, degree),
    s1: decodeString(r, degree),
    s2: decodeString(r, degree),
    b: readScalar(r, 1, degree),
    s3: decodeString(r, degree),
    c: readScalar(r, 1, degree),
    s4: decodeString(r, degree),
    s5: decodeString(r, degree),
    d: readScalar(r, 1, degree),
  };
}

/** C→S `292` — single `str` profile field. */
export function decodeProfileField292(r: Reader, degree: Degree): { value: string } {
  return { value: decodeString(r, degree) };
}

/** C→S `293` — single `str` page id. */
export function decodePageActivate293(r: Reader, degree: Degree): { page: string } {
  return { page: decodeString(r, degree) };
}

/** C→S `295` — `u8, str` conditional profile tail. */
export function decodeProfileTail295(
  r: Reader, degree: Degree,
): { a: number; value: string } {
  return { a: readScalar(r, 1, degree), value: decodeString(r, degree) };
}

/** C→S `296` — single `str` page id (this+3065==0 gate). */
export function decodePageActivate296(r: Reader, degree: Degree): { page: string } {
  return { page: decodeString(r, degree) };
}

/** C→S `320` — single `u8`. */
export function decodePageByte320(r: Reader, degree: Degree): { value: number } {
  return { value: readScalar(r, 1, degree) };
}

/** C→S `321` — empty tail after 37 when mode==2. */
export function decodeServerListTail321(
  _r: Reader, _degree: Degree,
): Record<string, never> {
  return {};
}
