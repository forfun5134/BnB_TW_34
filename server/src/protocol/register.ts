// Registration / find-password dialog codec (C142 evidence) — the
// CNewUserDlg / CNewUserDlgChina / CNewUserWithPTDlg / CFindPasswordDlg
// submission family. All six are Base-phase, record-only: this server has no
// registration or password-recovery feature, and no S→C counterpart is
// evidenced for any of them (the dialog flow's replies are L13 residual).
//
// Entry point in the client: login S→C `4` status=5 opens the
// CNewUserDlgChina branch (flows §3), the dialog's Enter/button handlers
// (a2==256&&a3==13, buttons 6001/6010) fire the builders below.
//
// DIRECTION CLARITY: our S2C `4` = LOGIN_REPLY (buildLoginReply) — the C→S `4`
// registration submit is a different message that happens to share the number.
import { Reader, decodeString, readScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';
import { flag } from '../config';

/** C→S `4` variant A (sub_4B1CAE, L159101) — TW profile runs flag(4)=0, so
 *  the channel-name pairs are NOT written. Shapes:
 *    mode 0/1: `u8 mode, str id, u8 flagEq4`
 *    mode 2:   `u8 mode, str id1, u8 flagEq4, str id2, u8 flagEq42`
 *  mode = *(this+5248)!=0 ? 1 : 0, or 2 when *(this+5252)!=0; the trailing
 *  u8 = (this+1748==4) / (this+3640==4) local comparison flags.
 *  flag(4)-ON profiles additionally write a channel name (dword_8D1810[i])
 *  after each id — absent in TW. */
export interface Register4Mode {
  variant: 'mode';
  mode: number;
  ids: string[];
  flags: number[];
}

/** C→S `4` variant B (sub_4B35B1, L160251) — password path fired by dialog
 *  Enter/6010 after the local sub_65AC1A password check ("NotValidPassword"
 *  toast blocks it): `str×5, u8, str×2` where field 4/5 are the dialog's
 *  input strings and the final two strs copy dword_8D1810+1192/+1216
 *  (server-list names); u8 = (this+1812==4). */
export interface Register4Password {
  variant: 'password';
  strs: string[];
  flagEq4: number;
}

export type Register4 = Register4Mode | Register4Password;

/** degree-2 u8 mask = 0x5A — mode bytes 0/1/2 land on the wire as
 *  0x5A/0x5B/0x58 (XOR, so NOT contiguous; the same peek convention as
 *  decodeJoin76's 0x5A/0x5B sentinels). */
const U8_MASK_D2 = 0x5a;
const MODE_WIRE_D2 = new Set<number>([U8_MASK_D2, U8_MASK_D2 ^ 1, U8_MASK_D2 ^ 2]);

/** C→S `4` — dual shape keyed on the first raw byte (exact-consumption
 *  validated; falls back to the password shape). Known residual: a variant-A
 *  first str whose field-coded length byte collides with the mode sentinels
 *  (degree-2 lenLo ∈ {49,50,51}) would be routed to variant A — ids that
 *  long are unevidenced. */
export function decodeRegister4(r: Reader, degree: Degree): Register4 {
  if (degree === 2) {
    const raw = r.buf[r.pos] ?? -1;
    if (MODE_WIRE_D2.has(raw)) {
      const start = r.pos;
      try {
        const mode = readScalar(r, 1, degree);
        const ids: string[] = [decodeString(r, degree)];
        const flags: number[] = [readScalar(r, 1, degree)];
        if (mode === 2) {
          ids.push(decodeString(r, degree));
          flags.push(readScalar(r, 1, degree));
        }
        if (r.remaining === 0) return { variant: 'mode', mode, ids, flags };
      } catch {
        // fall through to password shape
      }
      r.pos = start;
    }
  }
  const strs: string[] = [];
  for (let i = 0; i < 5; i++) strs.push(decodeString(r, degree));
  const flagEq4 = readScalar(r, 1, degree);
  strs.push(decodeString(r, degree), decodeString(r, degree));
  return { variant: 'password', strs, flagEq4 };
}

/** C→S `34` — id pre-check (sub_4B7EB9 L163548 sends u8 0, sub_4B80E3
 *  L163663 sends u8 1): `u8 which, str id`; failure toasts "ErrWrongId" /
 *  "DescID" locally. CNewUserWithPTDlg family. */
export function decodeIdCheck34(
  r: Reader, degree: Degree,
): { which: number; id: string } {
  return { which: readScalar(r, 1, degree), id: decodeString(r, degree) };
}

/** C→S `35` — CNewUserWithPTDlg::sub_4B83F6 (L163788): `str×5, u8, str×2`.
 *  Fields = this+180/+832/+2136 member strings, two dialog inputs, the
 *  (this+1812==4) flag, then copies of dword_8D1810+1192/+1216. */
export function decodeRegister35(
  r: Reader, degree: Degree,
): { strs: string[]; flagEq4: number } {
  const strs: string[] = [];
  for (let i = 0; i < 5; i++) strs.push(decodeString(r, degree));
  const flagEq4 = readScalar(r, 1, degree);
  strs.push(decodeString(r, degree), decodeString(r, degree));
  return { strs, flagEq4 };
}

/** C→S `36` — CNewUserWithPTDlg::sub_4B8FD3 (L164195): `str, str, u8`. */
export function decodeRegister36(
  r: Reader, degree: Degree,
): { s1: string; s2: string; flag: number } {
  return {
    s1: decodeString(r, degree),
    s2: decodeString(r, degree),
    flag: readScalar(r, 1, degree),
  };
}

/** C→S `45` — CFindPasswordDlg::sub_4B0BCB (L158229): `str, str, str` where
 *  the middle str is either the plain password (this+363) or its MD5 hex
 *  digest — the MD5 branch is gated by sub_655101(64) = flag(64) (region mask
 *  API, packet-audit §2), and TW region=8 → flag(64)=0 → plain str. */
export function decodeFindPassword45(
  r: Reader, degree: Degree,
): { s1: string; s2: string; s3: string } {
  return {
    s1: decodeString(r, degree),
    s2: decodeString(r, degree),
    s3: decodeString(r, degree),
  };
}

/** C→S `39` — sub_4BF2DE (L170082): `u8(0)` single byte, next to the
 *  CPermissionMan ctor; the triggering action is L13 residual. */
export function decodePermission39(r: Reader, degree: Degree): { code: number } {
  return { code: readScalar(r, 1, degree) };
}

// Re-exported so the handler can document the TW gate alongside the decoder.
export const FLAG_64 = flag(64);
