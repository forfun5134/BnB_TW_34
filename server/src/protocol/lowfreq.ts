// Low-frequency session/lane codecs (C143 evidence) — three unrelated
// record-only C→S messages that share no family:
//
//   C→S 12 = EMPTY jump/transfer confirm. Three TX sites, all "confirm then
//     prep" patterns: sub_4CE82E (L183935 — inside the /go response handler,
//     after the sub_47CC46 dialog confirm, then sub_62F96A(8D1AC0,10) sets
//     pending=10), CLobbyStage::sub_4E325D (L201960 — sub_4DBD68() then
//     ctor12, writes *(8D189C+256)=1, same pending=10), and sub_5EA1E7
//     (L431890 — gated). S→C 12 (SelectServer, spec §3) is a separate
//     server-initiated message; the C→S12→S→C12 pairing is not evidenced.
//
//   C→S 13 = time sync, `u32×3`: timeGetTime(), *(92176C+24), *(92176C+28)
//     (sub_62F4F7, L495937). A 4th u32 (*(this+58)) is gated by cfg(53) —
//     TW initial table (packet-audit §2) has cfg(53)=0 → not written. The
//     send itself is gated by cfg(36)=1 && sub_6214E5() (both true in TW).
//
//   C→S 74 = `u8, u8` (sub_67698A, L560413, stdcall) — sits in the
//     cfg-bit helper cluster (sub_67696E reads this+12*a+56 for a∈{0,1});
//     the business trigger is L13 residual.
import { Reader, readScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** C→S `12` — empty body (no fields to read). */
export function decodeJumpAck12(_r: Reader, _degree: Degree): Record<string, never> {
  return {};
}

/** C→S `13` — `u32×3` (cfg(53)=0 in TW → the optional 4th u32 is absent). */
export function decodeTimeSync13(
  r: Reader, degree: Degree,
): { time: number; a: number; b: number } {
  return {
    time: readScalar(r, 4, degree),
    a: readScalar(r, 4, degree),
    b: readScalar(r, 4, degree),
  };
}

/** C→S `74` — `u8, u8`. */
export function decodeLane74(
  r: Reader, degree: Degree,
): { a: number; b: number } {
  return { a: readScalar(r, 1, degree), b: readScalar(r, 1, degree) };
}
