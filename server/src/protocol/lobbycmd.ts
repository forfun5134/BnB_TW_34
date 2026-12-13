// Lobby / stage command codecs (C145/C146 evidence) — four record-only
// C→S messages around lobby selection and stage init. No S→C counterpart
// is evidenced for any.
//
//   C→S 67 = lobby list select — `u16 idx, u32 id` from the selected entry
//     (sub_4E3EEB gates: entry idx < this+6759 count, sub_438F32 protected
//     slot check, sub_4E3D63; then vtable+252(this,1)). Second site
//     CLobbyStage::sub_4E70F2 same shape.
//   C→S 81 = server/channel select submit — `u16, u32` from the
//     dword_8D1814 server-info global, then sub_62F96A(dword_8D1AC0, id)
//     sets the SAME pending slot the C→S 12 jump-confirm uses (L08
//     transfer family cross-link); gate sub_4DAC0B(id).
//   C→S 264 = empty stage confirm — cfg(14) on, sub_62132B()==79,
//     sub_62A7BA(global); then sub_62A7AD(global,0) clears the flag.
//   C→S 306 = `u8(0)` burst, one packet per dword_8D1810 list entry —
//     gate cfg(1) on and *(dword_8D189C+188) ∈ {11,12,20} (CStage init
//     path sub_4DCD28; two more sites sub_587D68/sub_5A3A11 send the same
//     single u8(0)).
import { Reader, readScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** C→S `67` — `u16 idx, u32 id`. */
export function decodeLobbySelect67(
  r: Reader, degree: Degree,
): { idx: number; id: number } {
  return { idx: readScalar(r, 2, degree), id: readScalar(r, 4, degree) };
}

/** C→S `81` — `u16, u32` (pending-set family with C→S 12). */
export function decodeSelectSubmit81(
  r: Reader, degree: Degree,
): { a: number; b: number } {
  return { a: readScalar(r, 2, degree), b: readScalar(r, 4, degree) };
}

/** C→S `264` — empty confirm. */
export function decodeStageConfirm264(
  _r: Reader, _degree: Degree,
): Record<string, never> {
  return {};
}

/** C→S `306` — single `u8` (sent once per list entry by the client). */
export function decodeStagePing306(r: Reader, degree: Degree): { value: number } {
  return { value: readScalar(r, 1, degree) };
}
