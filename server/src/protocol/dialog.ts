// Dialog submission packets (C→S 103 / 104 / 105, C139) — the PUserInfoResult
// "頁面後續命令" family's dialog-driven side (L13). All three are Base-phase,
// record-only: no S→C counterpart exists for any of them in the receive index
// or the CStage dispatch matrix, and the dialogs' business purpose beyond the
// wire shape is unevidenced offline.
//
// DIRECTION CLARITY (bidirectional same-number, unrelated semantics):
//   C→S 103 = CMyPageDialog command (u8×2)   — our S2C 103 = SET_PLAYER (room slot).
//   C→S 104 = CAdminPopupDlg option (u16+u32+u8) — our S2C 104 = REMOVE_PLAYER.
//   C→S 105 = CUserRestrictDlg submit (str+u16+u8+str+u8) — our S2C 105 = SLOT_UPDATE.
// The C2S and S2C opcode tables are separate objects; registering these
// handlers does not touch the room snapshot builders.
import { decodeString, readScalar, type Reader } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

export interface MyPageCmd103 {
  /** First u8 — written from *(this+123968) (a dialog buffer index). */
  a: number;
  /** Second u8 — written from this+43 (sub_438C73 copy). */
  b: number;
}

/** C→S `103` — CMyPageDialog::sub_593DFD: `u8(+123968), u8(+43)` (send-index
 *  L363262). The fn is a CMyPageDialog vtable virtual (1 PE pointer-ref, no
 *  direct calls) — the exact dialog action that fires it is L13 residual. */
export function decodeMyPageCmd103(r: Reader, degree: Degree): MyPageCmd103 {
  return { a: readScalar(r, 1, degree), b: readScalar(r, 1, degree) };
}

export interface AdminPopup104 {
  /** u16 from this+528 — dialog sequence/echo field. */
  seq: number;
  /** u32 from this+532 — dialog value field. */
  value: number;
  /** u8 option index — the handler loop matches a 4-entry (stride-16) table
   *  and sends v8 ∈ 0..3 (>=4 → early return without TX). */
  option: number;
}

/** C→S `104` — CAdminPopupDlg option pick (sub_4E1D7C, L200517): the dialog's
 *  message handler runs vtable+72 (close) first, matches `*(this+127)` records
 *  via sub_46E502, then TX with the matched index. */
export function decodeAdminPopup104(r: Reader, degree: Degree): AdminPopup104 {
  return {
    seq: readScalar(r, 2, degree),
    value: readScalar(r, 4, degree),
    option: readScalar(r, 1, degree),
  };
}

export interface UserRestrict105 {
  /** str from this+7652 (sub_443A4C getter inlined). */
  s1: string;
  /** u16 param(17, default 0). */
  x: number;
  /** u8 param(1, default 1). */
  y: number;
  /** str from sub_443A55(this, 0). */
  s2: string;
  /** u8 param(0, default 0). */
  z: number;
}

/** C→S `105` — CUserRestrictDlg submission (sub_488713, L127223). Fired from
 *  the dialog's virtuals: WM_KEYDOWN/13 (Enter) in sub_488C21, or button id 1
 *  (OK) in sub_488C52 (cfg(32) gates the id-10001 branch instead). */
export function decodeUserRestrict105(r: Reader, degree: Degree): UserRestrict105 {
  return {
    s1: decodeString(r, degree),
    x: readScalar(r, 2, degree),
    y: readScalar(r, 1, degree),
    s2: decodeString(r, degree),
    z: readScalar(r, 1, degree),
  };
}
