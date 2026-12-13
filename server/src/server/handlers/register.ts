// Registration / find-password dialog handlers (C142) — record-only: this
// server has no registration or password-recovery feature, and no S→C
// counterpart is evidenced for any of the six C→S messages. The client-side
// flow (login S→C 4 status=5 → CNewUserDlg branch → dialog submit) is
// documented in packet-flows §3; replies are L13 residual.
import { onOpcode } from '../registry';
import {
  decodeFindPassword45,
  decodeIdCheck34,
  decodePermission39,
  decodeRegister35,
  decodeRegister36,
  decodeRegister4,
} from '../../protocol/register';
import {
  decodeNexonClub29,
  decodePageActivate293,
  decodePageActivate296,
  decodePageByte320,
  decodeProfile65,
  decodeProfileField292,
  decodeProfileTail295,
  decodeQuestBtn44,
  decodeQuestRow43,
  decodeServerList37,
  decodeServerListTail321,
} from '../../protocol/profile';

/** C→S `4` — registration submit, dual shape (mode-led / password-led). */
onOpcode(4, (_conn, _opcode, body) => {
  const req = decodeRegister4(body, 2);
  if (req.variant === 'mode') {
    console.log(
      `[register] 4 mode=${req.mode} ids=${req.ids.length} flags=[${req.flags.join(',')}] — recorded, no reply`,
    );
    return;
  }
  console.log(
    `[register] 4 password strs=${req.strs.length} flagEq4=${req.flagEq4} — recorded, no reply`,
  );
});

/** C→S `34` — id pre-check `u8 which, str id`. */
onOpcode(34, (_conn, _opcode, body) => {
  const { which, id } = decodeIdCheck34(body, 2);
  console.log(`[register] 34 which=${which} id="${id}" — recorded, no reply`);
});

/** C→S `35` — CNewUserWithPTDlg submit `str×5, u8, str×2`. */
onOpcode(35, (_conn, _opcode, body) => {
  const { strs, flagEq4 } = decodeRegister35(body, 2);
  console.log(
    `[register] 35 strs=${strs.length} flagEq4=${flagEq4} — recorded, no reply`,
  );
});

/** C→S `36` — `str, str, u8`. */
onOpcode(36, (_conn, _opcode, body) => {
  const { s1, s2, flag } = decodeRegister36(body, 2);
  console.log(
    `[register] 36 s1="${s1}" s2="${s2}" flag=${flag} — recorded, no reply`,
  );
});

/** C→S `45` — find-password submit `str×3` (TW: plain middle str). */
onOpcode(45, (_conn, _opcode, body) => {
  const { s1, s2, s3 } = decodeFindPassword45(body, 2);
  console.log(
    `[register] 45 s1="${s1}" s2len=${s2.length} s3="${s3}" — recorded, no reply`,
  );
});

/** C→S `39` — PermissionMan single `u8`. */
onOpcode(39, (_conn, _opcode, body) => {
  const { code } = decodePermission39(body, 2);
  console.log(`[register] 39 code=${code} — recorded, no reply`);
});

// --- C144 profile / dialog / window commands (all record-only) ----------------

/** C→S `29` — CNexonClubDlg submit `str id, str pw-or-md5` (TW plain). */
onOpcode(29, (_conn, _opcode, body) => {
  const { id, secret } = decodeNexonClub29(body, 2);
  console.log(`[register] 29 id="${id}" secretLen=${secret.length} — recorded, no reply`);
});

/** C→S `37` — server-list upload `u8,u8,n×(str,u32),u8,u32`. */
onOpcode(37, (_conn, _opcode, body) => {
  const { mode, entries, b, c } = decodeServerList37(body, 2);
  console.log(
    `[register] 37 mode=${mode} n=${entries.length} b=${b} c=${c} — recorded, no reply`,
  );
});

/** C→S `43` — CQuestWnd row action. */
onOpcode(43, (_conn, _opcode, body) => {
  const { state, questId, row } = decodeQuestRow43(body, 2);
  console.log(`[register] 43 state=${state} quest=${questId} row=${row} — recorded, no reply`);
});

/** C→S `44` — CQuestWnd button 263/264. */
onOpcode(44, (_conn, _opcode, body) => {
  const { state, questId, isBtn1052 } = decodeQuestBtn44(body, 2);
  console.log(
    `[register] 44 state=${state} quest=${questId} btn1052=${isBtn1052} — recorded, no reply`,
  );
});

/** C→S `65` — profile upload (9 fields). */
onOpcode(65, (_conn, _opcode, body) => {
  const p = decodeProfile65(body, 2);
  console.log(
    `[register] 65 a=${p.a} strs=${[p.s1, p.s2, p.s3, p.s4, p.s5].length} b=${p.b} c=${p.c} d=${p.d} — recorded, no reply`,
  );
});

/** C→S `292` — PUserInfoResult follow-up profile field. */
onOpcode(292, (_conn, _opcode, body) => {
  const { value } = decodeProfileField292(body, 2);
  console.log(`[register] 292 value="${value}" — recorded, no reply`);
});

/** C→S `293` — page activation str (triple-send head). */
onOpcode(293, (_conn, _opcode, body) => {
  const { page } = decodePageActivate293(body, 2);
  console.log(`[register] 293 page="${page}" — recorded, no reply`);
});

/** C→S `295` — conditional profile tail `u8,str`. */
onOpcode(295, (_conn, _opcode, body) => {
  const { a, value } = decodeProfileTail295(body, 2);
  console.log(`[register] 295 a=${a} value="${value}" — recorded, no reply`);
});

/** C→S `296` — page activation str (triple-send tail, this+3065==0 gate). */
onOpcode(296, (_conn, _opcode, body) => {
  const { page } = decodePageActivate296(body, 2);
  console.log(`[register] 296 page="${page}" — recorded, no reply`);
});

/** C→S `320` — page-switch byte. */
onOpcode(320, (_conn, _opcode, body) => {
  const { value } = decodePageByte320(body, 2);
  console.log(`[register] 320 value=${value} — recorded, no reply`);
});

/** C→S `321` — empty tail after 37 when mode==2. */
onOpcode(321, (_conn, _opcode, body) => {
  decodeServerListTail321(body, 2);
  console.log(`[register] 321 server-list tail (empty) — recorded, no reply`);
});
