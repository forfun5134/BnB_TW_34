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
