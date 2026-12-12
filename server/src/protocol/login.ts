// Login codec — flows §3: 帳密登入與回覆 (C109/C90 evidence).
//
// C→S `2` (degree 2), sent by 62F408 → 661B90 when endpoint ID = −1 and playerCount ∈ {1,2}:
//   playerCount:u8
//   repeat playerCount:
//     if flag(2): credentialSize:u32, credential:blob        — TW region=8 → flag(2)=0, NOT taken
//     else:
//       accountId:keyStr(key=0x11223344)
//       password:keyStr(key=0x44332211)
//       if flag(4): decimal6:str, feature:u8                 — TW flag(4)=0, absent
//   clientEnvironment:blob[16]
//   clientEnvironmentCode:u32
//   localIPv4Value:u32
//
// S→C `4` (Login stage reply) — status branches (flows L195–205):
//   0: [cfg(5): u8 optA, u8 optB] then success handler  — TW cfg(5)=0 → no extra fields
//   1: ErrLoginNotRegistered | 2: ErrLoginAlready | 3: ErrLoginUnknown
//   4: u8 lead; u16 valueA; u16 valueB; [cfg(32): u8 scope]
//   5: CNewUserDlgChina registration branch (static only)
//   others: read status, return (no ErrLoginUnknown)
import { CFG_5, CFG_32, flag } from '../config';
import { decodeKeyedString, encodeKeyedString, readScalar, Reader, writeScalar } from '../net/fieldCodec';

export const LOGIN_KEYS = { account: 0x11223344, password: 0x44332211 } as const;

export interface LoginPlayer {
  accountId: string;
  password: string;
}

export interface LoginRequest {
  players: LoginPlayer[];
  environment: Uint8Array; // 16 bytes
  environmentCode: number;
  localIPv4: number;
}

/** Parse Base C→S `2` body (cursor already past the u16 opcode). */
export function parseLoginRequest(r: Reader, degree: 0 | 1 | 2 | 3): LoginRequest {
  const playerCount = readScalar(r, 1, degree);
  const players: LoginPlayer[] = [];
  for (let i = 0; i < playerCount; i++) {
    if (flag(2)) {
      // credential blob path (region & 2) — TW not taken; kept for completeness
      const size = readScalar(r, 4, degree);
      r.take(size);
      players.push({ accountId: '', password: '' });
    } else {
      const accountId = decodeKeyedString(r, LOGIN_KEYS.account, degree);
      const password = decodeKeyedString(r, LOGIN_KEYS.password, degree);
      if (flag(4)) {
        // decimal6:str, feature:u8 — TW not taken
        const len = readScalar(r, 2, degree);
        r.take(len);
        readScalar(r, 1, degree);
      }
      players.push({ accountId, password });
    }
  }
  const environment = r.take(16);
  const environmentCode = readScalar(r, 4, degree);
  const localIPv4 = readScalar(r, 4, degree);
  return { players, environment, environmentCode, localIPv4 };
}

export type LoginStatus = 0 | 1 | 2 | 3 | 4 | 5;

/** Build Base S→C `4` reply body (cursor starts at opcode u16). */
export function buildLoginReply(status: LoginStatus, degree: 0 | 1 | 2 | 3): Uint8Array {
  const parts: Uint8Array[] = [writeScalar(4, 2, degree), writeScalar(status, 1, degree)];
  switch (status) {
    case 0:
      if (CFG_5) {
        parts.push(writeScalar(0, 1, degree)); // optA
        parts.push(writeScalar(0, 1, degree)); // optB
      }
      break;
    case 4:
      parts.push(writeScalar(0, 1, degree)); // lead (read, unused)
      parts.push(writeScalar(0, 2, degree)); // valueA
      parts.push(writeScalar(0, 2, degree)); // valueB
      if (CFG_32) parts.push(writeScalar(0, 1, degree)); // scope
      break;
    default:
      break; // 1/2/3/5/others: status only
  }
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
