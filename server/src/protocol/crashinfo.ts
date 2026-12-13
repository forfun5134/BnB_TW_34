// Crash / system-info upload codecs (C145 evidence) — three record-only
// C→S messages from the unhandled-exception and lobby-info paths:
//
//   C→S 7 = crash info text, `str` — sub_62D843 reads
//     `%WINDIR%\CA_Crash_info.nfo` (up to 0x6400 bytes), sends it, then
//     DeleteFileA. Second site sub_6589AD is the same family.
//
//   C→S 8 = crash dump chunk, `u8 kind, u32 n, [kind==1: blob(n)]` —
//     sub_65879D streams `%WINDIR%\Crash_CA.dmp` in 0x3E80-byte chunks at
//     lDistanceToMove (kind=1 data chunk; last chunk also flags
//     sub_62A7FD(dword_8D1814,1) and deletes the file); sub_65941E announces
//     the dump size with kind=0 + u32 (header site).
//
//   C→S 11 = system info, TWO shapes keyed on the first u8 —
//     sub_4E7E6A gates on sub_62BE8A(dword_8D1814): success writes
//     `u8(1), 5×str (CUserSystemInfoCollector outputs), u32 totalLen,
//     u32 elapsedMs` (timeGetTime delta); collection failure writes `u8(0)`
//     only.
//
// DIRECTION CLARITY: no S→C counterpart is evidenced for any of the three;
// crash upload is one-way telemetry, 11's reply (if any) = L13 residual.
import { Reader, decodeBlob, decodeString, readScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** C→S `7` — single crash-info str. */
export function decodeCrashInfo7(r: Reader, degree: Degree): { text: string } {
  return { text: decodeString(r, degree) };
}

/** C→S `8` — dump chunk: `u8 kind, u32 n, [kind==1 → blob(n)]`. */
export function decodeCrashChunk8(
  r: Reader, degree: Degree,
): { kind: number; n: number; data?: Uint8Array } {
  const kind = readScalar(r, 1, degree);
  const n = readScalar(r, 4, degree);
  if (kind === 1) return { kind, n, data: decodeBlob(r.take(n), degree) };
  return { kind, n };
}

/** C→S `11` — `u8 ok` then either nothing (ok=0) or
 *  `5×str, u32 totalLen, u32 elapsedMs` (ok=1). */
export function decodeSystemInfo11(
  r: Reader, degree: Degree,
): { ok: number; items?: string[]; totalLen?: number; elapsedMs?: number } {
  const ok = readScalar(r, 1, degree);
  if (ok === 0) return { ok };
  const items: string[] = [];
  for (let i = 0; i < 5; i++) items.push(decodeString(r, degree));
  return {
    ok,
    items,
    totalLen: readScalar(r, 4, degree),
    elapsedMs: readScalar(r, 4, degree),
  };
}
