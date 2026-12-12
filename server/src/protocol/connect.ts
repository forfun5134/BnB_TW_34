// Connect handshake codec — flows §1: 新 TCP connection 伺服器先送 Connect 0 (degree 0).
// S→C schema (flows L14–25, C109):
//   u8 opcode = 0 | i16 versionWordA | i16 versionOrStatus | u32 prefixSeed | str serverText
//   | u8 hasExtension | [if 1: u8 lead + str extensionText + u32 dynamicAssetState + flag(4) u8 a,b,c,d]
// versionOrStatus ≥0 = version (client compares with 62EE5B() = 34 for TW);
// −1/−2 = special status — client does NOT enter extension/seed setters.
// prefixSeed → socket vtable+32 (724E90); prefix formula uses its low byte as s.
// C→S response fields beyond u8 opcode are pending live sample (E01) → 【Server 決定】minimal accept.
import { flag } from '../config';
import { encodeString, readScalar, Reader, writeScalar } from '../net/fieldCodec';

export interface ConnectRequest {
  opcode: number;
  rest: Uint8Array;
}

/** Parse the client's Connect response (minimal: u8 opcode + unknown tail). */
export function parseConnectRequest(r: Reader): ConnectRequest {
  const opcode = r.remaining > 0 ? readScalar(r, 1, 0) : 0;
  return { opcode, rest: r.take(r.remaining) };
}

/** Build the server-first Connect 0 — success path (versionOk, seed applied). */
export function buildConnectOk(version: number, prefixSeed: number, serverText = ''): Uint8Array {
  return concat([
    Uint8Array.of(0), // opcode 0
    writeScalar(version, 2, 0), // versionWordA i16 (width confirmed; main compare uses next word)
    writeScalar(version, 2, 0), // versionOrStatus i16 = our version
    writeScalar(prefixSeed, 4, 0), // prefixSeed u32 (low byte becomes s)
    encodeString(serverText, 0), // serverText str
    Uint8Array.of(1), // hasExtension = 1 → tail follows
    // extension: u8 lead (read, unused) + str extensionText + u32 dynamicAssetState
    // + [flag(4): u8 a,b,c,d] — TW region=8 → flag(4)=0 → tail ABSENT (flows extension order)
    Uint8Array.of(0), // extensionLead (read, unused)
    encodeString('', 0), // extensionText
    writeScalar(0, 4, 0), // dynamicAssetState
    ...(flag(4) ? [Uint8Array.of(0, 0, 0, 0)] : []), // flag(4): u8 a,b,c,d
  ]);
}

/** Build a reject Connect (−1 server-full / −2 maintenance) — short form:
 *  client does not enter extension/seed setters, so no seed/text/extension tail. */
export function buildConnectReject(status: -1 | -2): Uint8Array {
  const word = status === -1 ? 0xffff : 0xfffe; // i16 two's complement BE
  return concat([
    Uint8Array.of(0),
    writeScalar(0, 2, 0), // versionWordA
    writeScalar(word, 2, 0), // versionOrStatus = −1 / −2
  ]);
}

function concat(parts: Uint8Array[]): Uint8Array {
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
