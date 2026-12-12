// Connect handshake codec — C109 evidence:
//   reply = u8 opcode + i16 versionOrStatus + extension
//   extension order = u8 lead (unused) + str text + u32 dynamicAssetState + flag(4): u8 a,b,c,d
//   versionOrStatus: ≥0 = version; −1/−2 = reject paths (client does NOT enter extension/seed setters).
import { encodeString, Reader, writeScalar } from '../net/fieldCodec';

export interface ConnectRequest {
  /** Raw opcode byte (0 = normal connect). */
  opcode: number;
  /** Remaining bytes after opcode (client may send version/seed fields). */
  rest: Uint8Array;
}

export interface ConnectReply {
  versionOrStatus: number;
  serverText: string;
  dynamicAssetState: number;
  flags: [number, number, number, number];
}

/** Parse a Connect request body (opcode already extracted by the router). */
export function parseConnectRequest(r: Reader): ConnectRequest {
  const opcode = r.remaining > 0 ? r.take(1)[0]! : 0;
  return { opcode, rest: r.take(r.remaining) };
}

/** Build the normal (version-ok) Connect reply body. */
export function buildConnectOk(version: number): Uint8Array {
  return concat([
    Uint8Array.of(0), // opcode 0 = connect ok
    writeScalar(version, 2, 0), // versionOrStatus i16 BE
    Uint8Array.of(0), // lead (unused)
    encodeString('', 0), // server text
    writeScalar(0, 4, 0), // dynamicAssetState
    Uint8Array.of(0, 0, 0, 0), // flag(4)
  ]);
}

/** Build a reject reply (versionOrStatus = −1 / −2). */
export function buildConnectReject(status: -1 | -2): Uint8Array {
  return concat([
    Uint8Array.of(0),
    writeScalar(status === -1 ? 0xffff : 0xfffe, 2, 0), // i16 −1 / −2 as two's complement BE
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
