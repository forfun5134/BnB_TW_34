// Opcode router — Connect phase gets its own handler; Base opcodes map to per-family handlers.
// Dispatch evidence: docs/packet-dispatch-ledger.md (452 cells) + packet-dispatch-matrix.md.
import type { Connection } from './connection';
import type { Reader } from '../net/fieldCodec';
import { buildConnectOk, parseConnectRequest } from '../protocol/connect';
import { VERSION } from '../config';

/** Seed for this deployment's prefix state (low byte = s; documented example uses 0x12). */
export const PREFIX_SEED = 0x12;

export type Handler = (conn: Connection, body: Reader) => void;

/** Base-phase dispatch table — grows as families land (C68–C118 evidence). */
const baseHandlers = new Map<number, Handler>();

export function onOpcode(opcode: number, handler: Handler): void {
  baseHandlers.set(opcode, handler);
}

/** Server speaks first on every new connection (flows §1: 伺服器先送 Connect 0). */
export function sendConnect0(conn: Connection): void {
  conn.send(buildConnectOk(VERSION, PREFIX_SEED));
  console.log(`[connect] sent Connect 0 version=${VERSION} seed=0x${PREFIX_SEED.toString(16)}`);
}

export function route(conn: Connection, opcode: number, body: Reader): void {
  if (conn.kind === 'connect') {
    // Client's Connect response — fields beyond u8 opcode pending E01 sample.
    const req = parseConnectRequest(body);
    console.log(`[connect] client reply opcode=${req.opcode} tail=${req.rest.length}B`);
    conn.enterBase(0);
    return;
  }
  const handler = baseHandlers.get(opcode);
  if (handler) {
    handler(conn, body);
    return;
  }
  console.log(`[rx] unhandled base opcode=${opcode} rem=${body.remaining}`);
}
