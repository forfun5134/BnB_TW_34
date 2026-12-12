// Opcode router — Connect phase gets its own handler; Base opcodes map to per-family handlers.
// Dispatch evidence: docs/packet-dispatch-ledger.md (452 cells) + packet-dispatch-matrix.md.
import type { Connection } from './connection';
import type { Reader } from '../net/fieldCodec';
import { buildConnectOk, parseConnectRequest } from '../protocol/connect';
import { VERSION } from '../config';

export type Handler = (conn: Connection, body: Reader) => void;

/** Base-phase dispatch table — grows as families land (C68–C118 evidence). */
const baseHandlers = new Map<number, Handler>();

export function onOpcode(opcode: number, handler: Handler): void {
  baseHandlers.set(opcode, handler);
}

export function route(conn: Connection, opcode: number, body: Reader): void {
  if (conn.kind === 'connect') {
    // Connect phase: opcode 0 = normal request; reply with version then switch to Base.
    const req = parseConnectRequest(body);
    console.log(`[connect] opcode=${req.opcode} rest=${req.rest.length}B`);
    conn.send(buildConnectOk(VERSION));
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
