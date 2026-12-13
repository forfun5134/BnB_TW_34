// Opcode dispatch registry — Base-phase table shared by all handler modules.
// Evidence: docs/packet-dispatch-ledger.md (452 cells) + packet-dispatch-matrix.md.
import type { Connection } from './connection';
import { type Reader } from '../net/fieldCodec';

export type Handler = (conn: Connection, opcode: number, body: Reader) => void;

const baseHandlers = new Map<number, Handler>();

export function onOpcode(opcode: number, handler: Handler): void {
  baseHandlers.set(opcode, handler);
}

/** Connect-phase hook (set by router.ts to avoid a module cycle). */
let connectPhase: ((conn: Connection, body: Reader) => void) | null = null;
export function setConnectPhase(fn: (conn: Connection, body: Reader) => void): void {
  connectPhase = fn;
}

/** Registered Base-phase opcodes (sorted) — used by test/opcodes.test.ts. */
export function registeredOpcodes(): number[] {
  return [...baseHandlers.keys()].sort((a, b) => a - b);
}

export function route(conn: Connection, opcode: number, body: Reader): void {
  if (conn.kind === 'connect') {
    connectPhase?.(conn, body);
    return;
  }
  const handler = baseHandlers.get(opcode);
  if (handler) {
    handler(conn, opcode, body);
    return;
  }
  console.log(`[rx] unhandled base opcode=${opcode} rem=${body.remaining}`);
}
