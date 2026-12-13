// Router facade — connect-phase entry + re-exports so index.ts keeps one import.
// Base opcodes are registered by the handler modules below (side-effect imports).
import type { Connection } from './connection';
import { buildConnectOk, parseConnectRequest } from '../protocol/connect';
import { VERSION } from '../config';

import { setConnectPhase } from './registry';
export { onOpcode, route, setConnectPhase, type Handler } from './registry';
export { bindDb, bindUdp } from './handlers/session';
export { leaveRoom } from './handlers/room';

// handler modules register their opcodes on load — order irrelevant (keyed table)
import './handlers/session';
import './handlers/lobby';
import './handlers/prepare';
import './handlers/room';
import './handlers/chat';
import './handlers/register';
import './handlers/game';

/** Seed for this deployment's prefix state (low byte = s; documented example uses 0x12). */
export const PREFIX_SEED = 0x12;

/** Server speaks first on every new connection (flows §1: 伺服器先送 Connect 0). */
export function sendConnect0(conn: Connection): void {
  conn.send(buildConnectOk(VERSION, PREFIX_SEED));
  console.log(`[connect] sent Connect 0 version=${VERSION} seed=0x${PREFIX_SEED.toString(16)}`);
}

/** Connect-phase: the client's first reply flips the connection into Base. */
setConnectPhase((conn, body) => {
  const req = parseConnectRequest(body);
  console.log(`[connect] client reply opcode=${req.opcode} tail=${req.rest.length}B`);
  conn.enterBase(); // tx=3 (client rx), rx=2 (client tx default)
});
