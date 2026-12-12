// Opcode router — Connect phase gets its own handler; Base opcodes map to per-family handlers.
// Dispatch evidence: docs/packet-dispatch-ledger.md (452 cells) + packet-dispatch-matrix.md.
import type { Connection } from './connection';
import { readScalar, type Reader } from '../net/fieldCodec';
import { buildConnectOk, parseConnectRequest } from '../protocol/connect';
import { buildLoginReply, parseLoginRequest } from '../protocol/login';
import { buildChannelList, type ChannelEntry } from '../protocol/channel';
import { VERSION } from '../config';

/** Seed for this deployment's prefix state (low byte = s; documented example uses 0x12). */
export const PREFIX_SEED = 0x12;

export type Handler = (conn: Connection, opcode: number, body: Reader) => void;

/** Base-phase dispatch table — grows as families land (C68–C119 evidence). */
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
    conn.enterBase(); // tx=3 (client rx), rx=2 (client tx default)
    return;
  }
  const handler = baseHandlers.get(opcode);
  if (handler) {
    handler(conn, opcode, body);
    return;
  }
  console.log(`[rx] unhandled base opcode=${opcode} rem=${body.remaining}`);
}

// --- built-in handlers -------------------------------------------------------

/** Base C→S `2` — login request (flows §3). Degree 2 per 62F408. */
onOpcode(2, (conn, _opcode, body) => {
  const req = parseLoginRequest(body, 2);
  const player = req.players[0];
  console.log(`[login] players=${req.players.length} account=${player?.accountId ?? '?'} envCode=0x${req.environmentCode.toString(16)}`);
  // 【Server 決定】auth policy: first login creates the account (offline evidence has no
  // canonical account store); wrong password on existing account → status 3 (ErrLoginUnknown).
  const db = getDb();
  const status = authenticate(db, player?.accountId ?? '', player?.password ?? '');
  conn.send(buildLoginReply(status, conn.txDegree));
  console.log(`[login] reply status=${status}`);
  if (status === 0) {
    // 【Server 決定】push the channel list right after login success (no documented
    // C→S request opcode offline — flows lists opcode 9 as diagnostic only).
    conn.send(buildChannelList(defaultChannels(), conn.txDegree));
    console.log(`[channel] pushed S→C 10 (${defaultChannels().length} channels)`);
  }
});

import type { Database } from 'bun:sqlite';
let dbRef: Database | null = null;
export function bindDb(db: Database): void {
  dbRef = db;
}
function getDb(): Database {
  if (!dbRef) throw new Error('db not bound');
  return dbRef;
}

/** 【Server 決定】default channel set — names follow the channel2_*.ssd naming style. */
function defaultChannels(): ChannelEntry[] {
  const mk = (name: string, id: number): ChannelEntry => ({
    name, v0: id, v1: 0, v2: 0, v3: 0, v4: 0, v5: 0, v6: 0, v7: 0, v8: 0, v9: 0, v10: 0, v11: 0,
  });
  return [mk('頻道 1', 1), mk('頻道 2', 2), mk('頻道 3', 3)];
}

function authenticate(db: Database, username: string, password: string): 0 | 1 | 3 {
  if (!username) return 1; // ErrLoginNotRegistered
  const row = db.query('SELECT password FROM accounts WHERE username = ?').get(username) as { password: string } | null;
  if (!row) {
    db.query('INSERT INTO accounts (username, password, created_at) VALUES (?, ?, ?)').run(username, password, Date.now());
    return 0;
  }
  return row.password === password ? 0 : 3;
}
