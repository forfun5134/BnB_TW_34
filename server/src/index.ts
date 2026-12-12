// BnB TW34 server entry — TypeScript 7.1 + Bun 1.4.5 + SQLite.
// Protocol evidence: docs/packet-*.md (C01–C118), offline PE/C only.
import { openDb } from './db/schema';
import { Connection } from './net/connection';
import { Reader } from './net/fieldCodec';
import { CONNECT } from './protocol/opcodes';
import { writeScalar, encodeString } from './net/fieldCodec';

const PORT = Number(process.env.PORT ?? 3838); // CMultiServer default port (packet-audit §3)
const VERSION = 34; // TW profile (E03 cross: version provider 62EE5B → 34 for flag 8)

const db = openDb(process.env.DB_PATH ?? 'bnb-tw34.db');
console.log(`[db] opened, accounts=${db.query('SELECT count(*) c FROM accounts').get()}`);

/** Build a Connect reply: opcode u8 + versionOrStatus + extension (C109 order). */
function buildConnectOk(): Uint8Array {
  const parts: Uint8Array[] = [];
  // opcode 0 (Connect ok) — u8 for Connect frames
  parts.push(Uint8Array.of(0));
  // versionOrStatus i16 BE (field codec degree 0 = raw BE)
  parts.push(writeScalar(VERSION, 2, 0));
  // extension: u8 lead (unused) + str text + u32 dynamicAssetState + flag(4): u8 a,b,..
  parts.push(Uint8Array.of(0)); // lead
  parts.push(encodeString('', 0)); // server text
  parts.push(writeScalar(0, 4, 0)); // dynamicAssetState
  parts.push(Uint8Array.of(0, 0, 0, 0)); // flag(4) u8 a,b,c,d
  return concat(parts);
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

const server = Bun.listen({
  hostname: '0.0.0.0',
  port: PORT,
  socket: {
    open(socket) {
      const conn = new Connection(
        socket as unknown as Bun.Socket,
        (c, opcode, r) => {
          console.log(`[rx] kind=${c.kind} degree=${c.degree} opcode=${opcode} rem=${r.remaining}`);
          if (c.kind === 'connect') {
            // Connect request: reply with version, then switch to Base
            c.send(buildConnectOk());
            c.toBase(0);
          }
        },
        () => {
          console.log('[handshake] → Base framing');
        },
      );
      (socket as unknown as { __conn?: Connection }).__conn = conn;
    },
    data(socket, data) {
      const conn = (socket as unknown as { __conn?: Connection }).__conn;
      conn?.onData(data);
    },
    close(socket) {
      const conn = (socket as unknown as { __conn?: Connection }).__conn;
      console.log(`[close] ${conn ? 'conn' : 'unknown'}`);
      conn?.close();
    },
    error(socket, err) {
      console.error('[socket error]', err);
    },
  },
});

console.log(`[listen] 0.0.0.0:${PORT} (TW v${VERSION}, Bun ${Bun.version})`);
console.log(`CONNECT OK=${CONNECT.VERSION_OK}`);

export { server };
