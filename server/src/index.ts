// BnB TW34 server — TypeScript 7.1 + Bun 1.4.5 + SQLite.
// Offline evidence only: docs/packet-*.md (C01–C122), CA.exe PE32 + IDA C export.
import { DB_PATH, PORT, VERSION } from './config';
import { openDb } from './db/schema';
import { Connection } from './server/connection';
import { bindDb, bindUdp, leaveRoom, route, sendConnect0 } from './server/router';
import { trackConn, untrackConn } from './server/handlers/chat';
import { startUdp } from './server/udp';

const db = openDb(DB_PATH);
bindDb(db);
const row = db.query('SELECT count(*) AS c FROM accounts').get() as { c: number };
console.log(`[db] ${DB_PATH} — ${row.c} account(s)`);

Bun.listen({
  hostname: '0.0.0.0',
  port: PORT,
  socket: {
    open(socket) {
      // server speaks first: Connect 0 with version + prefix seed (flows §1)
      const conn = new Connection(socket as unknown as Bun.Socket, route, sendConnect0);
      trackConn(conn);
      (socket as unknown as { conn?: Connection }).conn = conn;
    },
    data(socket, data) {
      (socket as unknown as { conn?: Connection }).conn?.push(data);
    },
    close(socket) {
      const conn = (socket as unknown as { conn?: Connection }).conn;
      if (conn) {
        leaveRoom(conn); // socket drop = same removal as C→S 78 (S→C 104 to the rest)
        untrackConn(conn);
        conn.close();
      }
    },
    error(_socket, err) {
      console.error('[socket]', err);
    },
  },
});

console.log(`[listen] 0.0.0.0:${PORT} — TW v${VERSION}, Bun ${Bun.version}`);

// UDP side = TCP port+1 (F09/F21/F20 endpoint evidence)
bindUdp(startUdp(PORT + 1));
