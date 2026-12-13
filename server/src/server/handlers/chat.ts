// Chat handler — C→S `97` message → S→C `20` line broadcast (C133).
// Evidence: sub_4CF61D (client submit: "/" → local command dispatch, 18 chars/s
// rate limit, sub_64F450/64F487 filters) and reader sub_4D1115 = C79 (str line
// [+ "//" second str] + u8). The client self-renders its own line locally after
// a successful TX, so the broadcast EXCLUDES the sender (Server decision; the
// official fan-out = E06 external). In-room → room members; lobby → every other
// logged-in Base connection (our server has no per-channel membership model).
import type { Connection } from '../connection';
import { onOpcode } from '../registry';
import { decodeChatSend97, buildChatLine20 } from '../../protocol/chat';
import { getRoom } from '../rooms';

/** All Base-phase connections (lobby chat scope). Tracked from index.ts. */
const online = new Set<Connection>();

export function trackConn(conn: Connection): void {
  online.add(conn);
}

export function untrackConn(conn: Connection): void {
  online.delete(conn);
}

onOpcode(97, (conn, _opcode, body) => {
  const { text } = decodeChatSend97(body, 2);
  const sender = conn.accountId ?? '?';
  const line = buildChatLine20(conn.txDegree, sender, text);
  const room = conn.roomKey !== undefined ? getRoom(conn.roomKey) : undefined;
  if (room) {
    for (const member of room.members) {
      if (member !== conn) member.send(line);
    }
    console.log(`[chat] 97 "${text}" → 20 × ${room.members.size - 1} (room ${room.key})`);
    return;
  }
  let n = 0;
  for (const peer of online) {
    if (peer === conn || peer.kind !== 'base' || peer.accountId === undefined) continue;
    peer.send(line);
    n++;
  }
  console.log(`[chat] 97 "${text}" → 20 × ${n} (lobby)`);
});
