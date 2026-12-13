// Chat handler — C→S `97` message → S→C `20` line broadcast (C133).
// Evidence: sub_4CF61D (client submit: "/" → local command dispatch, 18 chars/s
// rate limit, sub_64F450/64F487 filters) and reader sub_4D1115 = C79 (str line
// [+ "//" second str] + u8). The client self-renders its own line locally after
// a successful TX, so the broadcast EXCLUDES the sender (Server decision; the
// official fan-out = E06 external). In-room → room members; lobby → every other
// logged-in Base connection (our server has no per-channel membership model).
import type { Connection } from '../connection';
import { onOpcode } from '../registry';
import {
  buildChatLine20,
  decodeAsk22,
  decodeChatBatch16,
  decodeChatChannel47,
  decodeChatSend97,
  decodeDirected20,
  decodeChatCmd364,
  decodeClubModal325,
  decodeStageCode71,
  decodeStageReq68,
} from '../../protocol/chat';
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

// --- C140/C142 chat-stage variants (all record-only) ---------------------------
// No S→C counterpart is evidenced for the C→S direction of any of these six;
// the client's local echo / dialog toasts are client-side only (C140/C143).

/** C→S `16` — `u8 n, n×str` submit/batch list. */
onOpcode(16, (_conn, _opcode, body) => {
  const { items } = decodeChatBatch16(body, 2);
  console.log(`[chat] 16 batch n=${items.length} — recorded, no reply`);
});

/** C→S `47` — `u32 channel, u8 n, n×str` channel-mode submit. */
onOpcode(47, (_conn, _opcode, body) => {
  const { channel, items } = decodeChatChannel47(body, 2);
  console.log(`[chat] 47 channel=${channel} n=${items.length} — recorded, no reply`);
});

/** C→S `20` — `str target, str text` directed submit. */
onOpcode(20, (_conn, _opcode, body) => {
  const { target, text } = decodeDirected20(body, 2);
  console.log(`[chat] 20 → "${target}" "${text}" — recorded, no reply`);
});

/** C→S `22` — `u8 code, str name` AskExchange row-button family. */
onOpcode(22, (_conn, _opcode, body) => {
  const { code, name } = decodeAsk22(body, 2);
  console.log(`[chat] 22 code=${code} name="${name}" — recorded, no reply`);
});

/** C→S `68` — `str` one-shot pending request (WaitPlease gate client-side). */
onOpcode(68, (_conn, _opcode, body) => {
  const { payload } = decodeStageReq68(body, 2);
  console.log(`[chat] 68 payload="${payload}" — recorded, no reply`);
});

/** C→S `71` — single `u8`. */
onOpcode(71, (_conn, _opcode, body) => {
  const { code } = decodeStageCode71(body, 2);
  console.log(`[chat] 71 code=${code} — recorded, no reply`);
});

/** C→S `325` — CNexonClubDlg modal OK: `str list0, str input`. */
onOpcode(325, (_conn, _opcode, body) => {
  const { list0, input } = decodeClubModal325(body, 2);
  console.log(`[chat] 325 list0="${list0}" input="${input}" — recorded, no reply`);
});

/** C→S `364` — CChatStage two-str command (cfg-bit gated). */
onOpcode(364, (_conn, _opcode, body) => {
  const { a, b } = decodeChatCmd364(body, 2);
  console.log(`[chat] 364 a="${a}" b="${b}" — recorded, no reply`);
});
