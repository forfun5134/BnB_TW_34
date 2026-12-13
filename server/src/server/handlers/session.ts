// Session handlers — login (2), channel select (5/6), cache stamp (9), manager
// events (148/150), market state (98), jump/time/lane (12/13/74, C143).
// Evidence: packet-flows §3–§4, gameplay §2.3.
import { readScalar } from '../../net/fieldCodec';
import { onOpcode } from '../registry';
import { parseLoginRequest } from '../../protocol/login';
import { buildChannelList, type ChannelEntry } from '../../protocol/channel';
import {
  buildRedirect7,
  buildSelect13,
  decodeCacheRefresh9,
  decodeSelect5,
  decodeSelect6,
} from '../../protocol/select';
import { buildLoginReply } from '../../protocol/login';
import { decodeMarketState98 } from '../../protocol/market';
import { decodeJumpAck12, decodeLane74, decodeTimeSync13 } from '../../protocol/lowfreq';
import { decodeCrashChunk8, decodeCrashInfo7, decodeSystemInfo11 } from '../../protocol/crashinfo';
import { PORT, REDIRECT_IPV4 } from '../../config';
import { notifyLogin, type UdpState } from '../udp';
import type { Database } from 'bun:sqlite';

// --- bindings (index.ts wires db + udp once) -----------------------------------
let dbRef: Database | null = null;
export function bindDb(db: Database): void {
  dbRef = db;
}

let udpRef: UdpState | null = null;
export function bindUdp(state: UdpState): void {
  udpRef = state;
}

/** Read-only access for room handlers (137 peer endpoints). */
export function getUdpState(): UdpState | null {
  return udpRef;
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

// --- handlers ------------------------------------------------------------------

/** Base C→S `9` — cache stamp（flows：degree 2、u32 stamp；無文件化回覆 → 僅記錄）。 */
onOpcode(9, (_conn, _opcode, body) => {
  const stamp = decodeCacheRefresh9(body, 2);
  console.log(`[cache] C→S 9 stamp=0x${stamp.toString(16)} (no documented reply)`);
});

/** Base C→S `5` — 選頻道（flows §4：u8 selector + u32 ordinal；TW cfg(5)=0 無 extra）。
 *  【Server 決定】單服部署 → 以 S→C `7` default 轉服型回自家 endpoint（result=1 為
 *  非錯誤集 {0,2,4,5,11,12,13,15,16,17,14} 的 default 分支；官方成功值無離線證據）。 */
onOpcode(5, (conn, _opcode, body) => {
  const req = decodeSelect5(body, 2, false);
  console.log(`[select] C→S 5 selector=${req.selector} ordinal=${req.ordinal}`);
  conn.send(buildRedirect7(1, req.selector, req.ordinal, REDIRECT_IPV4, PORT, conn.txDegree));
  console.log(`[select] reply S→C 7 redirect → ${(REDIRECT_IPV4 >>> 24) & 0xff}.${(REDIRECT_IPV4 >>> 16) & 0xff}.${(REDIRECT_IPV4 >>> 8) & 0xff}.${REDIRECT_IPV4 & 0xff}:${PORT}`);
});

/** Base C→S `6` — 轉服後重送（擴充版 0x66189D：str+u32A+u32B×n＋state＋ctxA＋ctxB）。
 *  【Server 決定】回 S→C `13` 進場確認（TW cfg(17)/cfg(23)=1 → 4 欄）；
 *  packed/option/a/b 官方值無離線證據 → 全 0（Client 端語意：packed 個位 0 → (0,0)）。 */
onOpcode(6, (conn, _opcode, body) => {
  const req = decodeSelect6(body, 2);
  const who = req.players.map((p) => p.userId).join(',');
  console.log(`[select] C→S 6 variant=${req.variant} players=[${who}] state=${req.connectionState}`);
  if (req.players[0]) conn.accountId = req.players[0].userId; // session continuity (E01 external → use packet userId)
  conn.send(buildSelect13(0, 0, 0, 0, conn.txDegree));
  console.log('[select] reply S→C 13 (packed=0 option=0 a=0 b=0)');
});

/** Base C→S `2` — login request (flows §3). Degree 2 per 62F408. */
onOpcode(2, (conn, _opcode, body) => {
  const req = parseLoginRequest(body, 2);
  const player = req.players[0];
  console.log(`[login] players=${req.players.length} account=${player?.accountId ?? '?'} envCode=0x${req.environmentCode.toString(16)}`);
  // 【Server 決定】auth policy: first login creates the account (offline evidence has no
  // canonical account store); wrong password on existing account → status 3 (ErrLoginUnknown).
  const db = getDb();
  const status = authenticate(db, player?.accountId ?? '', player?.password ?? '');
  if (status === 0) conn.accountId = player?.accountId;
  conn.send(buildLoginReply(status, conn.txDegree));
  console.log(`[login] reply status=${status}`);
  if (status === 0) {
    // 【Server 決定】push the channel list right after login success (no documented
    // C→S request opcode offline — flows lists opcode 9 as diagnostic only).
    conn.send(buildChannelList(defaultChannels(), conn.txDegree));
    console.log(`[channel] pushed S→C 10 (${defaultChannels().length} channels)`);
    // 【Server 決定】aux `00 02` login continuation (F20 value/source; timing external U11):
    // send once the client's UDP endpoint is known.
    const ip = (conn.remoteAddress() ?? '').replace(/^::ffff:/, '');
    if (udpRef && ip) notifyLogin(udpRef, ip);
  }
});

/** Base C→S `148` — manager event notify (gameplay §2.3: u8 event, u32 elapsedMs, u8 managerAttr).
 *  Server response not evidenced (S→C 127 timing = external) → log only. */
onOpcode(148, (_conn, _opcode, body) => {
  const event = readScalar(body, 1, 2);
  const elapsed = readScalar(body, 4, 2);
  const attr = readScalar(body, 1, 2);
  console.log(`[event] C→S 148 event=${event} elapsedMs=${elapsed} managerAttr=${attr}`);
});

/** Base C→S `150` — manager event notify (u8 event; S→C 127 same u8, timing external) → log only. */
onOpcode(150, (_conn, _opcode, body) => {
  const event = readScalar(body, 1, 2);
  console.log(`[event] C→S 150 event=${event}`);
});

/** Base C→S `98` — UserMarket state announce (u8 0/1; chain 263 → 280 → 98,
 *  C135). Record-only: market rules = E05/E07 external, no S→C 98 counterpart. */
onOpcode(98, (_conn, _opcode, body) => {
  const { state } = decodeMarketState98(body, 2);
  console.log(`[market] C→S 98 state=${state} — recorded, no reply`);
});

// --- C143 low-frequency session/lane messages (all record-only) ---------------

/** Base C→S `12` — empty jump/transfer confirm (three TX sites; pairs with
 *  nothing evidenced — S→C 12 SelectServer is server-initiated). */
onOpcode(12, (_conn, _opcode, body) => {
  decodeJumpAck12(body, 2);
  console.log(`[session] C→S 12 jump confirm (empty) — recorded, no reply`);
});

/** Base C→S `13` — time sync `u32×3` (cfg(53)=0 in TW → no 4th field). */
onOpcode(13, (_conn, _opcode, body) => {
  const { time, a, b } = decodeTimeSync13(body, 2);
  console.log(`[session] C→S 13 time=${time} a=${a} b=${b} — recorded, no reply`);
});

/** Base C→S `74` — `u8, u8` lane pair (trigger = L13 residual). */
onOpcode(74, (_conn, _opcode, body) => {
  const { a, b } = decodeLane74(body, 2);
  console.log(`[session] C→S 74 a=${a} b=${b} — recorded, no reply`);
});

// --- C145 crash / system-info uploads (all record-only) -----------------------

/** Base C→S `7` — crash info text (CA_Crash_info.nfo upload). */
onOpcode(7, (_conn, _opcode, body) => {
  const { text } = decodeCrashInfo7(body, 2);
  console.log(`[crash] C→S 7 info len=${text.length} — recorded, no reply`);
});

/** Base C→S `8` — crash dump chunk `u8 kind, u32 n[, blob]`. */
onOpcode(8, (_conn, _opcode, body) => {
  const { kind, n, data } = decodeCrashChunk8(body, 2);
  console.log(
    `[crash] C→S 8 kind=${kind} n=${n} data=${data?.length ?? 0} — recorded, no reply`,
  );
});

/** Base C→S `11` — system info (ok=0 one byte / ok=1 5×str+u32×2). */
onOpcode(11, (_conn, _opcode, body) => {
  const info = decodeSystemInfo11(body, 2);
  console.log(
    `[sysinfo] C→S 11 ok=${info.ok} items=${info.items?.length ?? 0} — recorded, no reply`,
  );
});
