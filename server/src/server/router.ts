// Opcode router — Connect phase gets its own handler; Base opcodes map to per-family handlers.
// Dispatch evidence: docs/packet-dispatch-ledger.md (452 cells) + packet-dispatch-matrix.md.
import type { Connection } from './connection';
import { readScalar, type Reader } from '../net/fieldCodec';
import { buildConnectOk, parseConnectRequest } from '../protocol/connect';
import { buildLoginReply, parseLoginRequest } from '../protocol/login';
import { buildChannelList, type ChannelEntry } from '../protocol/channel';
import {
  buildRedirect7,
  buildSelect13,
  decodeCacheRefresh9,
  decodeSelect5,
  decodeSelect6,
} from '../protocol/select';
import {
  buildCreateResult82,
  buildJoinResult83,
  buildPrepareField94,
  buildSetPlayer103,
  decodeCreate80,
  decodeJoin76,
  decodePrepare83,
  type SetPlayer103,
} from '../protocol/room';
import {
  assignSlot,
  createRoom,
  getRoom,
  isHost,
  joinRoom,
  localIndexToSlot,
  removeMember,
  setReady,
  setSlotOpen,
} from './rooms';
import {
  buildCharSel107,
  buildCharSel108,
  buildMapSync115,
  buildMapUpdate111,
  buildRemovePlayer104,
  buildSlotToggle109,
  buildSlotUpdate105,
  buildStartAck114,
  decodeCharSel87,
  decodeCharSel88,
  decodeLeave78,
  decodeMapChange86,
  decodeReady85,
  decodeSlotToggle90,
  decodeStart93,
} from '../protocol/prepare';
import { PORT, REDIRECT_IPV4, VERSION } from '../config';
import { notifyLogin, type UdpState } from './udp';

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

/** Base C→S `9` — cache stamp（flows：degree 2、u32 stamp；無文件化回覆 → 僅記錄）。 */
onOpcode(9, (conn, _opcode, body) => {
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
onOpcode(148, (conn, _opcode, body) => {
  const event = readScalar(body, 1, 2);
  const elapsed = readScalar(body, 4, 2);
  const attr = readScalar(body, 1, 2);
  console.log(`[event] C→S 148 event=${event} elapsedMs=${elapsed} managerAttr=${attr}`);
});

/** Base C→S `150` — manager event notify (u8 event; S→C 127 same u8, timing external) → log only. */
onOpcode(150, (conn, _opcode, body) => {
  const event = readScalar(body, 1, 2);
  console.log(`[event] C→S 150 event=${event}`);
});

// --- room flow (Lobby 80/76 → 82/83 + Prepare 83/94 + snapshot 103) --------------

/** 【Server 決定】push S→C 103 for every member (spec L101: 快照制先做; official first
 *  packet after 82/83 = E06 external). Values: joinIndicator=0 (no JoinSession msg),
 *  slotBits = current room state (stable playerKey per membership, r90), UserBody zeros
 *  + name=accountId, accessory empty. */
function buildMemberBody(room: import('./rooms').Room, member: Connection): SetPlayer103 {
  const slot = room.slots.get(member) ?? 0;
  return {
    slot,
    playerKey: member.roomPlayerKey ?? 0,
    joinIndicator: 0,
    slotAttrA: 0,
    slotAttrB: 0,
    unassignedByte: 0,
    extra: null,
    slotBits: room.bits.get(member) ?? [slot === 0 ? 0x03 : 0x01, 0, 0],
    user: {
      name: member.accountId ?? '',
      fields: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      extra30: '',
      tail16: [0, 0, 0],
    },
    postUserValue: 0,
    postUserFlag: 0,
    extraUserText: '',
    extraUserValue: 0,
  };
}

function pushSnapshot(conn: Connection, roomKey: number): void {
  const room = getRoom(roomKey);
  if (!room) return;
  for (const member of room.members) conn.send(buildSetPlayer103(conn.txDegree, buildMemberBody(room, member)));
  console.log(`[room] snapshot 103 × ${room.members.size} member(s) → conn`);
}

/** 【Server 決定】existing members also receive the joiner's 103 (official = E06 external). */
function notifyMembersOfJoiner(conn: Connection, roomKey: number): void {
  const room = getRoom(roomKey);
  if (!room) return;
  const body = buildMemberBody(room, conn);
  for (const member of room.members) {
    if (member !== conn && member.isOpen) member.send(buildSetPlayer103(member.txDegree, body));
  }
}

/** C→S `80` — create room (gameplay §1; degree 2). */
onOpcode(80, (conn, _opcode, body) => {
  const req = decodeCreate80(body, 2);
  const room = createRoom(req.value, conn);
  conn.send(buildCreateResult82(conn.txDegree, 0, room.key, room.value, room.attrA, room.attrB, room.fireIcon));
  console.log(`[room] create → 82 result=0 key=${room.key}`);
  pushSnapshot(conn, room.key);
});

/** C→S `76` — join room (three evidenced variants; password policy = Server decision). */
onOpcode(76, (conn, _opcode, body) => {
  const req = decodeJoin76(body, 2);
  const outcome =
    req.variant === 'invite'
      ? joinRoom(req.key, req.value, '')
      : joinRoom(req.key, req.value, req.password);
  if ('error' in outcome) {
    conn.send(buildJoinResult83(conn.txDegree, outcome.error));
    console.log(`[room] join key=${req.key} → 83 result=${outcome.error}`);
    return;
  }
  const room = outcome.room;
  room.members.add(conn);
  assignSlot(room, conn);
  conn.roomKey = room.key;
  conn.send(buildJoinResult83(conn.txDegree, 0, room.fireIcon, room.key, room.attrB, room.attrA));
  console.log(`[room] join key=${room.key} variant=${req.variant} → 83 result=0`);
  pushSnapshot(conn, room.key);
  notifyMembersOfJoiner(conn, room.key);
});

/** C→S `83` (Prepare) — room field modify: str title, str password [, u8 option, u8 type].
 *  【Server 決定】reply S→C 94 long form (our category ∉ {43..71,80,81}) to ALL room members
 *  (official ack/broadcast = match-lifecycle 未證 → decision). */
onOpcode(83, (conn, _opcode, body) => {
  const f = decodePrepare83(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) {
    console.log('[room] prepare 83 without room — ignored');
    return;
  }
  room.title = f.title.slice(0, 21); // client TX truncates >22→21 (match-lifecycle)
  room.password = f.password;
  if (f.roomOption !== null) room.roomOption = f.roomOption;
  if (f.roomType !== null) room.roomType = f.roomType;
  const reply = buildPrepareField94(conn.txDegree, {
    title: room.title, password: room.password, roomOption: room.roomOption, roomType: room.roomType,
  });
  for (const member of room.members) member.send(reply);
  console.log(`[room] prepare 83 title="${room.title}" → 94 long × ${room.members.size}`);
});

/** C→S `85` — Ready: update slotBits ready field, broadcast S→C 105 to the room
 *  【Server 決定】official incremental publishing = E06 external; shape evidenced. */
onOpcode(85, (conn, _opcode, body) => {
  const req = decodeReady85(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] ready 85 without room — ignored'); return; }
  const slot = room.slots.get(conn) ?? 0;
  const bits = setReady(room, conn, req.ready);
  const msg = buildSlotUpdate105(conn.txDegree, slot, bits, 0);
  for (const member of room.members) member.send(msg);
  console.log(`[room] ready slot=${slot} ready=${req.ready} stamp=0x${req.eventCacheStamp.toString(16)} → 105 × ${room.members.size}`);
});

/** C→S `93` — Start: broadcast S→C 114 (ack, result=0) then 115 (Game switch, normal mode).
 *  【Server 決定】mapNameIndex=0/mapText=""/mapSelector=0 (client validation: prefix match +
 *  in-range → passes), roundContext=0, hasEventData=0; official order/result = external. */
onOpcode(93, (conn, _opcode, body) => {
  const req = decodeStart93(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] start 93 without room — ignored'); return; }
  console.log(
    `[room] start mapIdx=${req.selectedMapIndex} prop=0x${req.mapProperty.toString(16)} req=${req.requestedMapIndex} dataCode=${req.mapDataCode} stamp=0x${req.eventCacheStamp.toString(16)}`,
  );
  const entries = [...room.members].map((m) => ({
    slot: room.slots.get(m) ?? 0, attr104: 0, attr80: 0, attr92: 0, ignored: 0, userValue: 0,
  }));
  const ack = buildStartAck114(conn.txDegree, 0);
  const sync = buildMapSync115(conn.txDegree, {
    roundContext: 0, mapNameIndex: 0, mapText: '', mapSelector: 0,
    attrA: 0, attrB: 0, entries,
  });
  for (const member of room.members) { member.send(ack); member.send(sync); }
  console.log(`[room] start → 114+115 × ${room.members.size} (${entries.length} entries)`);
});

/** C→S `86` — map change (owner): store + broadcast S→C 111. */
onOpcode(86, (conn, _opcode, body) => {
  const req = decodeMapChange86(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] mapchange 86 without room — ignored'); return; }
  room.mapProperty = req.mapProperty;
  room.mapIndex = req.mapIndex;
  const msg = buildMapUpdate111(conn.txDegree, req.mapProperty, req.mapIndex);
  for (const member of room.members) member.send(msg);
  console.log(`[room] mapchange 86 prop=0x${req.mapProperty.toString(16)} idx=${req.mapIndex} → 111 × ${room.members.size}`);
});

/** Leave path shared by C→S 78 and socket close: remove member, broadcast S→C 104
 *  (`u8 slot, u32 key, u8 kicked=0` = LeaveSession) to the REMAINING members
 *  (the leaver resets locally before sending 78 — evidence §離房). */
export function leaveRoom(conn: Connection): void {
  const room = getRoom(conn.roomKey);
  if (!room) return;
  const removed = removeMember(room, conn);
  if (!removed) return;
  const msg = buildRemovePlayer104(conn.txDegree, removed.slot, removed.playerKey, 0);
  for (const member of room.members) member.send(msg);
  console.log(
    `[room] leave key=${room.key} slot=${removed.slot} key=0x${removed.playerKey.toString(16)} → 104 × ${room.members.size}`,
  );
}

/** C→S `78` — leave room, bodyless (62F476: session reset then opcode 78, no fields). */
onOpcode(78, (conn, _opcode, body) => {
  const rem = decodeLeave78(body);
  if (rem !== 0) console.log(`[room] leave 78 with ${rem} trailing byte(s)`);
  leaveRoom(conn);
});

/** C→S `87` — character-select nibble (any member with a local slot mapping).
 *  → S→C 107 to all: byte1 = mapped room slot, byte2 = slotAttrB (0), byte3 = 0xF0
 *  (otherSlot 15 = documented no second-slot update). */
onOpcode(87, (conn, _opcode, body) => {
  const req = decodeCharSel87(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] charsel 87 without room — ignored'); return; }
  const slot = localIndexToSlot(room, conn, req.localIndex);
  if (slot === undefined) {
    console.log(`[room] charsel 87 localIndex=${req.localIndex} unmapped — ignored`); return;
  }
  const msg = buildCharSel107(conn.txDegree, slot, req.nibble, 0);
  for (const member of room.members) member.send(msg);
  console.log(`[room] charsel 87 slot=${slot} nibble=${req.nibble} → 107 × ${room.members.size}`);
});

/** C→S `88` — selection (local index → room slot; selection → slotBits[1] low 6 bits).
 *  → S→C 108 to all (`u8 slot, u8 selection, u8 trailing=0`). */
onOpcode(88, (conn, _opcode, body) => {
  const req = decodeCharSel88(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] charsel 88 without room — ignored'); return; }
  const slot = localIndexToSlot(room, conn, req.localIndex);
  if (slot === undefined) {
    console.log(`[room] charsel 88 localIndex=${req.localIndex} unmapped — ignored`); return;
  }
  const bits = room.bits.get(conn);
  if (bits) bits[1] = (bits[1] & ~0x3f) | (req.selection & 0x3f);
  const msg = buildCharSel108(conn.txDegree, slot, req.selection, 0);
  for (const member of room.members) member.send(msg);
  console.log(`[room] charsel 88 slot=${slot} selection=${req.selection} → 108 × ${room.members.size}`);
});

/** C→S `90` — host slot open/close (host = slot 0). flags bit0 → slot state;
 *  → S→C 109 to all (echo packed byte; host-only pending clear is client-side). */
onOpcode(90, (conn, _opcode, body) => {
  const req = decodeSlotToggle90(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] slottoggle 90 without room — ignored'); return; }
  if (!isHost(room, conn)) { console.log('[room] slottoggle 90 from non-host — ignored'); return; }
  if (req.roomSlot > 7) { console.log(`[room] slottoggle 90 slot=${req.roomSlot} out of range — ignored`); return; }
  setSlotOpen(room, req.roomSlot, req.flags);
  const msg = buildSlotToggle109(conn.txDegree, req.roomSlot, req.flags);
  for (const member of room.members) member.send(msg);
  console.log(`[room] slottoggle 90 slot=${req.roomSlot} flags=0x${req.flags.toString(16)} → 109 × ${room.members.size}`);
});

import type { Database } from 'bun:sqlite';
let dbRef: Database | null = null;
export function bindDb(db: Database): void {
  dbRef = db;
}

let udpRef: UdpState | null = null;
export function bindUdp(state: UdpState): void {
  udpRef = state;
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
