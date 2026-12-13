// Prepare handlers — C→S 83 (room field) / 85 (ready) / 93 (start) / 86 (map change
// or room-detail request, dual shape) → S→C 94 / 105 / 114+115+137 / 111 / 86.
// Evidence: packet-match-lifecycle §1–§2 (Prepare), C116 (115 → stage 13), C121 (137).
import type { Connection } from '../connection';
import { onOpcode } from '../registry';
import {
  buildPrepareField94,
  buildRoomDetail86,
  decodeDetailRequest86,
  decodePrepare83,
  type RoomDetailSlot,
  buildPwdResult231,
} from '../../protocol/room';
import { getRoom, isHost, setReady } from '../rooms';
import {
  buildMapSync115,
  buildMapUpdate111,
  buildSlotUpdate105,
  buildStartAck114,
  decodeMapChange86,
  decodePracticeSlot96,
  decodeReady85,
  decodeSlotCfg89,
  decodeStart93,
  decodeTitleReq94,
} from '../../protocol/prepare';
import { buildStartInit137, PEER_SLOTS_137 } from '../../protocol/game';
import { buildGameStartInit } from './game';

/** C→S `83` (Prepare) — room field modify: str title, str password [, u8 option, u8 type].
 *  【Server 決定】reply S→C 94 long form (our category ∉ {43..71,80,81}) to ALL room members
 *  (official ack/broadcast = match-lifecycle 未證 → decision). */
onOpcode(83, (conn, _opcode, body) => {
  const f = decodePrepare83(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) {
    console.log('[prepare] field 83 without room — ignored');
    return;
  }
  const pwdChanged = f.password !== room.password;
  room.title = f.title.slice(0, 21); // client TX truncates >22→21 (match-lifecycle)
  room.password = f.password;
  if (f.roomOption !== null) room.roomOption = f.roomOption;
  if (f.roomType !== null) room.roomType = f.roomType;
  const reply = buildPrepareField94(conn.txDegree, {
    title: room.title, password: room.password, roomOption: room.roomOption, roomType: room.roomType,
  });
  for (const member of room.members) member.send(reply);
  console.log(`[prepare] field 83 title="${room.title}" → 94 long × ${room.members.size}`);
  // r101 (C124): a password CHANGE also earns S→C 231 PwdChangedSuccess
  // (u8==1; reader sub_4F48A8/sub_4FBA15) to the changer — pairing by law
  // semantics, 【Server 決定】(official trigger unpinned).
  if (pwdChanged) {
    conn.send(buildPwdResult231(conn.txDegree, true));
    console.log('[prepare] password changed → 231 PwdChangedSuccess to changer');
  }
});

/** C→S `85` — Ready: update slotBits ready field, broadcast S→C 105 to the room
 *  【Server 決定】official incremental publishing = E06 external; shape evidenced. */
onOpcode(85, (conn, _opcode, body) => {
  const req = decodeReady85(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[prepare] ready 85 without room — ignored'); return; }
  const slot = room.slots.get(conn) ?? 0;
  const bits = setReady(room, conn, req.ready);
  const msg = buildSlotUpdate105(conn.txDegree, slot, bits, 0);
  for (const member of room.members) member.send(msg);
  console.log(`[prepare] ready slot=${slot} ready=${req.ready} stamp=0x${req.eventCacheStamp.toString(16)} → 105 × ${room.members.size}`);
});

/** C→S `93` — Start: broadcast S→C 114 (ack, result=0) then 115 (Game switch, normal mode)
 *  then 137 (Game start init — 【Server 決定】sent in the same burst right after 115; the
 *  offline evidence documents no client trigger before 137 and no wait signal after 115).
 *  115's own values: mapNameIndex=0/mapText=""/mapSelector=0 (client validation: prefix
 *  match + in-range → passes), roundContext=0, hasEventData=0; official order/result =
 *  external. */
onOpcode(93, (conn, _opcode, body) => {
  const req = decodeStart93(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[prepare] start 93 without room — ignored'); return; }
  console.log(
    `[prepare] start mapIdx=${req.selectedMapIndex} prop=0x${req.mapProperty.toString(16)} req=${req.requestedMapIndex} dataCode=${req.mapDataCode} stamp=0x${req.eventCacheStamp.toString(16)}`,
  );
  const entries = [...room.members].map((m) => ({
    slot: room.slots.get(m) ?? 0, attr104: 0, attr80: 0, attr92: 0, ignored: 0, userValue: 0,
  }));
  const ack = buildStartAck114(conn.txDegree, 0);
  const sync = buildMapSync115(conn.txDegree, {
    roundContext: 0, mapNameIndex: 0, mapText: '', mapSelector: 0,
    attrA: 0, attrB: 0, entries,
  });
  const startInit = buildGameStartInit(room);
  const init = buildStartInit137(conn.txDegree, startInit);
  const present = startInit.peers.filter((p) => p.present).length;
  for (const member of room.members) { member.send(ack); member.send(sync); member.send(init); }
  console.log(
    `[prepare] start → 114+115+137 × ${room.members.size} (${entries.length} entries, ${present}/${PEER_SLOTS_137} peers present)`,
  );
});

/** 86 detail request (C122, remaining = 2): reply with the 8-slot table of
 *  room `key` — valid=0 when the room is missing; 【Server 決定】attrs=0,
 *  playerText=accountId, tail=0. */
function replyRoomDetail(conn: Connection, key: number): void {
  const target = getRoom(key);
  if (!target) {
    conn.send(buildRoomDetail86(conn.txDegree, 0, []));
    console.log(`[lobby] detail86 key=${key} → valid=0 (no such room)`);
    return;
  }
  const slots: RoomDetailSlot[] = [];
  for (let slot = 0; slot < 8; slot++) {
    const member = [...target.slots.entries()].find(([, s]) => s === slot)?.[0];
    slots.push(
      member
        ? { present: true, attr: 0, playerText: member.accountId ?? '', attr16: 0, attr2: 0, attr3: 0 }
        : { present: false, attr: 0, playerText: '', attr16: 0, attr2: 0, attr3: 0 },
    );
  }
  conn.send(buildRoomDetail86(conn.txDegree, 1, slots, 0));
  const occupied = slots.filter((s) => s.present).length;
  console.log(`[lobby] detail86 key=${key} → valid=1 (${occupied}/8 slots) — 【Server 決定】attrs=0, playerText=accountId, tail=0`);
}

/** C→S `86` has two shapes (C122): a room-detail request (`u16 roomListKey`, body
 *  remaining = 2 → S→C 86 detail reply to the requester) and the owner map change
 *  (`u16 mapProperty, u32 selectedMapIndex`, remaining = 6 → store + broadcast 111).
 *  The branch keys on exact body length — the two forms are unambiguous on the wire. */
onOpcode(86, (conn, _opcode, body) => {
  if (body.remaining === 2) {
    replyRoomDetail(conn, decodeDetailRequest86(body, 2));
    return;
  }
  const req = decodeMapChange86(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[prepare] mapchange 86 without room — ignored'); return; }
  room.mapProperty = req.mapProperty;
  room.mapIndex = req.mapIndex;
  const msg = buildMapUpdate111(conn.txDegree, req.mapProperty, req.mapIndex);
  for (const member of room.members) member.send(msg);
  console.log(`[prepare] mapchange 86 prop=0x${req.mapProperty.toString(16)} idx=${req.mapIndex} → 111 × ${room.members.size}`);
});

// --- r102 (C132/C134) ----------------------------------------------------------

/** C→S `94` — title-only change (chat command 27 = "/rt" + "/방제"): str title.
 *  Client gates non-leaders locally (RoomLeaderOnly, sub_62C6C5) and truncates
 *  args >22 → 21 bytes before TX (sub_4189C7) — the server re-applies the same
 *  sanitize defensively. Reply = S→C 94 field echo to ALL members (same packet
 *  the 83 path uses; official pairing = match-lifecycle §1). */
onOpcode(94, (conn, _opcode, body) => {
  const { title } = decodeTitleReq94(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[prepare] title 94 without room — ignored'); return; }
  if (!isHost(room, conn)) {
    console.log('[prepare] title 94 from non-host — dropped (RoomLeaderOnly)');
    return;
  }
  room.title = title.slice(0, 21); // client TX sanitizes >22→21 (case 27 evidence)
  const reply = buildPrepareField94(conn.txDegree, {
    title: room.title, password: room.password, roomOption: room.roomOption, roomType: room.roomType,
  });
  for (const member of room.members) member.send(reply);
  console.log(`[prepare] title 94 → "${room.title}" → 94 echo × ${room.members.size}`);
});

/** C→S `89` — Prepare AI/strategy slot config (u8×4, AIBattle cmd map 4000/4100
 *  family). Record-only: AI-slot semantics = E01 external, no S→C counterpart. */
onOpcode(89, (_conn, _opcode, body) => {
  const s = decodeSlotCfg89(body, 2);
  console.log(
    `[prepare] slot cfg 89 room=${s.roomValue} param=${s.param} flag=${s.flag} slotVal=${s.slotValue} — recorded, no reply`,
  );
});

/** C→S `96` — Practice slot toggle (u8 slot, u8 flag; cmds 3600-3607/3700-3707).
 *  Record-only: practice pairing = E06 external, no S→C counterpart. */
onOpcode(96, (_conn, _opcode, body) => {
  const s = decodePracticeSlot96(body, 2);
  console.log(`[prepare] practice slot 96 slot=${s.slot} flag=${s.flag} — recorded, no reply`);
});
