// Prepare handlers — C→S 83 (room field) / 85 (ready) / 93 (start) / 86 (map change)
// → S→C 94 / 105 / 114+115+137 / 111.
// Evidence: packet-match-lifecycle §1–§2 (Prepare), C116 (115 → stage 13), C121 (137).
import { onOpcode } from '../registry';
import { buildPrepareField94, decodePrepare83 } from '../../protocol/room';
import { getRoom, setReady } from '../rooms';
import {
  buildMapSync115,
  buildMapUpdate111,
  buildSlotUpdate105,
  buildStartAck114,
  decodeMapChange86,
  decodeReady85,
  decodeStart93,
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
  room.title = f.title.slice(0, 21); // client TX truncates >22→21 (match-lifecycle)
  room.password = f.password;
  if (f.roomOption !== null) room.roomOption = f.roomOption;
  if (f.roomType !== null) room.roomType = f.roomType;
  const reply = buildPrepareField94(conn.txDegree, {
    title: room.title, password: room.password, roomOption: room.roomOption, roomType: room.roomType,
  });
  for (const member of room.members) member.send(reply);
  console.log(`[prepare] field 83 title="${room.title}" → 94 long × ${room.members.size}`);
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

/** C→S `86` — map change (owner): store + broadcast S→C 111. */
onOpcode(86, (conn, _opcode, body) => {
  const req = decodeMapChange86(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[prepare] mapchange 86 without room — ignored'); return; }
  room.mapProperty = req.mapProperty;
  room.mapIndex = req.mapIndex;
  const msg = buildMapUpdate111(conn.txDegree, req.mapProperty, req.mapIndex);
  for (const member of room.members) member.send(msg);
  console.log(`[prepare] mapchange 86 prop=0x${req.mapProperty.toString(16)} idx=${req.mapIndex} → 111 × ${room.members.size}`);
});
