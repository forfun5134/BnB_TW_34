// Room handlers — Lobby (80/76 → 82/83), Prepare (83/94, 85/105, 93/114+115,
// 86/111), host ops (87/88/90 → 107/108/109) and leave (78 → 104).
// Evidence: packet-gameplay §1, packet-match-lifecycle (pending table, §104, §離房).
import type { Connection } from '../connection';
import { onOpcode } from '../registry';
import {
  buildCreateResult82,
  buildJoinResult83,
  buildPrepareField94,
  buildSetPlayer103,
  decodeCreate80,
  decodeJoin76,
  decodePrepare83,
  type SetPlayer103,
} from '../../protocol/room';
import {
  assignSlot,
  cancelVote,
  castVote,
  createRoom,
  getRoom,
  isHost,
  joinRoom,
  localIndexToSlot,
  removeMember,
  setReady,
  setSlotOpen,
  startVote,
  type Room,
} from '../rooms';
import {
  buildCharSel107,
  buildCharSel108,
  buildMapSync115,
  buildMapUpdate111,
  buildRemovePlayer104,
  buildSlotToggle109,
  buildSlotUpdate105,
  buildStartAck114,
  buildBanPrompt112,
  buildBanResult113,
  decodeCharSel87,
  decodeCharSel88,
  decodeKick91,
  decodeLeave78,
  decodeVote92,
  decodeMapChange86,
  decodeReady85,
  decodeSlotToggle90,
  decodeStart93,
} from '../../protocol/prepare';
import {
  buildStartInit137,
  decodeSpawn126,
  ipv4ToWireDword,
  PEER_SLOTS_137,
  type StartInit137,
  type StartPeer137,
} from '../../protocol/game';
import { getUdpState } from './session';
import { PORT, REDIRECT_IPV4 } from '../../config';

// --- snapshot helpers ----------------------------------------------------------

/** 【Server 決定】push S→C 103 for every member (spec L101: 快照制先做; official first
 *  packet after 82/83 = E06 external). Values: joinIndicator=0 (no JoinSession msg),
 *  slotBits = current room state (stable playerKey per membership, r90), UserBody zeros
 *  + name=accountId, accessory empty. */
function buildMemberBody(room: Room, member: Connection): SetPlayer103 {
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

/** Broadcast a body to every member of the sender's room; returns false when not in a room. */
function broadcast(conn: Connection, msg: Uint8Array, tag: string): boolean {
  const room = getRoom(conn.roomKey);
  if (!room) {
    console.log(`[room] ${tag} without room — ignored`);
    return false;
  }
  for (const member of room.members) member.send(msg);
  return true;
}

// --- handlers ------------------------------------------------------------------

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

/** Build the S→C 137 start-init payload for a room. 【Server 決定】field values
 *  (offline evidence fixes the schema, not the values): clockArgument=0 (meaning
 *  unevidenced — 50C54F only stores it at timer +20), gameToken=0x54570001 (low8 = UDP T;
 *  peer UDP relay not implemented yet), timerA=60 (×1000 → +14708=60000ms; MUST be ≠0 —
 *  +14708 gates the client's TX126, C37), timerB=0, tickMode=1 (client takes the fixed
 *  30ms step instead of its cfg(56)+144440 branch), udp endpoint = this server's own UDP
 *  (F09: TCP port+1; IPv4 from the deployment profile), localPeerAttribute=0. Peer
 *  entries: room slots 0..7 from membership (slots 8..9 have no session record → absent);
 *  addresses = per-source-IP UDP endpoint map (the UDP side carries no userId, so
 *  same-IP members share the last-seen endpoint), unused address slots stay zero
 *  (676434 skips the zero sentinel). */
function buildGameStartInit(room: Room): StartInit137 {
  const udp = getUdpState();
  const bySlot = new Map<number, Connection>();
  for (const [member, slot] of room.slots) bySlot.set(slot, member);
  const peers: StartPeer137[] = [];
  for (let slot = 0; slot < PEER_SLOTS_137; slot++) {
    const member = bySlot.get(slot);
    if (!member) {
      peers.push({ present: false, addrs: [] });
      continue;
    }
    const ip = member.remoteAddress();
    const ep = ip && udp ? udp.endpoints.get(ip) : undefined;
    peers.push({
      present: true,
      addrs: [
        { ipv4: ep ? ipv4ToWireDword(ep.address) : 0, port: ep?.port ?? 0 },
        { ipv4: 0, port: 0 },
        { ipv4: 0, port: 0 },
      ],
    });
  }
  return {
    clockArgument: 0,
    gameToken: 0x54570001,
    timerA: 60,
    timerB: 0,
    tickMode: 1,
    udpServerIPv4: REDIRECT_IPV4,
    udpServerPort: (PORT + 1) & 0xffff,
    localPeerAttribute: 0,
    peers,
  };
}

/** C→S `93` — Start: broadcast S→C 114 (ack, result=0) then 115 (Game switch, normal mode)
 *  then 137 (Game start init — 【Server 決定】sent in the same burst right after 115; the
 *  offline evidence documents no client trigger before 137 and no wait signal after 115).
 *  115's own values: mapNameIndex=0/mapText=""/mapSelector=0 (client validation: prefix
 *  match + in-range → passes), roundContext=0, hasEventData=0; official order/result =
 *  external. */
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
  const startInit = buildGameStartInit(room);
  const init = buildStartInit137(conn.txDegree, startInit);
  const present = startInit.peers.filter((p) => p.present).length;
  for (const member of room.members) { member.send(ack); member.send(sync); member.send(init); }
  console.log(
    `[room] start → 114+115+137 × ${room.members.size} (${entries.length} entries, ${present}/${PEER_SLOTS_137} peers present)`,
  );
});

/** C→S `126` — Game spawn/slot notice (4×u8; the client only sends it after a 137 set
 *  +14708≠0 — C37). The four bytes' meaning is unevidenced, and the offline evidence
 *  shows no server reply — decode and record only 【Server 決定】(unknown responses are
 *  not invented). */
onOpcode(126, (conn, _opcode, body) => {
  const req = decodeSpawn126(body, 2);
  console.log(
    `[room] game 126 a=${req.a} b=${req.b} slot=${req.slot} c=${req.c} — recorded, no reply`,
  );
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
  cancelVote(room, 'member-left'); // any membership change cancels an active vote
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

// --- ban/kick vote (91 → 112 → 92 → 113 [+ 104]) ------------------------------

/** Pass: 113 subtype 2 to everyone except the target, then 104 (kicked=1) to the
 *  remaining members AND the removed target. 【Server 決定】order 113→104
 *  (match-lifecycle: the order is not evidenced; 113 alone never removes). */
function banPass(room: Room, target: Connection): void {
  const name = target.accountId ?? '';
  const targetKey = target.roomPlayerKey ?? 0;
  const result113 = buildBanResult113(3, 2, name);
  for (const member of room.members) {
    if (member !== target) member.send(result113);
  }
  const removed = removeMember(room, target);
  if (!removed) return;
  const msg104 = buildRemovePlayer104(3, removed.slot, removed.playerKey, 1); // kicked=1 → BannedBySuperChief path
  for (const member of room.members) member.send(msg104);
  if (target.isOpen) target.send(msg104);
  console.log(
    `[room] ban pass target=0x${targetKey.toString(16)} slot=${removed.slot} → 113(2)+104(kicked=1)`,
  );
}

/** Fail: 113 subtype 3 to everyone except the target. */
function banFail(room: Room, target: Connection): void {
  const result113 = buildBanResult113(3, 3, target.accountId ?? '');
  for (const member of room.members) {
    if (member !== target) member.send(result113);
  }
  console.log(`[room] ban fail target=0x${(target.roomPlayerKey ?? 0).toString(16)} → 113(3)`);
}

/** C→S `91` — kick/ban request. 【Server 決定】host-only (the evidenced client path
 *  requires the master bit); hasSuperChief logged, unused (rule = external). */
onOpcode(91, (conn, _opcode, body) => {
  const req = decodeKick91(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] kick 91 without room — ignored'); return; }
  if (!isHost(room, conn)) { console.log('[room] kick 91 from non-host — ignored'); return; }
  const start = startVote(room, conn, req.targetKey);
  if ('error' in start) {
    console.log(`[room] kick 91 target=0x${req.targetKey.toString(16)} → ${start.error} — ignored`);
    return;
  }
  if (start.vote === null) {
    banPass(room, start.target); // requester is the only voter → immediate pass
    return;
  }
  const prompt = buildBanPrompt112(3, req.targetKey, start.target.accountId ?? '');
  for (const voter of start.vote.pending) voter.send(prompt);
  console.log(
    `[room] kick 91 target=0x${req.targetKey.toString(16)} superChief=${req.hasSuperChief} → 112 × ${start.vote.pending.size}`,
  );
});

/** C→S `92` — vote reply. */
onOpcode(92, (conn, _opcode, body) => {
  const req = decodeVote92(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] vote 92 without room — ignored'); return; }
  const result = castVote(room, conn, req.targetKey, req.agree);
  if (result.outcome === 'ignored') {
    console.log(`[room] vote 92 key=0x${req.targetKey.toString(16)} agree=${req.agree} → ${result.why} — ignored`);
    return;
  }
  if (result.outcome === 'pass') banPass(room, result.vote.target);
  else banFail(room, result.vote.target);
});
