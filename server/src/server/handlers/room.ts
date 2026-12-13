// Room member ops — leave (78 → 104), character select (87/88 → 107/108), slot toggle
// (90 → 109) and the ban/kick vote chain (91 → 112 → 92 → 113 [+ 104], refusals 118/119).
// Evidence: packet-gameplay §1, packet-match-lifecycle (§104, §離房), C121 (126 lives in game.ts).
import type { Connection } from '../connection';
import { onOpcode } from '../registry';
import {
  buildCharSel107,
  buildCharSel108,
  buildRemovePlayer104,
  buildSlotToggle109,
  buildBanPrompt112,
  buildBanResult113,
  buildBanNotice118,
  buildBanCause119,
  decodeCharSel87,
  decodeCharSel88,
  decodeKick91,
  decodeLeave78,
  decodeVote92,
  decodeSlotToggle90,
} from '../../protocol/prepare';
import {
  cancelVote,
  castVote,
  getRoom,
  hasChief,
  isHost,
  localIndexToSlot,
  removeMember,
  setSlotOpen,
  startVote,
  type Room,
} from '../rooms';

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

// --- ban/kick vote (91 → 112 → 92 → 113 [+ 104]) --------------------------------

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
 *  requires the master bit); hasSuperChief logged, unused (rule = external).
 *  Two server-side refusals (C122; official triggers external E06): a room with no
 *  chief (slot 0 empty) → S→C 119 reason 0 to the requester only; a target that IS
 *  the chief → S→C 118 subtype 2 (BanChiefNotStart — the pre-start phase) to the
 *  requester only. Both notifications make the receiving client reset and send 78. */
onOpcode(91, (conn, _opcode, body) => {
  const req = decodeKick91(body, 2);
  const room = getRoom(conn.roomKey);
  if (!room) { console.log('[room] kick 91 without room — ignored'); return; }
  if (!hasChief(room)) {
    conn.send(buildBanCause119(conn.txDegree, 0));
    console.log('[room] kick 91 in chiefless room → 119(0) to requester');
    return;
  }
  const target = [...room.members].find((m) => m.roomPlayerKey === req.targetKey);
  if (target && room.slots.get(target) === 0) {
    conn.send(buildBanNotice118(conn.txDegree, 2));
    console.log(`[room] kick 91 target=chief key=0x${req.targetKey.toString(16)} → 118(2) to requester`);
    return;
  }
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
