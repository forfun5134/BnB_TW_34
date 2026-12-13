// Lobby handlers — C→S 80 (create) / 76 (join) / 77 (auto-join → S→C 84) →
// S→C 82/83 plus 103 snapshots.
// Evidence: packet-gameplay §1, packet-match-lifecycle §1 (建房／入房), spec C105/C107, C122.
import type { Connection } from '../connection';
import { onOpcode } from '../registry';
import {
  buildCreateResult82,
  buildFindEmpty84,
  buildJoinResult83,
  buildSetPlayer103,
  decodeAutoJoin77,
  decodeCreate80,
  decodeJoin76,
  type SetPlayer103,
} from '../../protocol/room';
import { assignSlot, createRoom, findAutoJoinRoom, getRoom, joinRoom, type Room } from '../rooms';
import { decodeUserPageIndex } from '../../protocol/channel';
import { decodeAdminPopup104, decodeMyPageCmd103, decodeUserRestrict105 } from '../../protocol/dialog';
import { decodeLobbySelect67, decodeSelectSubmit81, decodeStageConfirm264, decodeStagePing306 } from '../../protocol/lobbycmd';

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
  console.log(`[lobby] snapshot 103 × ${room.members.size} member(s) → conn`);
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

/** Join-side membership bookkeeping shared by 76 (manual/invite/type128) and
 *  77 (auto-join): member set, slot assignment, roomKey. */
function attachToRoom(conn: Connection, room: Room): void {
  room.members.add(conn);
  assignSlot(room, conn);
  conn.roomKey = room.key;
}

/** Join-complete tail shared by 76/77: push the 103 snapshot to the joiner and
 *  the joiner's 103 to existing members — runs after the success reply (83/84)
 *  so the client's stage transition keys off that reply first. */
function finishJoin(conn: Connection, roomKey: number): void {
  pushSnapshot(conn, roomKey);
  notifyMembersOfJoiner(conn, roomKey);
}

// --- handlers ------------------------------------------------------------------

/** C→S `80` — create room (gameplay §1; degree 2). */
onOpcode(80, (conn, _opcode, body) => {
  const req = decodeCreate80(body, 2);
  const room = createRoom(req.value, conn);
  conn.send(buildCreateResult82(conn.txDegree, 0, room.key, room.value, room.attrA, room.attrB, room.fireIcon));
  console.log(`[lobby] create → 82 result=0 key=${room.key}`);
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
    console.log(`[lobby] join key=${req.key} → 83 result=${outcome.error}`);
    return;
  }
  const room = outcome.room;
  attachToRoom(conn, room);
  conn.send(buildJoinResult83(conn.txDegree, 0, room.fireIcon, room.key, room.attrB, room.attrA));
  console.log(`[lobby] join key=${room.key} variant=${req.variant} → 83 result=0`);
  finishJoin(conn, room.key);
});

/** C→S `77` — auto-join (找空房): u8 count, count×u8 playerChoice, u8 joinType.
 *  【Server 決定】joinType and the per-player choices are recorded only (official use
 *  external); pick = first room (creation order) with a free slot and no password;
 *  success replies S→C 84 result=0 + 103 snapshots + joiner notify (mirrors the 76
 *  join flow — the client resets and schedules Prepare itself); none found →
 *  84 result=2 (CantFindEmptyRoom); already in a room → 84 result=2 as well. */
onOpcode(77, (conn, _opcode, body) => {
  const req = decodeAutoJoin77(body, 2);
  console.log(
    `[lobby] autojoin77 count=${req.count} choices=[${req.choices.join(',')}] type=${req.joinType}`,
  );
  if (conn.roomKey !== undefined) {
    conn.send(buildFindEmpty84(conn.txDegree, 2));
    console.log('[lobby] autojoin77 while in room → 84 result=2');
    return;
  }
  const room = findAutoJoinRoom();
  if (!room) {
    conn.send(buildFindEmpty84(conn.txDegree, 2));
    console.log('[lobby] autojoin77 → 84 result=2 (no empty room)');
    return;
  }
  attachToRoom(conn, room);
  conn.send(buildFindEmpty84(conn.txDegree, 0, room));
  console.log(`[lobby] autojoin77 key=${room.key} → 84 result=0`);
  finishJoin(conn, room.key);
});

// --- CUserMap page requests (C136) --------------------------------------------
// C→S 64/79 = u16 index into CUserMap list A/B (pending-flag handshake with
// S→C 72/69). Page contents (UserSimpleInfo records) are E-domain — no offline
// evidence of what the official server returns → record-only, no reply.

/** C→S `64` — CUserMap list-A page request (`u16 index`; answers S→C 72). */
onOpcode(64, (_conn, _opcode, body) => {
  const req = decodeUserPageIndex(body, 2);
  console.log(`[lobby] user page 64 index=${req.index} — recorded, no reply`);
});

/** C→S `79` — CUserMap list-B page request (`u16 index`; answers S→C 69).
 *  NOT the channel-cache S→C 79 (stamp gate) — bidirectional same-number. */
onOpcode(79, (_conn, _opcode, body) => {
  const req = decodeUserPageIndex(body, 2);
  console.log(`[lobby] user page 79 index=${req.index} — recorded, no reply`);
});

// --- Dialog submissions (C139) -------------------------------------------------
// PUserInfoResult 頁面後續命令 family dialogs. Same-number S→C 103/104/105 are
// the room snapshot builders (SET_PLAYER/REMOVE_PLAYER/SLOT_UPDATE) — unrelated;
// these handlers only consume the C→S direction.

/** C→S `103` — CMyPageDialog command `u8×2`. */
onOpcode(103, (_conn, _opcode, body) => {
  const req = decodeMyPageCmd103(body, 2);
  console.log(`[lobby] mypage 103 a=${req.a} b=${req.b} — recorded, no reply`);
});

/** C→S `104` — CAdminPopupDlg option pick `u16 seq, u32 value, u8 option`. */
onOpcode(104, (_conn, _opcode, body) => {
  const req = decodeAdminPopup104(body, 2);
  console.log(
    `[lobby] admin popup 104 seq=${req.seq} value=${req.value} option=${req.option} — recorded, no reply`,
  );
});

/** C→S `105` — CUserRestrictDlg Enter/OK submission `str,u16,u8,str,u8`. */
onOpcode(105, (_conn, _opcode, body) => {
  const req = decodeUserRestrict105(body, 2);
  console.log(
    `[lobby] user restrict 105 s1="${req.s1}" x=${req.x} y=${req.y} s2="${req.s2}" z=${req.z} — recorded, no reply`,
  );
});

// --- C145/C146 lobby/stage commands (all record-only) -------------------------

/** C→S `67` — lobby list select `u16 idx, u32 id`. */
onOpcode(67, (_conn, _opcode, body) => {
  const { idx, id } = decodeLobbySelect67(body, 2);
  console.log(`[lobby] C→S 67 idx=${idx} id=${id} — recorded, no reply`);
});

/** C→S `81` — server/channel select submit (pending-set family with 12). */
onOpcode(81, (_conn, _opcode, body) => {
  const { a, b } = decodeSelectSubmit81(body, 2);
  console.log(`[lobby] C→S 81 a=${a} b=${b} — recorded, no reply`);
});

/** C→S `264` — empty stage confirm (cfg(14), state==79). */
onOpcode(264, (_conn, _opcode, body) => {
  decodeStageConfirm264(body, 2);
  console.log(`[lobby] C→S 264 stage confirm (empty) — recorded, no reply`);
});

/** C→S `306` — stage init `u8(0)` (client sends one per list entry). */
onOpcode(306, (_conn, _opcode, body) => {
  const { value } = decodeStagePing306(body, 2);
  console.log(`[lobby] C→S 306 value=${value} — recorded, no reply`);
});
