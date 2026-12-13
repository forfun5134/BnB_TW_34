// In-memory room registry — 【Server 決定】 values (official room authority = E06 external):
//   roomListKey = u16, monotonically assigned by the server (client echoes it in 76/83);
//   roomValue   = the u32 the creator sent in 80 (echoed in 82; join must match it);
//   attrA/attrB/fireIcon = 0 (business meaning L13);
//   password    = starts empty; set via Prepare C→S 83 (title/password).
import type { Connection } from './connection';

export interface Room {
  key: number;
  value: number;
  title: string;
  password: string;
  attrA: number;
  attrB: number;
  fireIcon: number;
  roomOption: number;
  roomType: number;
  members: Set<Connection>;
  slots: Map<Connection, number>;
  /** current slotBits[0..2] per member (ready state lives in bits[0] field bits[4:2]). */
  bits: Map<Connection, [number, number, number]>;
  /** current map (C→S 86 → S→C 111). */
  mapProperty: number;
  mapIndex: number;
  /** slot open/close per slot 0..7 (C→S 90 flags bit0 → S→C 109; 【Server 決定】init all open). */
  slotOpen: boolean[];
  /** active ban/kick vote (C→S 91 → 112 → 92 → 113); null when none. */
  vote: ActiveVote | null;
}

/** Active ban/kick vote. 【Server 決定】the requester auto-counts as agree=1 (their
 *  initiation implies consent); every other non-target member must reply agree=1 —
 *  unanimous, any decline fails immediately, no timeout (no evidenced timing). */
export interface ActiveVote {
  targetKey: number;
  target: Connection;
  requester: Connection;
  /** members that still must reply (excludes target and requester). */
  pending: Set<Connection>;
}

const rooms = new Map<number, Room>();
let nextKey = 1;
let nextPlayerKey = 0x100;

/** Stable per-membership playerKey (103 carries it; 104/91 compare the full u32 —
 *  【Server 決定】one key per room membership, assigned at create/join). */
function assignPlayerKey(conn: Connection): number {
  conn.roomPlayerKey = (nextPlayerKey++ & 0xffffffff) >>> 0;
  return conn.roomPlayerKey;
}

export function createRoom(value: number, owner: Connection): Room {
  const key = nextKey++ & 0xffff;
  const room: Room = {
    key, value, title: '', password: '', attrA: 0, attrB: 0, fireIcon: 0,
    roomOption: 0, roomType: 0, members: new Set([owner]), slots: new Map([[owner, 0]]),
    bits: new Map([[owner, [0x03, 0, 0] as [number, number, number]]]),
    mapProperty: 0, mapIndex: 0,
    slotOpen: [true, true, true, true, true, true, true, true],
    vote: null,
  };
  rooms.set(key, room);
  owner.roomKey = key;
  assignPlayerKey(owner);
  console.log(`[room] created key=${key} value=0x${value.toString(16)} owner=${owner.accountId ?? '?'}`);
  return room;
}

export function joinRoom(key: number, value: number, password: string): { room: Room } | { error: 1 | 2 } {
  const room = rooms.get(key);
  if (!room || room.value !== value) return { error: 2 }; // CantJoinRoom
  if (room.password !== '' && room.password !== password) return { error: 1 }; // WrongPassword
  return { room };
}

/** Assign the next free AND open slot (0..7 — room detail scans 8 slots).
 *  【Server 決定】closed slots (C→S 90) are skipped; room-full has no evidenced
 *  error code, so the legacy fallback (slot 7) is kept. */
export function assignSlot(room: Room, conn: Connection): number {
  const used = new Set(room.slots.values());
  let slot = 0;
  while (slot < 8 && (used.has(slot) || !room.slotOpen[slot])) slot++;
  if (slot >= 8) slot = 7; // room-full handling = unevidenced; legacy fallback
  room.slots.set(conn, slot);
  room.bits.set(conn, [slot === 0 ? 0x03 : 0x01, 0, 0]);
  assignPlayerKey(conn);
  return slot;
}

/** Host = slot 0 occupant (master bit 0x02 rides with slot 0 — r88 bits model;
 *  62C6C5 client check reads the master bit of the local slot). */
export function isHost(room: Room, conn: Connection): boolean {
  return room.slots.get(conn) === 0;
}

/** C→S 90: set slot open state (flags bit0) and mirror into the occupant's slotBits[0]. */
export function setSlotOpen(room: Room, roomSlot: number, flags: number): void {
  const open = (flags & 1) === 1;
  room.slotOpen[roomSlot] = open;
  for (const [member, slot] of room.slots) {
    if (slot === roomSlot) {
      const bits = room.bits.get(member);
      if (bits) bits[0] = open ? bits[0] | 1 : bits[0] & ~1;
    }
  }
}

/** Remove a member (C→S 78 or socket close). Destroys the room when empty.
 *  Returns what S→C 104 needs: the freed slot and the member's stable playerKey. */
export function removeMember(
  room: Room, conn: Connection,
): { slot: number; playerKey: number } | undefined {
  const slot = room.slots.get(conn);
  if (slot === undefined) return undefined;
  const playerKey = conn.roomPlayerKey ?? 0;
  room.members.delete(conn);
  room.slots.delete(conn);
  room.bits.delete(conn);
  conn.roomKey = undefined;
  conn.roomPlayerKey = undefined;
  if (room.members.size === 0) {
    rooms.delete(room.key);
    console.log(`[room] destroyed key=${room.key} (empty)`);
  }
  return { slot, playerKey };
}

/** C→S 87/88 local player index → room slot. 【Server 決定】one player per connection
 *  (login creates a single player), so only index 0 maps — to the sender's own slot. */
export function localIndexToSlot(room: Room, conn: Connection, localIndex: number): number | undefined {
  if (localIndex !== 0) return undefined;
  return room.slots.get(conn);
}

/** Set/clear the ready field ((bits[0]>>2)&7 = 1/0) — 4FCF18 semantics. */
export function setReady(room: Room, conn: Connection, ready: number): [number, number, number] {
  const bits = room.bits.get(conn) ?? [0x01, 0, 0];
  const cur = bits[0];
  const field = ready === 1 ? 1 : 0;
  bits[0] = (cur & ~0x1c) | (field << 2);
  room.bits.set(conn, bits);
  return bits;
}

export function getRoom(key: number | undefined): Room | undefined {
  return key === undefined ? undefined : rooms.get(key);
}

// --- ban/kick vote (C→S 91/92 → S→C 112/113) ---------------------------------

export type VoteStartResult =
  | { error: 'active' | 'no-target' | 'self' }
  | { vote: ActiveVote | null; target: Connection }; // vote=null → immediate pass

/** C→S 91: open a vote. Host gate lives in the handler (client text path requires
 *  the master bit); here we only validate target and membership. */
export function startVote(
  room: Room, requester: Connection, targetKey: number,
): VoteStartResult {
  if (room.vote) return { error: 'active' };
  const target = [...room.members].find((m) => m.roomPlayerKey === targetKey);
  if (!target) return { error: 'no-target' };
  if (target === requester) return { error: 'self' };
  const pending = new Set<Connection>();
  for (const m of room.members) {
    if (m !== target && m !== requester) pending.add(m);
  }
  if (pending.size === 0) {
    // requester is the only voter besides the target → immediate pass, no 112 needed
    return { vote: null, target };
  }
  const vote: ActiveVote = { targetKey, target, requester, pending };
  room.vote = vote;
  return { vote, target };
}

export type VoteCastResult =
  | { outcome: 'ignored'; why: 'no-vote' | 'mismatch' | 'not-pending' }
  | { outcome: 'pass' | 'fail'; vote: ActiveVote };

/** C→S 92: count one reply. agree===1 counts as yes; anything else declines. */
export function castVote(
  room: Room, voter: Connection, targetKey: number, agree: number,
): VoteCastResult {
  const vote = room.vote;
  if (!vote) return { outcome: 'ignored', why: 'no-vote' };
  if (vote.targetKey !== targetKey) return { outcome: 'ignored', why: 'mismatch' };
  if (!vote.pending.has(voter)) return { outcome: 'ignored', why: 'not-pending' };
  if (agree !== 1) {
    room.vote = null;
    return { outcome: 'fail', vote };
  }
  vote.pending.delete(voter);
  if (vote.pending.size === 0) {
    room.vote = null;
    return { outcome: 'pass', vote };
  }
  return { outcome: 'ignored', why: 'not-pending' }; // still waiting — not an error
}

/** Any membership change during a vote (leave/close) cancels it — 【Server 決定】. */
export function cancelVote(room: Room, reason: string): boolean {
  if (!room.vote) return false;
  console.log(`[room] vote cancelled (${reason}) target=0x${room.vote.targetKey.toString(16)}`);
  room.vote = null;
  return true;
}

/** Auto-join (C→S 77 → S→C 84) room pick: first room (creation order) with a free
 *  slot and no password. 【Server 決定】official auto-join rules are external (E06). */
export function findAutoJoinRoom(): Room | undefined {
  for (const room of rooms.values()) {
    if (room.members.size < 8 && room.password === '') return room;
  }
  return undefined;
}

/** True when some member occupies slot 0 (the chief/host slot). */
export function hasChief(room: Room): boolean {
  for (const slot of room.slots.values()) if (slot === 0) return true;
  return false;
}
