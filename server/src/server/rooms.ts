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
}

const rooms = new Map<number, Room>();
let nextKey = 1;

export function createRoom(value: number, owner: Connection): Room {
  const key = nextKey++ & 0xffff;
  const room: Room = {
    key, value, title: '', password: '', attrA: 0, attrB: 0, fireIcon: 0,
    roomOption: 0, roomType: 0, members: new Set([owner]), slots: new Map([[owner, 0]]),
  };
  rooms.set(key, room);
  owner.roomKey = key;
  console.log(`[room] created key=${key} value=0x${value.toString(16)} owner=${owner.accountId ?? '?'}`);
  return room;
}

export function joinRoom(key: number, value: number, password: string): { room: Room } | { error: 1 | 2 } {
  const room = rooms.get(key);
  if (!room || room.value !== value) return { error: 2 }; // CantJoinRoom
  if (room.password !== '' && room.password !== password) return { error: 1 }; // WrongPassword
  return { room };
}

/** Assign the next free slot (0..7 — room detail scans 8 slots). */
export function assignSlot(room: Room, conn: Connection): number {
  const used = new Set(room.slots.values());
  let slot = 0;
  while (used.has(slot) && slot < 7) slot++;
  room.slots.set(conn, slot);
  return slot;
}

export function getRoom(key: number | undefined): Room | undefined {
  return key === undefined ? undefined : rooms.get(key);
}
