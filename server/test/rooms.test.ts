import { expect, test } from 'bun:test';

test('rooms: stable playerKey, host=slot0, slotOpen toggle, removeMember lifecycle', async () => {
  const { createRoom, joinRoom, assignSlot, removeMember, isHost, setSlotOpen, getRoom } =
    await import('../src/server/rooms');
  const { Connection } = await import('../src/server/connection');
  // minimal fake sockets (never used — we do not send)
  const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;
  const a = new Connection(fake(), () => {}, undefined as never);
  const b = new Connection(fake(), () => {}, undefined as never);
  const room = createRoom(0x1234, a);
  expect(room.slotOpen.every(Boolean)).toBe(true);
  expect(a.roomPlayerKey).toBe(0x100); // stable key at create
  expect(isHost(room, a)).toBe(true);

  const j = joinRoom(room.key, 0x1234, '');
  expect('room' in j).toBe(true);
  if ('room' in j) {
    const slot = assignSlot(j.room, b);
    expect(slot).toBe(1);
    expect(b.roomPlayerKey).toBe(0x101);
    expect(isHost(j.room, b)).toBe(false);

    // host closes slot 2 (empty) → assignSlot skips it
    setSlotOpen(j.room, 2, 0);
    expect(j.room.slotOpen[2]).toBe(false);
    const c = new Connection(fake(), () => {}, undefined as never);
    expect(assignSlot(j.room, c)).toBe(3); // slot2 closed → next free open = 3
    const cKey = c.roomPlayerKey;
    // reopen + remove c → later joins reuse open slots
    setSlotOpen(j.room, 2, 1);
    const gone = removeMember(j.room, c);
    expect(gone).toEqual({ slot: 3, playerKey: cKey });
    expect(c.roomPlayerKey).toBeUndefined();
    expect(c.roomKey).toBeUndefined();
    expect(getRoom(room.key)).toBeDefined();

    // remove everyone → room destroyed
    removeMember(j.room, b);

    const last = removeMember(j.room, a);
    expect(last?.slot).toBe(0);
    expect(getRoom(room.key)).toBeUndefined();
  }
});

test('rooms vote state machine: pass/fail/errors/cancel', async () => {
  const { createRoom, joinRoom, assignSlot, startVote, castVote, cancelVote, removeMember } =
    await import('../src/server/rooms');
  const { Connection } = await import('../src/server/connection');
  const fake = () => ({ write: () => {}, end: () => {}, remoteAddress: 'x', remotePort: 1 }) as never;
  const a = new Connection(fake(), () => {}, undefined as never);
  const b = new Connection(fake(), () => {}, undefined as never);
  const c = new Connection(fake(), () => {}, undefined as never);
  const room = createRoom(1, a); // a = requester (host, slot0)
  room.members.add(b);
  assignSlot(room, b); // b = target
  room.members.add(c);
  assignSlot(room, c); // c = voter

  const bKey = b.roomPlayerKey ?? 0;
  const aKey = a.roomPlayerKey ?? 0;

  // errors: self / unknown key / active
  expect(startVote(room, a, aKey)).toEqual({ error: 'self' });
  expect(startVote(room, a, 0x777)).toEqual({ error: 'no-target' });
  const s1 = startVote(room, a, bKey);
  expect('error' in s1).toBe(false);
  if (!('error' in s1)) {
    expect(s1.vote).not.toBeNull(); // c must still reply
    // double-start blocked
    expect(startVote(room, a, bKey)).toEqual({ error: 'active' });
    // wrong key / non-pending voter ignored
    expect(castVote(room, a, bKey, 1)).toEqual({ outcome: 'ignored', why: 'not-pending' }); // requester auto-agreed
    expect(castVote(room, b, bKey, 1)).toEqual({ outcome: 'ignored', why: 'not-pending' }); // target not a voter
    expect(castVote(room, c, 0x999, 1)).toEqual({ outcome: 'ignored', why: 'mismatch' });
    // decline → fail
    expect(castVote(room, c, bKey, 0)).toEqual({ outcome: 'fail', vote: s1.vote });
    expect(room.vote).toBeNull();
  }

  // second round: agree → pass
  const s2 = startVote(room, a, bKey);
  expect('error' in s2).toBe(false);
  if (!('error' in s2) && s2.vote) {
    const mid = castVote(room, c, bKey, 1);
    expect(mid).toEqual({ outcome: 'pass', vote: s2.vote });
    expect(room.vote).toBeNull();
  }

  // cancel on leave
  const s3 = startVote(room, a, bKey);
  expect('error' in s3).toBe(false);
  expect(cancelVote(room, 'test')).toBe(true);
  expect(room.vote).toBeNull();
  expect(cancelVote(room, 'test')).toBe(false); // nothing to cancel

  // two-member room: requester + target only → immediate pass (vote === null)
  removeMember(room, c);
  const s4 = startVote(room, a, bKey);
  expect('error' in s4).toBe(false);
  if (!('error' in s4)) expect(s4.vote).toBeNull();
});
