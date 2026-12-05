import { expect, test } from 'bun:test';
import { Session } from '../src/session.ts';
import { INCOMING, OUTGOING } from '../src/protocol/opcodes.ts';
import type { PacketEvent } from '../src/obs/log.ts';

/** Exercise the actual reporting method without constructing sockets or DBs. */
function reporter() {
  const events: Array<Omit<PacketEvent, 'at'>> = [];
  const warnings: string[] = [];
  const context = {
    id: 1, state: 'connected', unhandled: new Set<number>(),
    obs: { warn: (message: string) => warnings.push(message),
      record: (event: Omit<PacketEvent, 'at'>) => events.push(event) },
  };
  return { events, warnings,
    report: (pid: number) => Session.prototype.unknown.call(context as never, pid) };
}

test('unrouted diagnostics distinguish bidirectional ids from receive-only ids', () => {
  const { report, events } = reporter();
  const ids = new Set([...Object.keys(INCOMING), ...Object.keys(OUTGOING), '2000'].map(Number));
  for (const pid of ids) {
    report(pid);
    const expected = INCOMING[pid] && !OUTGOING[pid] ? 'server-client-id' : 'no-handler';
    expect(events.at(-1)?.reason, `id ${pid}`).toBe(expected);
  }
  expect(events.find((e) => e.pid === 12)?.reason).toBe('no-handler');
  expect(events.find((e) => e.pid === 50)?.reason).toBe('server-client-id');
  expect(events.find((e) => e.pid === 2000)?.reason).toBe('no-handler');
});

test('repeated unrouted packets are still reported once per id per session', () => {
  const { report, events, warnings } = reporter();
  for (const pid of [12, 12, 50, 50, 2000, 2000]) report(pid);
  expect(events.map((e) => e.pid)).toEqual([12, 50, 2000]);
  expect(warnings.length).toBe(3);
});
