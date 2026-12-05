import { expect, test } from 'bun:test';
import { Observers, type PacketEvent } from '../src/obs/log.ts';

test('recent event counts normalize zero, negative, fractional and non-finite limits', () => {
  const obs = new Observers();
  for (let pid = 0; pid < 600; pid++) obs.record({ direction: 'in', session: 1, pid });
  expect(obs.recent(0)).toEqual([]);
  expect(obs.recent(-1)).toEqual([]);
  expect(obs.recent(-0.5)).toEqual([]);
  expect(obs.recent(1.9).map((e) => e.pid)).toEqual([599]);
  expect(obs.recent(Number.NaN)).toHaveLength(100);
  expect(obs.recent(Infinity)).toHaveLength(100);
  expect(obs.recent(-Infinity)).toHaveLength(100);
  expect(obs.recent()).toHaveLength(100);
  expect(obs.recent(1e9)).toHaveLength(500);
  expect(obs.recent(1e9)[0].pid).toBe(100);
});

test('event history is isolated from both recorded inputs and returned snapshots', () => {
  const obs = new Observers();
  const fields = ['str16:[REDACTED]'];
  const input: Omit<PacketEvent, 'at'> = { direction: 'in', session: 1, pid: 4, fields };
  obs.record(input);
  input.pid = 2000;
  fields[0] = 'changed input';
  expect(obs.recent(1)[0].pid).toBe(4);
  expect(obs.recent(1)[0].fields).toEqual(['str16:[REDACTED]']);
  const returned = obs.recent(1);
  returned[0].pid = 2000;
  returned[0].fields![0] = 'changed snapshot';
  returned.length = 0;
  expect(obs.recent(1)[0].pid).toBe(4);
  expect(obs.recent(1)[0].fields).toEqual(['str16:[REDACTED]']);
  expect(obs.counts()).toEqual({ 4: 1 });
});

test('mutating a sent-id snapshot cannot falsify outbound coverage', () => {
  const obs = new Observers();
  obs.record({ direction: 'out', session: 1, pid: 39 });
  const sent = obs.sentIdSet();
  sent.clear();
  sent.add(10);
  expect([...obs.sentIdSet()]).toEqual([39]);
  expect(obs.pushGaps([10, 39])).toEqual([10]);
});
