import { expect, test } from 'bun:test';

/**
 * The flat `fields[]` in tools/incoming2.json cannot express three things:
 * reads inside a `switch` case, reads behind a config/nation gate, and reads
 * through an aliased packet variable.  tools/schema_audit.py re-reads the C to
 * find them, so a new instance shows up here instead of shipping as a wrong
 * payload length.
 *
 * These are baselines, not approvals.  If the count goes up, a handler now
 * depends on something the schema cannot say - investigate before bumping.
 */
const audit = await Bun.file(
  new URL('../../tools/schema_audit.json', import.meta.url).pathname,
).json();

test('no new conditional reads are hidden behind a config or nation gate', () => {
  // Known: id 4 (config keys 5/30), 16/23-25/28/29 (18), 59 (11), 199 (tw), 205 (tw).
  const ids = (audit.conditional_reads as Array<{ id: number }>).map((e) => e.id);
  expect(ids.sort((a, b) => a - b)).toEqual([4, 16, 23, 24, 25, 28, 29, 59, 199, 205]);
});

test('id 4 is known to depend on config key 5 and a per-character loop', () => {
  const id4 = (audit.conditional_reads as Array<{ id: number; gate: string }>)
    .find((e) => e.id === 4);
  expect(id4).toBeDefined();
  expect(id4!.gate).toContain('sub_6550AD(5)');
});

test('aliased packet reads are still the same pointer, not a new source', () => {
  // 164, 205, 359 read the packet through a second name.  All three are the
  // same object today; a fourth entry means the extractor may be losing fields.
  const ids = (audit.aliased_reads as Array<{ id: number }>).map((e) => e.id);
  expect(ids.sort((a, b) => a - b)).toEqual([164, 205, 359]);
});
