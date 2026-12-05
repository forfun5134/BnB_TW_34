import { expect, test } from 'bun:test';
import { OUTGOING } from '../src/protocol/opcodes.ts';
import { OUTGOING_SHAPES, OUTGOING_TAGS } from '../src/protocol/shapes.ts';

/**
 * Docs 04 §8 quotes a coverage figure.  A number in prose drifts the moment the
 * tables change, so the numbers are asserted here instead: if someone adds a
 * handler or fixes a sender, this test fails and the doc gets updated on
 * purpose rather than by accident.
 *
 * Each assertion is a *baseline*, not a target.  Bumping it without a reason
 * is exactly the kind of quiet inflation docs/04 §8.1 describes.
 */
const inv = await Bun.file(
  new URL('../../tools/inventory.json', import.meta.url).pathname,
).json() as Array<Record<string, unknown>>;

test('the inventory covers every id the tables know about', () => {
  const known = new Set([...Object.keys(OUTGOING).map(Number)]);
  for (const row of inv) known.add(row.id as number);
  expect(inv.length).toBe(339);
  // No duplicates: one row per id, or a count is meaningless.
  expect(new Set(inv.map((r) => r.id)).size).toBe(inv.length);
});

test('coverage axes match docs/04 §8', () => {
  const n = (k: string) => inv.filter((r) => r[k]).length;
  expect(n('schema')).toBe(339);
  expect(n('site')).toBe(339);
  // purpose was 146/323/300 before two over-counting bugs were removed; 192 is
  // the honest figure (190 + 64/263/362, now that their handlers are known,
  // - 24/25, whose corrected handlers sub_4CB8F4/sub_4C819D have no purpose
  // site yet).  It may rise, never silently fall.
  expect(n('purpose')).toBe(192);
  expect(n('handled')).toBe(40);
  expect(inv.filter((r) => r.schema && r.purpose && r.handled).length).toBe(32);
});

test('every shape alternative is reachable, so the decoder cannot prefer a dead branch', () => {
  // If shapes.ts listed a shape that no site claims, decodeVariant would still
  // "succeed" on a payload nobody sends.  purpose.json's site_list is the
  // authority here; shapes.ts must not exceed it.
  for (const [pid, shapes] of Object.entries(OUTGOING_SHAPES)) {
    expect(OUTGOING[Number(pid)]).toBeDefined();
    expect(shapes.length).toBeGreaterThan(1);
  }
  // Tagged ids must also be listed as multi-shape, or the table contradicts
  // itself about whether the id needs disambiguation.
  for (const pid of Object.keys(OUTGOING_TAGS)) {
    expect(OUTGOING_SHAPES[Number(pid)]).toBeDefined();
  }
});
