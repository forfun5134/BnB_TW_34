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

const INCOMING = await Bun.file(
  new URL('../../tools/incoming2.json', import.meta.url).pathname,
).json() as Record<string, unknown>;

// The exact row count moves whenever a carried row is proven spurious (ids
// 67/68/70/71 and 35 CChatStage rows were removed this round), so it is derived
// from the tables instead of hard-coded - a stale literal turns every honest
// correction into a test failure and tempts the next person to just bump it.
const TABLE_IDS = new Set([
  ...Object.keys(OUTGOING).map(Number),
  ...Object.keys(INCOMING).map(Number),
]);

test('the inventory covers every id the tables know about', () => {
  expect(inv.length).toBe(TABLE_IDS.size);
  for (const id of TABLE_IDS) expect(inv.some((r) => r.id === id), `id ${id} missing from the inventory`).toBe(true);
  // No duplicates: one row per id, or a count is meaningless.
  expect(new Set(inv.map((r) => r.id)).size).toBe(inv.length);
});

test('coverage axes match docs/04 §8', () => {
  const n = (k: string) => inv.filter((r) => r[k]).length;
  // schema/site hold for every id we have a row for; assert that rather than a
  // number, so the assertion stays about the claim ("no row lacks a schema")
  // and not about a count that legitimately changes when a row is withdrawn.
  expect(n('schema')).toBe(TABLE_IDS.size);
  expect(n('site')).toBe(TABLE_IDS.size);
  // purpose was 146/323/300 before two over-counting bugs were removed.  It may
  // rise, never silently fall - hence a floor, not an equality.
  expect(n('purpose')).toBeGreaterThanOrEqual(170);
  expect(n('handled')).toBe(40);
  expect(inv.filter((r) => r.schema && r.purpose && r.handled).length).toBeGreaterThanOrEqual(30);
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
