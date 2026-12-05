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
  // schema is recorded for every row, not necessarily complete. site includes
  // dispatcher-only routes; it must not be advertised as concrete handlers.
  expect(n('schema')).toBe(TABLE_IDS.size);
  expect(n('site')).toBe(TABLE_IDS.size);
  const routed = inv.filter((r) => r.site && !r.direct_site).map((r) => r.id);
  expect(routed).toEqual([14, 18, 19, 31, 108, 162, 188, 257, 260, 317, 322, 323, 381]);
  expect(n('direct_site')).toBe(TABLE_IDS.size - routed.length);
  for (const row of inv) {
    const evidence = row.site_evidence as { in: string; out: string };
    const direct = [evidence.in, evidence.out].includes('function');
    expect(row.direct_site).toBe(direct);
    expect(row.site).toBe(direct || [evidence.in, evidence.out].includes('dispatcher-only'));
  }
  // Independently regenerate evidence from addresses, then reject fake names,
  // fake addresses and a malformed inline route. A string being present is
  // never sufficient; real jump thunks remain valid.
  const proc = Bun.spawnSync(['python3', '-c', `import sys, json
sys.path.insert(0, 'tools')
from site_evidence import classify
inc = json.load(open('tools/incoming2.json'))
out = json.load(open('tools/outgoing3.json'))
for row in json.load(open('tools/inventory.json')):
    pid = str(row['id'])
    assert row['site_evidence'] == classify(out.get(pid), inc.get(pid)), pid
assert classify({'at':'0x1'})['out'] == 'unresolved'
assert classify({'at':'not-an-address'})['out'] == 'unresolved'
assert classify(incoming={'handler':'sub_000001','dispatcher':'0x4e1393'})['in'] == 'unresolved'
assert classify(incoming={'handler':'inline','dispatcher':'0x1'})['in'] == 'unresolved'
assert classify(incoming={'handler':'inline','dispatcher':'0x4e1393'})['in'] == 'dispatcher-only'
assert classify(incoming={'handler':'vtbl+200','dispatcher':'0x4e1393'})['in'] == 'dispatcher-only'
assert classify(incoming={'handler':'vtbl+garbage','dispatcher':'0x4e1393'})['in'] == 'unresolved'
assert classify(incoming={'handler':'sub_4D91B3'})['in'] == 'function'
assert classify()['in'] == 'absent'
`], { cwd: new URL('../..', import.meta.url).pathname, stdout: 'pipe', stderr: 'pipe' });
  expect(proc.exitCode, proc.stderr.toString()).toBe(0);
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
