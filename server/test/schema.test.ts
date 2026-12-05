import { expect, test } from 'bun:test';
import { OUTGOING, INCOMING, type FieldType } from '../src/protocol/opcodes.ts';
import { Writer } from '../src/protocol/table.ts';
import { decodePayload } from '../src/protocol/decode.ts';

/**
 * Self-check for the recovered client -> server write orders.
 *
 * We cannot test against a real capture yet, but we *can* test the schema
 * against itself: write one payload per id using exactly the types in
 * `writes`, then decode it with the same schema.  Anything that does not come
 * back `exact` is either a schema we mis-recovered or a decoder gap — both are
 * worth failing the build over, because a wrong write order is what makes a
 * real client disconnect.
 */
function buildPayload(writes: FieldType[]): Uint8Array {
  const w = new Writer(true);
  for (const t of writes) {
    switch (t) {
      case 'u8': w.u8(7); break;
      case 'u16': w.u16(7); break;
      case 'u32': w.u32(7); break;
      case 'str16': w.str('abc'); break;
      case 'bytes': w.bytes(new Uint8Array([1, 2, 3])); break;
      case 'stream': w.u32(6).bytes(new Uint8Array([0x18, 0, 0, 0, 1, 0])); break;
    }
  }
  return w.finish();
}

test('every recovered outgoing schema decodes back exactly', () => {
  const bad: string[] = [];
  for (const pid of Object.keys(OUTGOING).map(Number).sort((a, b) => a - b)) {
    const { writes, at } = OUTGOING[pid];
    const d = decodePayload(pid, buildPayload(writes), true);
    if (d.quality !== 'exact') {
      bad.push(`${pid} (${at}): ${d.quality}${d.leftover ? ` +${d.leftover}B` : ''}`);
    }
  }
  expect(bad).toEqual([]);
});

test('a sender that sits inside a UI dispatcher is still recorded', () => {
  // id 43 is constructed inline in CQuestWnd::sub_5A3B6A (a click dispatcher),
  // not in a small dedicated sender.  It must not be dropped just because the
  // containing function does something else as well.
  expect(OUTGOING[43].at).toBe('0x5a3b6a');
  expect(OUTGOING[43].writes).toEqual(['u8', 'u32', 'u32']);
});

test('the incoming table has a handler for every id it lists', () => {
  const bad = Object.entries(INCOMING).filter(([, v]) => !v.handler).map(([k]) => k);
  expect(bad).toEqual([]);

  // An empty `stage` is legitimate: those ids are dispatched from a function
  // that Hex-Rays could not attribute to a class, so all we know is the handler.
  const noStage = Object.entries(INCOMING).filter(([, v]) => !v.stage).map(([k]) => Number(k));
  expect(noStage.length).toBeLessThan(30);
  expect(noStage.every((k) => INCOMING[k].handler.startsWith('sub_'))).toBe(true);
});
