import { expect, test } from 'bun:test';
import { OUTGOING } from '../src/protocol/opcodes.ts';
import { decodePayload } from '../src/protocol/decode.ts';
import { Writer } from '../src/protocol/table.ts';

/**
 * Guard the outgoing schemas against the failure that was just found.
 *
 * tools/outgoing3.py used to append writers from *every* construction site of an
 * id into one record, so an id built in 13 functions had all 13 payloads
 * concatenated.  63 of 206 ids were affected, always over-counted (id 113 had 67
 * fields where the binary writes 3).  These expectations are hand-read from the
 * binary at the named site, not copied from the table, so the test cannot drift
 * with the extractor.
 */
const HAND_READ: Record<number, string[]> = {
  // sub_44D5A7: sub_720A40 + two sub_720A60, then flush.
  113: ['u8', 'u16', 'u16'],
  // sub_4D45BD: sub_720A40(u8) then sub_720AD0(str16).
  22: ['u8', 'str16'],
  // sub_4DB48D: a single sub_720A80, flush, done.
  9: ['u32'],
  // sub_4D6F47: u16, u32, str16, u8 (the other three sites write shorter forms).
  21: ['u16', 'u32', 'str16', 'u8'],
};

test('hand-read outgoing schemas match the generated table', () => {
  for (const [pid, expected] of Object.entries(HAND_READ)) {
    const entry = OUTGOING[Number(pid)];
    expect(entry, `id ${pid} missing`).toBeDefined();
    expect(entry.writes, `id ${pid}`).toEqual(expected as never);
  }
});

test('no outgoing schema is implausibly long (the concatenation bug)', () => {
  // The worst over-count was 67 fields for an id the binary writes in 3.  A real
  // payload over ~40 fields does not exist in this client; treat it as a signal.
  const absurd = Object.entries(OUTGOING)
    .filter(([, e]) => (e.writes?.length ?? 0) > 40)
    .map(([pid, e]) => `id ${pid}: ${e.writes!.length} fields`);
  expect(absurd).toEqual([]);
});

test('ids with several construction sites are flagged, not silently merged', async () => {
  const raw = await Bun.file(
    new URL('../../tools/outgoing3.json', import.meta.url).pathname,
  ).json() as Record<string, { sites: number; variants?: number }>;
  const multi = Object.entries(raw).filter(([, v]) => v.sites > 1);
  expect(multi.length).toBeGreaterThan(0);
  // Every multi-site id must record how many sites it has, so a reader can tell
  // that the single schema is one of several.
  for (const [pid, v] of multi) expect(v.sites, `id ${pid}`).toBeGreaterThan(1);
  // The ones whose sites genuinely disagree must say so.
  const withVariants = Object.entries(raw).filter(([, v]) => (v.variants ?? 0) > 1);
  expect(withVariants.length).toBeGreaterThan(0);
});

test('a multi-shape id decodes whichever shape the client actually sent', () => {
  // id 21 is built at four sites: two emit u16,u32,str16 and two emit that plus
  // a trailing u8 (the invite flag).  Both arrive on the wire, so a parser that
  // trusts one length reports 'trailing' or 'ran-out' for the other.
  const short = new Writer(true).u16(1).u32(2).str('name').finish();
  const long = new Writer(true).u16(1).u32(2).str('name').u8(1).finish();

  const a = decodePayload(21, short);
  expect(a.quality).toBe('variant');
  expect(a.fields.map((f) => f.type)).toEqual(['u16', 'u32', 'str16']);

  const b = decodePayload(21, long);
  expect(b.quality).toBe('variant');
  expect(b.fields.map((f) => f.type)).toEqual(['u16', 'u32', 'str16', 'u8']);
  // The two must resolve to different shapes, not the same one twice.
  expect(a.shape).not.toBe(b.shape);
});

test('an id with one shape still reports plain exact', () => {
  const d = decodePayload(9, new Writer(true).u32(7).finish());
  expect(d.quality).toBe('exact');
  expect(d.shape).toBeUndefined();
});

test('a multi-shape id that matches nothing is not dressed up as variant', () => {
  // 'variant' must mean "one of the known shapes fit exactly".  If a payload
  // fits none of them the decoder has to say so, otherwise a capture reader
  // cannot tell a real variant from a truncated or corrupt packet.
  const truncated = new Writer(true).u16(1).finish();            // id 21 needs a u32 next
  const d = decodePayload(21, truncated);
  expect(d.quality).not.toBe('variant');
  expect(d.quality).toBe('ran-out');

  const tooLong = new Writer(true).u16(1).u32(2).str('n').u8(1).u8(9).finish();
  const t = decodePayload(21, tooLong);
  expect(t.quality).not.toBe('variant');
  expect(t.quality).toBe('trailing');
});
