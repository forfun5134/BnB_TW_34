import { expect, test } from 'bun:test';
import { OUTGOING, INCOMING, directionOf, type FieldType } from '../src/protocol/opcodes.ts';
import { Writer } from '../src/protocol/table.ts';
import { registrationMessage } from '../src/protocol/outgoing.ts';
import { decodePayload } from '../src/protocol/decode.ts';
import { OUTGOING_SHAPES, OUTGOING_TAGS } from '../src/protocol/shapes.ts';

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
  // A recorded schema must round-trip.  Two qualities are acceptable:
  //   'exact'   - one shape, payload consumed completely
  //   'variant' - several shapes exist and this one matched exactly, which is a
  //               stronger statement: the decoder had to pick the right one out
  //               of the alternatives rather than getting it by default.
  // Anything else (trailing / ran-out) means the stored schema is wrong.
  const bad: string[] = [];
  for (const pid of Object.keys(OUTGOING).map(Number).sort((a, b) => a - b)) {
    const { writes, at } = OUTGOING[pid];
    const d = decodePayload(pid, buildPayload(writes), true);
    if (d.quality !== 'exact' && d.quality !== 'variant') {
      bad.push(`${pid} (${at}): ${d.quality}${d.leftover ? ` +${d.leftover}B` : ''}`);
    }
    if (d.quality === 'variant' && d.leftover !== 0) {
      bad.push(`${pid} (${at}): variant but ${d.leftover}B left over`);
    }
  }
  expect(bad).toEqual([]);
});

test('OUTGOING_SHAPES only covers ids the table knows, and agrees with it', () => {
  // shapes.ts is generated; this guards the generator against the two ways it
  // can silently rot: keying an id that opcodes.ts does not have (so the
  // decoder offers an alternative for a packet it never sends) and drifting
  // from the canonical `writes` (so the "primary" shape is unreachable).
  const unknown = Object.keys(OUTGOING_SHAPES)
    .map(Number)
    .filter((pid) => !(pid in OUTGOING));
  expect(unknown).toEqual([]);

  const drifted: string[] = [];
  for (const [pid, shapes] of Object.entries(OUTGOING_SHAPES)) {
    const primary = (OUTGOING[Number(pid)]?.writes ?? []).join(',');
    const alternatives = shapes.map((s) => s.join(','));
    if (!alternatives.includes(primary)) {
      drifted.push(`${pid}: writes=${primary} shapes=${alternatives.join('|')}`);
    }
    // Two identical alternatives would make the shape index meaningless.
    if (new Set(alternatives).size !== alternatives.length) {
      drifted.push(`${pid}: duplicate shape`);
    }
  }
  expect(drifted).toEqual([]);
});

test('a multi-shape id is decodable as every shape it can arrive in', () => {
  // The whole point of shapes.ts: not one of the alternatives may fail.  A
  // regression here means the client can send a packet the server cannot read.
  const bad: string[] = [];
  for (const [pid, shapes] of Object.entries(OUTGOING_SHAPES)) {
    shapes.forEach((types, i) => {
      const d = decodePayload(Number(pid), buildPayload(types as never), true);
      if (d.quality !== 'variant' || d.leftover !== 0) {
        bad.push(`${pid} shape ${i}: ${d.quality} +${d.leftover}B`);
      }
    });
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

test('the outbound table records empty-payload packets, not just ones with fields', () => {
  // An id only used to get an entry once a write followed its constructor, so
  // every client->server packet with a deliberately empty payload was invisible
  // (25 of them).  A server has to accept those, so they must be present with
  // an empty writes list rather than absent.
  const empty = [12, 78, 82, 151, 158, 258, 311, 314, 321, 365, 366, 367, 368, 388];
  for (const pid of empty) {
    expect(OUTGOING[pid]).toBeDefined();
    expect(OUTGOING[pid].writes).toEqual([]);
  }
});

test('an empty schema is a complete payload, not a missing one', () => {
  // decodePayload used to report 'no-schema' whenever the schema array was
  // empty, which conflated "sender writes nothing" with "sender not recovered".
  // The distinction changes how a capture is read: an empty payload is exact.
  const d = decodePayload(151, new Uint8Array(0), true);
  expect(d.quality).toBe('exact');
  expect(d.complete).toBe(true);
  // An id with no sender at all must still report no-schema.
  const none = decodePayload(9999, new Uint8Array(0), true);
  expect(none.quality).toBe('no-schema');
});

test('the incoming table has a handler for every id it lists', () => {
  const bad = Object.entries(INCOMING).filter(([, v]) => !v.handler).map(([k]) => k);
  expect(bad).toEqual([]);

  // An empty `stage` is legitimate: those ids are dispatched from a function
  // that Hex-Rays could not attribute to a class, so all we know is the handler.
  const noStage = Object.entries(INCOMING).filter(([, v]) => !v.stage).map(([k]) => Number(k));
  expect(noStage.length).toBeLessThan(40);
  // A concrete function, a vtable slot, or an `inline` branch (one that handles
  // the id without reading the payload); nothing else is meaningful.
  expect(noStage.every((k) => /^(sub_[0-9A-F]+|vtbl\+\d+|inline)$/.test(INCOMING[k].handler))).toBe(true);
});

/**
 * Id-space consistency, checked both ways.
 *
 * A handler registered for an id the *client* never sends is usually a
 * misread opcode, and a client id we have no handler for silently does
 * nothing (session.unknown only logs).  Both are cheap to catch here.
 */
test('no handler is registered for an id the client never sends', async () => {
  // handlers register at import time, so import them for this check
  await import('../src/handlers/login.ts');
  await import('../src/handlers/misc.ts');
  const { registry } = await import('../src/handlers/index.ts');
  const stray = [...registry.keys()].filter((p) => OUTGOING[p] === undefined).sort((a, b) => a - b);
  expect(stray).toEqual([]);
});

test('a silent ack is never sent for a server -> client only id', async () => {
  // 19 ids used to sit in SILENT_ACK that the client only ever *receives*
  // (channel notices, the timebomb, session refreshes).  Echoing those back
  // impersonates a server push.  handlers/misc.ts must keep them out.
  await import('../src/handlers/login.ts');
  await import('../src/handlers/misc.ts');
  const { registry } = await import('../src/handlers/index.ts');
  const pushIds = [...registry.keys()].filter(
    (p) => OUTGOING[p] === undefined && INCOMING[p] !== undefined,
  );
  expect(pushIds).toEqual([]);
});

test('an inline handler means the client stops after the opcode', () => {
  // CChatStage's NexonClub button ids (323/324) are handled without the client
  // reading anything, so their payload must be empty - not "unknown".
  const inline = Object.entries(INCOMING).filter(([, v]) => v.handler === 'inline');
  expect(inline.length).toBeGreaterThan(0);
  expect(inline.every(([, v]) => v.fields.length === 0)).toBe(true);
});

test('"inline" is not evidence that a packet has no payload', () => {
  // incoming2.py marks a leaf `inline` when it finds no named handler call, and
  // then reports fields: [] / exact: true.  That inference is only valid if the
  // branch reads nothing - a different question, and the answer differs per id:
  //
  //   260  -> v20 = sub_7228C0(a2), passed to (*this+324)      reads u8
  //   263  -> sub_7228C0(a2) then sub_722990(a2)               reads u8,u32
  //   362  -> sub_7236A0(a2, ...)                              reads str16
  //   64   -> `goto LABEL_35` -> sub_4DB638, which reads nothing   stays empty
  //
  // The first three were wrong in the table and are corrected in
  // tools/overrides.json; the fourth was right and only mislabelled.
  for (const pid of [260, 263, 362]) {
    const e = INCOMING[pid];
    expect(e).toBeDefined();
    expect(e.handler).not.toBe('inline');
    expect(e.fields.length).toBeGreaterThan(0);
  }
  // 64 and 61 fall into the same wrapper, but the wrapper's CALLEE reads a
  // stream (sub_61D6AF: sub_722A70 + sub_724A50 count + a UserItem loop).  An
  // empty schema here was wrong twice over - first as `inline`, then as my own
  // first "correction".  tools/verify_schema.py flagged the second attempt as
  // CALLEE-READS, which is exactly what it is for.
  expect(INCOMING[64].handler).toBe('sub_4DB638');
  expect(INCOMING[64].fields).toEqual(['stream']);
  expect(INCOMING[61].fields).toEqual(['stream']);
});

test('every incoming schema id is a real dispatched id', () => {
  // Sanity both ways: nothing in the incoming table should claim to be an id
  // whose client-side handler we failed to find (all entries have one).
  const bad = Object.entries(INCOMING)
    .filter(([, v]) => !/^(sub_[0-9A-F]+|vtbl\+\d+|inline)$/.test(v.handler))
    .map(([k]) => k);
  expect(bad).toEqual([]);
});

test('a regeneration keeps the hand-verified corrections', async () => {
  // tools/gen_opcode_ts.py merges tools/overrides.json.  If someone fixes an
  // entry only in the generated file, the next regeneration silently reverts
  // it — that already happened to id 8 once.
  const ovr = (await Bun.file(new URL('../../tools/overrides.json', import.meta.url)).json()) as {
    outgoing: Record<string, { writes?: FieldType[]; at?: string }>;
  };
  const bad: string[] = [];
  for (const [pid, patch] of Object.entries(ovr.outgoing)) {
    if (pid.startsWith('_')) continue;
    const live = OUTGOING[Number(pid)];
    if (patch.writes && JSON.stringify(live.writes) !== JSON.stringify(patch.writes)) {
      bad.push(`${pid}: writes ${JSON.stringify(live.writes)} != ${JSON.stringify(patch.writes)}`);
    }
    if (patch.at && live.at !== patch.at) bad.push(`${pid}: at ${live.at} != ${patch.at}`);
  }
  expect(bad).toEqual([]);
});

test('chat id 20 has no trailing channel byte', () => {
  // sub_4CF61D writes exactly two str16 and nothing else.  If this ever grows a
  // third field, a conforming client's payload would decode as "trailing".
  expect(OUTGOING[20].writes).toEqual(['str16', 'str16']);
});

test('registration ids 43/44 are u8 + two u32 on the wire (not strings)', () => {
  // CSendPacketBase writers: +64 = u8, +72 = u32.  sub_5A3B6A / sub_59F41B each
  // call u8 once and u32 twice, so a conforming payload is exactly 9 bytes.
  for (const pid of [43, 44]) {
    expect(OUTGOING[pid].writes).toEqual(['u8', 'u32', 'u32']);
    const payload = new Writer(true).u8(0).u32(7).u32(1).finish();
    expect(payload.length).toBe(9);
    const dec = decodePayload(pid, payload);
    expect(dec.quality).toBe('exact');
  }
});

test('id 45 reply has an unconditional u8 prefix and a status-2 tail', () => {
  // sub_5CEC84 reads the three strings only in its status==2 branch.  `require`
  // records that split so the reply writer knows a 1-byte answer is legal for
  // every other status - otherwise a correct short reply looks truncated.
  expect(INCOMING[45].fields).toEqual(['u8', 'str16', 'str16', 'str16']);
  expect(INCOMING[45].require).toBe(1);
  // A status-0 reply is exactly the prefix and nothing more.
  expect(registrationMessage(0).length).toBe(1);
  expect(registrationMessage(2).length).toBeGreaterThan(1);
});

/**
 * Count-driven lists — recorded as metadata, not decoded.
 *
 * For these ids the client does `u8|u16 n` then loops `n` times over the field
 * group (sub_4DB54F, sub_4DC567, sub_5310DF, sub_5CB203).  They are all
 * server -> client, so `decodePayload` (which reads client -> server payloads)
 * never sees them; the metadata documents the shape a reply encoder must honour.
 * Getting this wrong truncates every multi-entry packet after its first entry.
 */
const LIST_SHAPES: { pid: number; group: FieldType[] }[] = [
  { pid: 40, group: ['u8', 'u32'] },
  { pid: 125, group: ['u8', 'u8'] },
  { pid: 181, group: ['u8', 'u8', 'u8'] },
  { pid: 237, group: ['u16', 'u16', 'u16', 'u16'] },
];

for (const { pid, group } of LIST_SHAPES) {
  test(`id ${pid} is a counted list of ${group.length} fields`, () => {
    const schema = INCOMING[pid];
    expect(schema.lists).toHaveLength(1);
    const l = schema.lists![0];
    expect(l.after).toBe(0);            // the count is the leading field
    expect(l.of).toEqual(group);
    // The flat field list must not double-count: it holds the count plus ONE
    // copy of the group, so it stays usable as a reference for the encoder.
    expect(schema.fields).toEqual([schema.fields[0], ...group]);
  });
}

/**
 * Direction guard.
 *
 * `OUTGOING` is what the client sends (decodePayload reads it); `INCOMING` is
 * what we send.  Two separate pieces of work went wrong by reaching for the
 * reply schema while building a decode path, so the directions are now stated
 * here explicitly and caught by `tsc` as well (distinct types).
 */
test('ids we send are server->client, not decodable payloads', () => {
  // Ids whose schema is a REPLY shape (built by outgoing.ts helpers).
  for (const pid of [7, 12, 30, 39, 43, 44, 45]) {
    expect(directionOf(pid)).toMatch(/server->client|both/);
  }
  expect(directionOf(125)).toBe('server->client');
  expect(directionOf(40)).toBe('server->client');
  expect(directionOf(237)).toBe('server->client');
  // Genuine client->server requests keep a decode schema.
  for (const pid of [4, 5, 6, 9, 20, 64]) {
    expect(directionOf(pid)).toMatch(/client->server|both/);
  }
  // id 50 is in the RECEIVE table only (sub_4DBDE4 reads two u32), so by the
  // table semantics it is server->client: we never recovered a client sender
  // for it.  Listing it as a client payload was a mistake this helper caught.
  expect(directionOf(50)).toBe('server->client');
});

test('a reply-only id has no decode schema', () => {
  // The failure mode: decodePayload() on a server->client id silently reports
  // 'no-schema', which reads like a missing analysis rather than a wrong table.
  expect(decodePayload(125, new Writer(true).u8(1).u8(2).u8(3).finish()).quality).toBe('no-schema');
});

test('a tagged id decodes by reading its tag, not by guessing', () => {
  // Ids 8/70/147/157/277/338/339 write a distinct literal first field per
  // construction site.  The decoder must use it: the shape it returns has to be
  // exactly the one OUTGOING_TAGS names for that tag, for every tag.
  const bad: string[] = [];
  for (const [pid, table] of Object.entries(OUTGOING_TAGS)) {
    for (const [tag, shape] of Object.entries(table)) {
      // Write the tag itself as the first field; buildPayload uses 7 for every
      // number, which is exactly why the first attempt at this test passed a
      // payload whose tag did not exist and blamed the decoder.
      const w = new Writer(true);
      (shape as string[]).forEach((t, i) => {
        const v = i === 0 ? Number(tag) : 7;
        switch (t) {
          case 'u8': w.u8(v); break;
          case 'u16': w.u16(v); break;
          case 'u32': w.u32(v); break;
          case 'str16': w.str('abc'); break;
          case 'bytes': w.bytes(new Uint8Array([1, 2, 3])); break;
          default: w.u32(6).bytes(new Uint8Array([0x18, 0, 0, 0, 1, 0]));
        }
      });
      const payload = w.finish();
      const d = decodePayload(Number(pid), payload, true);
      if (d.leftover !== 0) {
        bad.push(`${pid} tag ${tag}: ${d.quality} +${d.leftover}B`);
        continue;
      }
      // The decoded field count must match the named shape, and the first
      // field must be the tag we asked for.
      if (d.fields.length !== shape.length) {
        bad.push(`${pid} tag ${tag}: ${d.fields.length} fields, want ${shape.length}`);
      }
      if (Number(d.fields[0]?.value) !== Number(tag)) {
        bad.push(`${pid} tag ${tag}: first field ${d.fields[0]?.value}`);
      }
    }
  }
  expect(bad).toEqual([]);
});
