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
// Regenerate rather than trusting the committed JSON: this file is one more
// generated artefact that was being edited by hand.  It still listed ids 23/24/
// 25 against sub_4DD3B1 long after they were re-attributed to sub_4CFFF6 /
// sub_4CB8F4 / sub_4C819D (and 23 reads no config gate at all any more), so the
// suite was pinning a table that described a handler those ids no longer use.
// `tools/schema_audit.py` is deterministic and reads incoming2.json, which
// tools/apply_overrides.py has just reconciled.
const auditProc = Bun.spawnSync(
  [process.env.PYTHON ?? 'python3', 'tools/schema_audit.py', '--json', 'tools/schema_audit.json'],
  { cwd: new URL('../..', import.meta.url).pathname, stdout: 'pipe', stderr: 'pipe' },
);
expect(auditProc.exitCode, auditProc.stdout.toString() + auditProc.stderr.toString()).toBe(0);
const audit = await Bun.file(
  new URL('../../tools/schema_audit.json', import.meta.url).pathname,
).json();

test('no new conditional reads are hidden behind a config or nation gate', () => {
  // Known: id 4 (config key 5), 16/28/29 (18), 59 (11), 199 (tw), 205 (tw).
  // 23/24/25 used to be here as sub_4DD3B1; they are now sub_4CFFF6 /
  // sub_4CB8F4 / sub_4C819D, none of which contains a config gate - so their
  // absence is a correction, not a lost field.
  const ids = (audit.conditional_reads as Array<{ id: number }>).map((e) => e.id);
  expect(ids.sort((a, b) => a - b)).toEqual([4, 16, 28, 29, 59, 199, 205]);
});

test('id 4 is known to depend on config key 5 and a per-character loop', () => {
  const id4 = (audit.conditional_reads as Array<{ id: number; gate: string }>)
    .find((e) => e.id === 4);
  expect(id4).toBeDefined();
  expect(id4!.gate).toContain('sub_6550AD(5)');
});

test('aliased packet reads are still the same pointer, not a new source', () => {
  // 163 and 319 were previously hidden by the broken u32 reader regex.
  // These are textual multi-variable reads, not proof of pointer identity.
  const ids = (audit.aliased_reads as Array<{ id: number }>).map((e) => e.id);
  expect(ids.sort((a, b) => a - b)).toEqual([163, 164, 205, 319, 359]);
});

test('vtable-routed ids are never advertised as an empty exact schema', async () => {
  // An `exact` empty payload means "the client reads nothing".  For an id routed
  // through the stage vtable that is a lie: id 21 reads 4 bytes in CLobbyStage
  // and 2 in CSquareStage while being a `ret 4` stub in the other seven stages.
  // incoming2.json used to hard-code fields=[] + exact=true for all thirteen.
  const inc = await Bun.file(
    new URL('../../tools/incoming2.json', import.meta.url).pathname,
  ).json() as Record<string, { handler: string; fields: string[]; exact: boolean; per_stage?: boolean }>;

  //
  // The exception is id 260: sub_4E1393 reads the u8 ITSELF
  // (`v20 = sub_7228C0(a2); (*(*this + 324))(this, v20)`) and only then calls
  // the slot, so the length is known even though the callee is per-stage.
  // Marking it per_stage would throw that read away.
  const KNOWN_READ = new Set(['260']);
  const vtbl = Object.entries(inc).filter(([, v]) => v.handler.startsWith('vtbl+'));
  expect(vtbl.length).toBeGreaterThan(0);
  for (const [pid, v] of vtbl) {
    if (KNOWN_READ.has(pid)) {
      expect(v.exact, `id ${pid} reads its own payload, so it is exact`).toBe(true);
      expect(v.fields.length, `id ${pid} must keep the u8 the dispatcher reads`).toBe(1);
      expect(v.per_stage ?? false, `id ${pid} is not a per-stage-unknown`).toBe(false);
      continue;
    }
    expect(v.per_stage, `id ${pid} should be flagged per-stage`).toBe(true);
    expect(v.exact, `id ${pid} must not claim to be exact`).toBe(false);
  }
});

test('stage-dependent ids have a real per-stage handler somewhere', async () => {
  // The set must be exactly the ids the dispatcher forwards through the vtable,
  // and for at least one of them a concrete stage must actually read bytes -
  // otherwise "stage-dependent" would just be a way of saying "unknown".
  const raw = await Bun.file(
    new URL('../../tools/vtbl_dispatch.json', import.meta.url).pathname,
  ).json() as Record<string, { ids: Record<string, { va: number }> }>;

  const byId = new Map<number, Set<number>>();
  for (const stage of Object.values(raw)) {
    for (const [pid, e] of Object.entries(stage.ids)) {
      const set = byId.get(Number(pid)) ?? new Set<number>();
      set.add(e.va);
      byId.set(Number(pid), set);
    }
  }
  // id 21 must resolve to more than one distinct target across stages.
  expect((byId.get(21) ?? new Set()).size).toBeGreaterThan(1);
});

test('tools/verify_schema.py runs and finds no unresolved id', async () => {
  // This script was outside regen.sh, so when protocol_atlas.load() grew from 3
  // to 5 return values it broke with a ValueError and nobody noticed.  Running
  // it from the suite is the only thing that keeps it honest.
  const p = Bun.spawnSync([process.env.PYTHON ?? 'python3', 'tools/verify_schema.py', '--strict'], {
    cwd: new URL('../..', import.meta.url).pathname,
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const out = p.stdout.toString() + p.stderr.toString();
  expect(p.exitCode, out).toBe(0);
  // The row count is not pinned here: it is pinned (with a floor) by
  // inventory.test.ts, which compares against docs/04 sec 8.  What this asserts
  // is that verify_schema and the table agree on how many rows there are - the
  // failure mode where one tool quietly reads a stale copy of the other's input.
  const inc = await Bun.file(
    new URL('../../tools/incoming2.json', import.meta.url).pathname,
  ).json() as Record<string, unknown>;
  expect(out).toContain(`0 unresolved of ${Object.keys(inc).length}`);
  expect(out).toContain('0 disagreement(s) of 206');
});

test('overrides.json is applied to the extraction tables', () => {
  // Two tables used to diverge: overrides.json fed only opcodes.ts, so
  // cond_audit and verify_schema kept auditing the OLD handler for ids 24/25
  // long after the correction was known.  tools/apply_overrides.py is now part
  // of regen.sh; this asserts nobody committed a hand edit that skips it.
  const p = Bun.spawnSync([process.env.PYTHON ?? 'python3', 'tools/apply_overrides.py', '--check'], {
    cwd: new URL('../..', import.meta.url).pathname,
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const out = p.stdout.toString() + p.stderr.toString();
  expect(p.exitCode, out).toBe(0);
  expect(out).toContain('overrides already applied');
});

test('a shared id may carry a different payload in each direction', () => {
  // id 79 was on the "unresolved contradiction" list for rounds: the client
  // SENDS u16 (sub_4C4815 -> sub_720A60) and READS u32 (sub_4DB449 ->
  // sub_722990).  It is not a contradiction.  The two directions are two
  // different packets. The old assertion that the read side was exactly four
  // bytes missed sub_65D2A1 -> sub_65CE39: on a local-value match the client
  // also reads a u8 flag and, if nonzero, a stream. Guard that conditional
  // path summary, not a fixed-size payload.
  //
  // The trap was treating the two tables as two claims about one thing.  This
  // test pins the read side so a future "fix" does not widen the sender or
  // narrow the reader to make them agree.
  const inc = require('../../tools/incoming2.json') as Record<string, { fields: string[] }>;
  const out = require('../../tools/outgoing3.json') as Record<string, { writes: string[] }>;
  expect(inc['79'].fields).toEqual(['u32', 'u8', 'stream']);
  expect(out['79'].writes).toEqual(['u16']);
});

test('every incoming handler is a real leaf of a dispatcher range that covers its id', () => {
  // This is the invariant the 42 withdrawn rows violated: 67/68/70/71 claimed
  // sub_4C50F2, which sub_4E1393 only reaches for `v12 == 3` (v3 == 69), and 35
  // ids claimed sub_4C811E, which is id 234.  A row whose handler sits on a
  // DIFFERENT id looked perfectly fine - the handler body really did read the
  // fields - so nothing except the range check could have caught it.
  //
  // Rows pinned by an override are hand-read out of the binary and are exempt
  // (23/24/25 come from CChatStage arms the constraint parser cannot narrow;
  // 61 is a stream row; 1/2/3/8/28/29 are flagged `unproven`).
  const stage = require('../../tools/incoming_stage.json') as Record<
    string, { leaves: Array<{ lo: number; hi: number; excl: number[]; handler: string }> }>;
  const inc = require('../../tools/incoming2.json') as Record<string, { handler: string; unproven?: boolean }>;
  const pinned = require('../../tools/overrides.json').incoming as Record<string, unknown>;

  const offenders: string[] = [];
  for (const [pid, row] of Object.entries(inc)) {
    if (pinned[pid] || row.unproven || !row.handler.startsWith('sub_')) continue;
    const n = Number(pid);
    let ok = false;
    for (const d of Object.values(stage)) {
      for (const l of d.leaves) {
        if (l.handler === row.handler && l.lo <= n && n <= l.hi && !l.excl.includes(n)) {
          ok = true;
          break;
        }
      }
      if (ok) break;
    }
    if (!ok) offenders.push(`${pid}: ${row.handler}`);
  }
  expect(offenders).toEqual([]);
});

test('reviewed payload paths and known-bad mutations stay guarded', async () => {
  const readers = Bun.spawnSync(
    ['python3', '-c', `import sys, re
sys.path.insert(0, 'tools')
from schema_audit import READ
expected = ['7228C0','722920','722990','7229F0','722A50','7231A0','723680','7236A0','722A70']
for va in expected:
    match = re.search(READ, 'sub_' + va + '(packet)')
    assert match and match.group(1) == 'packet', va
for va in ['72990','729F0','72A50','720A40','720A80']:
    assert not re.search(READ, 'sub_' + va + '(packet)'), va
`],
    { cwd: new URL('../..', import.meta.url).pathname, stdout: 'pipe', stderr: 'pipe' },
  );
  expect(readers.exitCode, readers.stderr.toString()).toBe(0);
  const conditional = Bun.spawnSync(
    ['python3', '-c', `import sys, copy
sys.path.insert(0, 'tools')
from cond_audit import READERS, PAT, evidence_changes, scan, loop_bodies, blank_literals
mixed = scan()
candidates = {p:r for p,r in scan(True).items() if p not in mixed}
assert sorted(candidates, key=int) == ['4','5','6','43','44','48','56','57','59','79','80','135','200','214','221','332','342']
assert candidates['135']['flat'] == []
assert candidates['135']['nested'] == ['u8','u8']
source = 'while (test(x, (y))) { sub_7228C0(p); } do { sub_722990(p); } while (again()); for (i=0;i<2;++i) { sub_722920(p); }'
assert [(k, PAT.findall(b)) for k,b in loop_bodies(source)] == [('while',['sub_7228C0']),('do',['sub_722990']),('for',['sub_722920'])]
assert list(loop_bodies('for (;;) step(); if (ok) { sub_722990(p); }')) == []
assert list(loop_bodies('while (ok) step(); { sub_722990(p); }')) == []
assert list(loop_bodies('while (test(x) { sub_722990(p); }')) == []
assert list(loop_bodies(blank_literals('// while (1) { sub_722990(p); }'))) == []

assert READERS['sub_722A50'] == 'bytes'
assert READERS['sub_722A70'] == 'stream'
assert PAT.findall('sub_722A50(p,x,8); sub_722A70(p,s)') == ['sub_722A50','sub_722A70']
assert not PAT.search('sub_722A50_suffix(p)')
base = {'1': {'handler':'sub_1', 'flat':['u8'], 'nested':['stream'], 'schema':['u8','stream']}}
keys = ('handler','flat','nested','schema')
assert evidence_changes(base, base, keys) == []
for key, value in [('handler','sub_2'),('flat',['u16']),('nested',['bytes']),('schema',['u8'])]:
    changed = copy.deepcopy(base)
    changed['1'][key] = value
    assert evidence_changes(changed, base, keys) == ['1'], key
loops = {'1': {'handler':'sub_1','loop':'for','in_loop':['bytes'],'schema':['u16','bytes']}}
changed = copy.deepcopy(loops)
changed['1']['in_loop'] = ['u64']
assert evidence_changes(changed, loops, ('handler','loop','in_loop','schema')) == ['1']
`],
    { cwd: new URL('../..', import.meta.url).pathname, stdout: 'pipe', stderr: 'pipe' },
  );
  expect(conditional.exitCode, conditional.stderr.toString()).toBe(0);

  for (const seed of ['1', '2', '3']) {
    const tie = Bun.spawnSync(
      ['python3', '-c', "import sys; sys.path.insert(0, 'tools'); from schema_audit import packet_var; print(packet_var('sub_7228C0(a2); sub_7228C0(v42);'))"],
      { cwd: new URL('../..', import.meta.url).pathname,
        env: { ...process.env, PYTHONHASHSEED: seed }, stdout: 'pipe', stderr: 'pipe' },
    );
    expect(tie.exitCode).toBe(0);
    expect(tie.stdout.toString().trim()).toBe("('a2', 1)");
  }
  const { INCOMING } = await import('../src/protocol/opcodes');
  const table = await Bun.file(new URL('../../tools/incoming2.json', import.meta.url)).json();
  // Compare the complete list objects, not just fields: the generator used to
  // silently discard count_from/max_count, reattaching 266's count to its title.
  for (const [pid, row] of Object.entries(table)) {
    const source = row as { lists?: (typeof INCOMING)[number]['lists'] };
    expect(INCOMING[Number(pid)].lists ?? []).toEqual(source.lists ?? []);
  }
  expect(INCOMING[266].lists?.[0].count_from).toBe(1);
  expect(INCOMING[266].lists?.[0].max_count).toBe(1024);
  expect(INCOMING[135].lists).toEqual([{ after: -1, of: ['u8', 'u8'], slots: 8 }]);
  for (const pid of [5, 43]) {
    expect(INCOMING[pid].exact).toBe(false);
    expect(INCOMING[pid].require).toBe(1);
  }
  // 221's current fields describe only a tail, never an unconditional prefix.
  expect(INCOMING[221].exact).toBe(false);
  expect(INCOMING[221].require).toBe(0);
  expect(INCOMING[80].lists).toEqual([{ after: 1, of: ['str16'], count_from: 1 }]);
  expect(INCOMING[80].exact).toBe(false);
  expect(INCOMING[318].lists).toEqual([{ after: 0, of: ['u32'], slots: 'count', count_from: 0 }]);
  expect(INCOMING[318].exact).toBe(false);
  expect(INCOMING[200].fields).toEqual(['u8']);
  expect(INCOMING[200].require).toBe(0);
  expect(INCOMING[200].exact).toBe(false);
  expect(INCOMING[358].lists).toEqual([{ after: -1, of: ['u8'], slots: 2, optional: true, then: ['u8','u8','u8','u8'] }]);
  expect(INCOMING[358].exact).toBe(false);
  expect(INCOMING[48].fields).toEqual(['u32', ...Array(16).fill('u8')]);
  expect(INCOMING[48].lists?.[0].entry_bytes).toBe(20);
  expect(INCOMING[332].lists?.[0].entry_bytes).toBe(8);
  for (const pid of [6, 44, 48, 56, 57, 332]) {
    expect(INCOMING[pid].require).toBe(0);
    expect(INCOMING[pid].exact).toBe(false);
  }
  expect(INCOMING[79].fields).toEqual(['u32', 'u8', 'stream']);
  expect(INCOMING[214].fields).toEqual(['u32','u32','u32','u32']);
  expect(INCOMING[342].lists).toEqual([{ after: 2, of: ['u8','u8','u8','u8'], count_from: 2 }]);
  for (const pid of [59, 79, 214, 342]) {
    expect(INCOMING[pid].exact).toBe(false);
    expect(INCOMING[pid].require).toBe(0);
  }


  // Bounded evidence check: includes dispatcher prefix for 266 and stream for
  // 255. This does not claim whole-program schema coverage.
  const p = Bun.spawnSync(
    [process.env.PYTHON ?? 'python3', 'tools/schema_body_check.py'],
    { cwd: new URL('../..', import.meta.url).pathname, stdout: 'pipe', stderr: 'pipe' },
  );
  const out = p.stdout.toString() + p.stderr.toString();
  expect(out).toContain('reviewed schema regressions: 0');
  expect(p.exitCode, out).toBe(0);
});
