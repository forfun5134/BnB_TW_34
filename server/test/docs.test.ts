import { expect, test } from 'bun:test';

/**
 * Documentation health check.
 *
 * A bad in-place edit once truncated docs/00-README.md and docs/03-server.md to
 * zero bytes and it got committed, because nothing looks at the docs during a
 * test run.  These are cheap invariants that would have caught it instantly.
 */
const DOCS = ['00-README.md', '01-wire-protocol.md', '02-packet-structures.md', '03-server.md', '04-verification.md', '05-protocol-atlas.md'];
const root = new URL('../../docs/', import.meta.url);

for (const name of DOCS) {
  test(`docs/${name} is present and non-trivial`, async () => {
    const text = await Bun.file(new URL(name, root)).text();
    expect(text.length).toBeGreaterThan(1000);
    expect(text.startsWith('#') || text.startsWith('>') || text.startsWith('<!--')).toBe(true);
    // A truncated write usually leaves an empty file or a lone fragment.
    expect(text.split('\n').length).toBeGreaterThan(20);
  });
}

test('the documented test count is present and plausible (not runner-verified)', async () => {
  // Keep the advertised number honest instead of drifting every round.
  const readme = await Bun.file(new URL('00-README.md', root)).text();
  const m = readme.match(/`bun test` (\d+) 個測試全綠/);
  expect(m).not.toBeNull();
  const claimed = Number(m![1]);
  // The real count is not knowable from inside a test run, so only assert that
  // a number is present and plausible; the CI-ish check is the doc being intact.
  expect(claimed).toBeGreaterThan(50);
});

test('the generated packet atlas is up to date', async () => {
  // docs/05 is generated from the tables; a hand edit or a stale rebuild would
  // make the document disagree with the server.  --check re-renders in memory
  // and compares.
  const proc = Bun.spawnSync({
    cmd: ['python3', 'tools/protocol_atlas.py', '--check'],
    cwd: new URL('../..', import.meta.url).pathname,
    stdout: 'pipe', stderr: 'pipe',
  });
  const out = proc.stdout.toString() + proc.stderr.toString();
  expect(out).toContain('up to date');
  expect(proc.exitCode).toBe(0);
}, 120_000);

test('the conditional-read / counted-loop audit is clean', async () => {
  // tools/cond_audit.py is the regression guard for the bug class that produced
  // ids 4, 7 and 45: a field list that is right only for one status value, or a
  // counted group mistaken for a fixed one.  Running it here means a new
  // offender fails `bun test` instead of waiting for someone to remember.
  const proc = Bun.spawnSync({
    cmd: ['python3', 'tools/cond_audit.py'],
    cwd: new URL('../..', import.meta.url).pathname,
    stdout: 'pipe', stderr: 'pipe',
  });
  const out = proc.stdout.toString() + proc.stderr.toString();
  expect(out).not.toContain('NEW ');
  expect(out).not.toContain('GONE ');
  // The loop-count line is the one that regressed silently: pinning ids 1/2/3/8
  // in overrides.json replaced their rows wholesale and dropped `lists`, so the
  // schema said "two u16" where the wire is "count + n x u16".  cond_audit knew
  // (it printed 27 of 32) but nothing failed.  Only id 4 is allowed to be a
  // loop without lists[] - its count IS the field, see docs/02 sec 3.2d.
  const m = out.match(/loop reads but schema has no lists\[\] \(allowed exception, id\): ([0-9, ]+)/);
  expect(m, out.slice(-400)).not.toBeNull();
  expect(m![1].split(',').map((x) => x.trim()).filter(Boolean)).toEqual(['4']);
  expect(proc.exitCode).toBe(0);
}, 120_000);

test('overrides.json post-dates the tables it is supposed to be merged into', async () => {
  // overrides.json is the source of truth for every hand correction, and it is
  // merged in a separate step (tools/apply_overrides.py) from the extraction
  // that rewrites the tables underneath it.  Run the extraction without the
  // merge and a corrected row silently reverts to its raw shape - id 4, for
  // instance, goes back from the true 3-field status-0 reply to a 29-field
  // union of seven different status branches, while opcodes.ts keeps the
  // corrected one.  No test would notice.
  //
  // The invariant that catches it: every generated table must be at least as
  // new as the hand-written correction meant to be in it.
  const stat = (p: string) => Bun.file(new URL(p, import.meta.url).pathname).lastModified;
  const ovr = stat('../../tools/overrides.json');
  for (const t of ['../../tools/incoming2.json', '../../tools/outgoing3.json',
                   '../../server/src/protocol/opcodes.ts']) {
    expect(stat(t), `${t} is older than tools/overrides.json - run tools/regen.sh`)
      .toBeGreaterThanOrEqual(ovr);
  }
});
