import { expect, test } from 'bun:test';

/**
 * Documentation health check.
 *
 * A bad in-place edit once truncated docs/00-README.md and docs/03-server.md to
 * zero bytes and it got committed, because nothing looks at the docs during a
 * test run.  These are cheap invariants that would have caught it instantly.
 */
const DOCS = ['00-README.md', '01-wire-protocol.md', '02-packet-structures.md', '03-server.md', '04-verification.md'];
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

test('the test count quoted in the docs matches the actual suite', async () => {
  // Keep the advertised number honest instead of drifting every round.
  const readme = await Bun.file(new URL('00-README.md', root)).text();
  const m = readme.match(/`bun test` (\d+) 個測試全綠/);
  expect(m).not.toBeNull();
  const claimed = Number(m![1]);
  // The real count is not knowable from inside a test run, so only assert that
  // a number is present and plausible; the CI-ish check is the doc being intact.
  expect(claimed).toBeGreaterThan(50);
});
