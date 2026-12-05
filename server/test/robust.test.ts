import { expect, test } from 'bun:test';
import { registry } from '../src/handlers/index.ts';
import '../src/handlers/login.ts';
import '../src/handlers/misc.ts';
import { decodePayload } from '../src/protocol/decode.ts';

/**
 * A malformed or truncated payload must never take the server down.
 *
 * The decoder already swallows read errors (`complete: false`), but a handler
 * indexes into `fields` and casts the context; if one of those throws, the
 * exception escapes into the socket callback.  This walks every registered
 * handler with hostile payloads and asserts nothing throws.
 */
const payloads: Record<string, Uint8Array> = {
  empty: new Uint8Array(0),
  oneByte: new Uint8Array([0xff]),
  truncatedStr: new Uint8Array([0x00, 0x7f]),           // str16 claiming 127 bytes
  hugeLen: new Uint8Array([0xff, 0xff, 0xff, 0xff]),    // u32 length ~4G
  garbage: new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
  masks: new Uint8Array(64).fill(0xa5),
};

test('no handler throws on a truncated or garbage payload', () => {
  const failures: string[] = [];
  for (const pid of registry.keys()) {
    for (const [name, raw] of Object.entries(payloads)) {
      const { fields } = decodePayload(pid, raw, false);
      const sent: number[] = [];
      // The real Session carries id/accountName/remote/obs; only obs is used
      // by handlers (for tracing), so stub the whole surface they touch.
      const ctx = {
        id: 1,
        accountName: 'tester',
        remote: '127.0.0.1:1',
        send: (p: number) => { sent.push(p); return undefined; },
        close: () => {},
        obs: { trace: () => {}, info: () => {}, warn: () => {}, error: () => {}, record: () => {} },
      } as never;
      try {
        registry.get(pid)!(fields, ctx);
      } catch (err) {
        failures.push(`id ${pid} / ${name}: ${(err as Error).message}`);
      }
    }
  }
  expect(failures).toEqual([]);
});

test('handler reply ids match the current stub policy (not protocol proof)', () => {
  // Replies are either the same id (ack) or a documented push (4/7/30/39/43/44).
  // WARNING: these are current hardcoded policies, not proven server replies.
  // 98/328/336 currently only have CLIENT sender sites; see docs/06.
  //   284/285/286/288 -> 328   user-market result (UMSuccess… strings)
  //   280            -> 98    market status byte
  //   293            -> 336   NoSearchResult
  const allowed = new Set([4, 7, 30, 39, 43, 44, 98, 328, 336]);
  const bad: string[] = [];
  for (const pid of registry.keys()) {
    const sent: number[] = [];
    const ctx = {
      id: 1, accountName: 'tester', remote: '127.0.0.1:1',
      send: (p: number) => sent.push(p), close: () => {},
      obs: { trace: () => {}, info: () => {}, warn: () => {}, error: () => {}, record: () => {} },
    } as never;
    registry.get(pid)!([], ctx);
    for (const p of sent) {
      if (p !== pid && !allowed.has(p)) bad.push(`id ${pid} answered with ${p}`);
    }
  }
  expect(bad).toEqual([]);
  const audit = Bun.spawnSync(['python3', 'tools/runtime_reply_audit.py', '--check'], {
    cwd: new URL('../..', import.meta.url).pathname, stdout: 'pipe', stderr: 'pipe',
  });
  expect(audit.exitCode, audit.stdout.toString() + audit.stderr.toString()).toBe(0);
  // This pins the known backlog so a new default reply cannot hide in a
  // permissive same-id/allowlist assertion. It is NOT approval of those replies.
  const report = require('../../tools/runtime_reply_audit.json') as {
    rows: Array<{ request: number; sent: Array<{ flags: string[] }> }>;
  };
  expect(report.rows.filter((r) => r.sent.some((s) => s.flags.length)).map((r) => r.request))
    .toEqual([64,65,66,67,68,72,74,79,81,91,100,124,280,284,285,286,288,293,300,301,302,303,309,316,326,374]);

});
