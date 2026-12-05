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

test('a handler only ever answers with its own id or a known reply', () => {
  // Replies are either the same id (ack) or a documented push (4/7/30/39/43/44).
  // Each entry is a relationship read out of CA.exe.c, not a guess:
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
});
