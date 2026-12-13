import { Reader, readScalar } from '../src/net/fieldCodec';

// Shared test helpers — used by lobby/prepare/game codec tests.

/** Decode a degree-`d` length-prefixed field string (inverse of `encodeString`). */
export function decodeStr(r: Reader, d: number): string {
  const len = readScalar(r, 2, d);
  const raw = r.take(len);
  // inverse of encodeString content (blob): chunks 4/2/1 BE-read → xor → LE-write
  const out = new Uint8Array(raw.length);
  const mask = (n: number) => (n === 4 ? 0x96ca5395 : n === 2 ? 0xa569 : 0x5a);
  let src = 0, dst = 0;
  while (src < raw.length) {
    const chunk = raw.length - src >= 4 ? 4 : raw.length - src >= 2 ? 2 : 1;
    let be = 0;
    for (let i = 0; i < chunk; i++) be = ((be << 8) | raw[src + i]) >>> 0;
    const x = (be ^ mask(chunk)) >>> 0;
    for (let i = chunk - 1; i >= 0; i--) out[dst + i] = (x >>> (8 * i)) & 0xff;
    src += chunk; dst += chunk;
  }
  return new TextDecoder().decode(out);
}

/** Concatenate degree-2 scalar payloads into one buffer (test fixture builder). */
export function concatScalars(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
