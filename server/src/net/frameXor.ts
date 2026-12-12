// Frame XOR — matches CA.exe 0x720F10 (encode) / 0x720FB0 (decode),
// reference-asserted by tools/verify_packet_codecs.py `enc()`:
//   t0 = counter ^ 0x53351D9C; previousPlain = 0; body as LE 4-byte words:
//   cipher[i] = plain[i] ^ previousPlain ^ t(i)
//   previousPlain = plain[i]; t(i+1) = t(i) - 1674226915 (mod 2^32)
//   tail 1..3 bytes XOR previousPlain low bytes in order;
//   if no full word: tail XOR t0 low bytes.
// Counter = the 32-bit prefix counter (R for RX / T for TX), full 32-bit value.

const T_STEP = 1674226915; // 0x63C71763? — actual constant: 1674226915

export function frameXorEncode(body: Uint8Array, counter: number): Uint8Array {
  const n = body.length >>> 2;
  const out = new Uint8Array(body.length);
  const dvIn = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const dvOut = new DataView(out.buffer);
  let t = (counter ^ 0x53351d9c) >>> 0;
  let prev = 0;
  for (let i = 0; i < n; i++) {
    const plain = dvIn.getUint32(i * 4, true);
    dvOut.setUint32(i * 4, (plain ^ prev ^ t) >>> 0, true);
    prev = plain;
    t = (t - T_STEP) >>> 0;
  }
  const tailSrc = n > 0 ? prev : t;
  const tailBytes = body.length - n * 4;
  for (let j = 0; j < tailBytes; j++) {
    out[n * 4 + j] = body[n * 4 + j]! ^ ((tailBytes > 0 ? tailSrc >>> (j * 8) : t >>> (j * 8)) & 0xff);
  }
  return out;
}

export function frameXorDecode(body: Uint8Array, counter: number): Uint8Array {
  const n = body.length >>> 2;
  const out = new Uint8Array(body.length);
  const dvIn = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const dvOut = new DataView(out.buffer);
  let t = (counter ^ 0x53351d9c) >>> 0;
  let prevPlain = 0;
  for (let i = 0; i < n; i++) {
    const cipher = dvIn.getUint32(i * 4, true);
    const plain = (cipher ^ prevPlain ^ t) >>> 0;
    dvOut.setUint32(i * 4, plain, true);
    prevPlain = plain;
    t = (t - T_STEP) >>> 0;
  }
  const tailSrc = n > 0 ? prevPlain : t;
  const tailBytes = body.length - n * 4;
  for (let j = 0; j < tailBytes; j++) {
    out[n * 4 + j] = body[n * 4 + j]! ^ ((tailSrc >>> (j * 8)) & 0xff);
  }
  return out;
}
