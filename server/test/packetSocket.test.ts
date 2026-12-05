import { describe, expect, test } from 'bun:test';
import { PacketSocket } from '../src/net/packetSocket.ts';
import { buildPacket, parsePacket, DEGREE, type Parsed } from '../src/protocol/wire.ts';

/** Minimal stand-in for the retail client's CPacketSocket state machine. */
function fakeClient() {
  const out: Uint8Array[] = [];
  let sendKeyState = 40;
  let recvKeyState = 40;
  let keyIdx = 0;
  let handshakeDone = false;
  const expectedHeaders: number[] = [];

  const socket = {
    write: (b: Uint8Array) => {
      out.push(b);
      return b.length;
    },
    end: () => {},
  };

  return {
    socket,
    out,
    expectedHeaders,
    /** Build a client -> server packet with the client's own header rule. */
    make(pid: number, payload = new Uint8Array(0)): Uint8Array {
      // sub_724FA0: the *sending* side uses salt B (192).
      const b0 = ((keyIdx + 231) ^ (192 + sendKeyState)) & 0xff;
      const wire = buildPacket(pid, payload, { degree: DEGREE.CRC8, keystate: sendKeyState, headerByte: b0 });
      sendKeyState = (sendKeyState + 3) & 0xff;
      return wire;
    },
    /** Decode a server -> client packet exactly like the client would. */
    read(wire: Uint8Array): Parsed {
      const b0 = wire[0];
      if (!handshakeDone) {
        // sub_724F30: the *receiving* side uses salt A (102).
        keyIdx = ((b0 ^ (102 + recvKeyState)) - 231) & 0xff;
        handshakeDone = true;
      }
      const pkt = parsePacket(wire, DEGREE.CRC8, recvKeyState)!;
      recvKeyState = (recvKeyState + 3) & 0xff;
      return pkt;
    },
  };
}

describe('header byte salts', () => {
  // sub_724FA0 (send) uses 192, sub_724F30 (recv) uses 102 — asymmetric on
  // purpose.  A server checks with the client's send salt and sends with the
  // client's recv salt; getting this backwards breaks from packet #2 onward.
  test('server checks with 192 and sends with 102', () => {
    const out: Uint8Array[] = [];
    const sock = new PacketSocket(
      { write: (b: Uint8Array) => { out.push(b); return b.length; }, end: () => {} } as never,
      DEGREE.CRC8, () => {}, () => {},
    );
    // client's first packet: b0 = (keyIdx + 231) ^ (192 + 40)
    const b0 = ((0 + 231) ^ (192 + 40)) & 0xff;
    sock.push(buildPacket(3, new Uint8Array(0), { degree: DEGREE.CRC8, keystate: 40, headerByte: b0 }));

    sock.send(10);
    // client checks our header with 102: b0 = (keyIdx + 231) ^ (102 + 40)
    expect(out[0][0]).toBe(((0 + 231) ^ (102 + 40)) & 0xff);
  });
});

describe('PacketSocket', () => {
  test('accepts a rolling stream of client packets', () => {
    const got: number[] = [];
    const sock = PacketSocket.forTest((pkt) => got.push(pkt.pid));
    const client = fakeClient();
    for (const pid of [3, 7, 10, 34, 64]) {
      sock.push(client.make(pid, new Uint8Array([1, 2])));
    }
    expect(got).toEqual([3, 7, 10, 34, 64]);
    expect(sock.stats.received).toBe(5);
  });

  test('reassembles a packet split across TCP segments', () => {
    const got: number[] = [];
    const sock = PacketSocket.forTest((pkt) => got.push(pkt.pid));
    const client = fakeClient();
    const wire = client.make(11, new Uint8Array([9, 9, 9, 9]));
    for (const byte of wire) sock.push(new Uint8Array([byte]));
    expect(got).toEqual([11]);
  });

  test('rejects a packet whose header byte does not chain', () => {
    const errors: string[] = [];
    const sock = PacketSocket.forTest(() => {}, (e) => errors.push(e.message));
    const client = fakeClient();
    sock.push(client.make(3)); // handshake
    const bad = client.make(7);
    bad[0] ^= 0xff;
    sock.push(bad);
    // The message now carries the diagnosis a real client session needs.
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain('header byte mismatch');
    expect(errors[0]).toContain('keyIdx');
  });

  test('rejects a corrupted CRC', () => {
    const errors: string[] = [];
    const sock = PacketSocket.forTest(() => {}, (e) => errors.push(e.message));
    const client = fakeClient();
    const wire = client.make(3, new Uint8Array([5]));
    wire[wire.length - 1] ^= 0x55;
    sock.push(wire);
    expect(errors).toEqual(['crc8 mismatch']);
  });

  test('server packets decode on the client and advance both key states', () => {
    let captured: PacketSocket | undefined;
    const client = fakeClient();
    const sock = new PacketSocket(client.socket as never, DEGREE.CRC8, () => {}, () => {});
    sock.push(client.make(3)); // handshake so the client learns keyIdx
    captured = sock;

    for (const pid of [10, 73, 100]) {
      captured.send(pid, new Uint8Array([0xaa]));
    }
    expect(client.out).toHaveLength(3);
    const decoded = client.out.map((w) => client.read(w));
    expect(decoded.map((p) => p.pid)).toEqual([10, 73, 100]);
    expect(decoded[0].payload[0]).toBe(0xaa);
  });

  test('handshake byte makes the client adopt keyIdx 0', () => {
    const client = fakeClient();
    const sock = new PacketSocket(client.socket as never, DEGREE.CRC8, () => {}, () => {});
    sock.push(client.make(3));
    sock.send(10);
    expect(client.read(client.out[0]).pid).toBe(10);
  });
});


test('closed PacketSocket ignores input and ends transport only once', () => {
  let ends = 0;
  let writes = 0;
  const got: number[] = [];
  const sock = new PacketSocket({ write: () => ++writes, end: () => ++ends } as never,
    DEGREE.CRC8, (pkt) => got.push(pkt.pid), () => {});
  const client = fakeClient();
  const wire = client.make(3);
  sock.push(wire.subarray(0, 2)); // retain an incomplete frame before close
  sock.close();
  sock.close();
  sock.push(wire.subarray(2));
  sock.push(wire);
  sock.send(10);
  expect(got).toEqual([]);
  expect(sock.stats).toEqual({ sent: 0, received: 0 });
  expect(ends).toBe(1);
  expect(writes).toBe(0);
});

test('CRC failure is terminal even when the error observer tries to re-enter', () => {
  const client = fakeClient();
  const valid = client.make(3, new Uint8Array([5]));
  const corrupt = valid.slice();
  corrupt[corrupt.length - 1] ^= 0x55;
  const got: number[] = [];
  const errors: string[] = [];
  const sock = PacketSocket.forTest((pkt) => got.push(pkt.pid), (error, conn) => {
    errors.push(error.message);
    expect(conn.isClosed).toBe(true);
    conn.push(valid);
    conn.send(10);
  });
  sock.push(corrupt);
  sock.push(valid);
  expect(errors).toEqual(['crc8 mismatch']);
  expect(got).toEqual([]);
  expect(sock.stats).toEqual({ sent: 0, received: 0 });
  const throwing = PacketSocket.forTest(() => { throw new Error('must not dispatch'); },
    () => { throw new Error('observer failed'); });
  expect(() => throwing.push(corrupt)).toThrow('observer failed');
  expect(throwing.isClosed).toBe(true);
  expect(() => throwing.push(valid)).not.toThrow();
  expect(throwing.stats.received).toBe(0);
});

test('bad rolling header drops coalesced and subsequent frames without resync', () => {
  const client = fakeClient();
  const got: number[] = [];
  const errors: string[] = [];
  const sock = PacketSocket.forTest((pkt) => got.push(pkt.pid), (e) => errors.push(e.message));
  sock.push(client.make(3));
  const bad = client.make(7);
  bad[0] ^= 0xff;
  const next = client.make(10);
  const chunk = new Uint8Array(bad.length + next.length);
  chunk.set(bad);
  chunk.set(next, bad.length);
  sock.push(chunk);
  sock.push(next);
  expect(sock.isClosed).toBe(true);
  expect(errors).toHaveLength(1);
  expect(errors[0]).toContain('header byte mismatch');
  expect(got).toEqual([3]);
  expect(sock.stats.received).toBe(1);
});


test('a frame without a full opcode terminates before dispatch or key advancement', () => {
  const got: number[] = [];
  const errors: string[] = [];
  const sock = PacketSocket.forTest((pkt) => got.push(pkt.pid), (e) => errors.push(e.message));
  // Game CRC8 header declares body length zero; empty-body CRC with seed 40 is 40.
  sock.push(new Uint8Array([0, 0, 0, 0, 40]));
  expect(sock.isClosed).toBe(true);
  expect(got).toEqual([]);
  expect(errors).toEqual(['frame body is shorter than the u16 packet id']);
  expect(sock.stats.received).toBe(0);
});
