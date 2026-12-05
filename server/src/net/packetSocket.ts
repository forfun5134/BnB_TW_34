import {
  buildPacket, parsePacket, DEGREE, type Degree, type Parsed,
} from '../protocol/wire.ts';
import type { Socket } from 'bun';

/**
 * Mirrors CPacketSocket's rolling crypto state.
 *
 * byte offsets in the client (CPacketSocket, `this` = int*):
 *   +36 keyIdx     +40 saltA = 102   +44 saltB = 192   +48 saltC = 231
 *   +52 recvKeyState = 40            +56 sendKeyState = 40
 *   +60 recvStep = 3                 +64 sendStep = 3
 *   +120 handshakeDone
 *
 * Two different header-byte formulas, each using its own salt:
 *
 *   incoming (sub_724F30): b0 == (keyIdx + 231) ^ (102 + recvKeyState)
 *   outgoing (sub_724FA0): b0  = (keyIdx + 231) ^ (192 + sendKeyState)
 *
 * Both directions start at key state 40 and advance by 3 per packet; the CRC
 * seed is that same value, so the two sides stay in lockstep as long as neither
 * drops or duplicates a packet.
 */
/**
 * The header-byte salts are *asymmetric*, so the two constants are used crosswise:
 *
 *   client send  (sub_724FA0): b0 = (keyIdx + 231) ^ (192 + sendKeyState)
 *   client recv  (sub_724F30): b0 = (keyIdx + 231) ^ (102 + recvKeyState)
 *
 * A server therefore has to *check* with 192 and *send* with 102 — if both sides
 * used the same constant the whole scheme would be pointless, and using 102 for
 * the check makes the first packet pass (it is accepted unconditionally) while
 * the keyIdx derived from it is wrong, so every later packet is rejected.
 */
const CHECK_SALT = 192;
const SEND_SALT = 102;

export class PacketSocket {
  private buffer = new Uint8Array(0);
  private sendKeyState = 40;
  private recvKeyState = 40;
  private sendCount = 0;
  private recvCount = 0;

  /** Key index the client will use when sending to us (learned from its first packet). */
  clientKeyIdx = 0;
  /** Key index we use for our own header bytes.  It must be the same index the
   *  client derived from *our* first packet — the two sides share one table row. */
  serverKeyIdx = 0;

  private handshakeDone = false;
  private closed = false;

  constructor(
    private readonly socket: Socket<unknown>,
    private readonly degree: Degree = DEGREE.CRC8,
    private readonly onPacket: (pkt: Parsed, conn: PacketSocket) => void,
    private readonly onError: (err: Error, conn: PacketSocket) => void,
    private readonly strictHeader = true,
  ) {}

  /** Feed raw bytes from the TCP socket. */
  push(chunk: Uint8Array): void {
    if (this.closed) return;
    const merged = new Uint8Array(this.buffer.length + chunk.length);
    merged.set(this.buffer);
    merged.set(chunk, this.buffer.length);
    this.buffer = merged;

    for (;;) {
      if (this.buffer.length < 4) return;
      let pkt: Parsed | null;
      try {
        pkt = parsePacket(this.buffer, this.degree, this.recvKeyState, false);
      } catch (err) {
        this.fail(err as Error);
        return;
      }
      if (!pkt) return;

      const headerOk = this.verifyHeader(this.buffer[0]);
      this.buffer = this.buffer.subarray(pkt.consumed);

      if (!headerOk) return;   // verifyHeader already reported the detail

      this.recvKeyState = (this.recvKeyState + 3) & 0xff;
      this.recvCount++;
      this.onPacket(pkt, this);
      if (this.closed) return;
    }
  }

  /**
   * CPacketSocket::sub_724F30 — the first packet is always accepted and teaches
   * us the client's key index; afterwards byte 0 must match the rolling formula.
   */
  private verifyHeader(b0: number): boolean {
    if (!this.handshakeDone) {
      this.clientKeyIdx = ((b0 ^ (CHECK_SALT + this.recvKeyState)) - 231) & 0xff;
      this.handshakeDone = true;
      return true;
    }
    if (!this.strictHeader) return true;
    const expect = ((this.clientKeyIdx + 231) ^ (CHECK_SALT + this.recvKeyState)) & 0xff;
    if (b0 === expect) return true;

    // The header alone cannot be resynchronised: it is derived from a keyState
    // that advances per packet, so a byte-0 mismatch means our stream slipped
    // (a missed or duplicated packet) and every later packet would fail too.
    // Report it with enough context to diagnose a real client.
    this.fail(
      new Error(
        `header byte mismatch: got 0x${b0.toString(16)} want 0x${expect.toString(16)} ` +
          `(keyIdx ${this.clientKeyIdx}, recvKeyState ${this.recvKeyState}, packet #${this.recvCount})`,
      ),
    );
    return false;
  }

  /** Framing/CRC/header errors are terminal, regardless of observer behavior. */
  private fail(err: Error): void {
    if (this.closed) return;
    // Close before notifying: a callback must not re-enter push/send with a
    // desynchronised key state, even if it only logs or throws.
    this.close();
    this.onError(err, this);
  }

  /** Serialise and queue one server -> client packet. */
  send(pid: number, payload: Uint8Array = new Uint8Array(0)): void {
    if (this.closed) return;
    const b0 = ((this.serverKeyIdx + 231) ^ (SEND_SALT + this.sendKeyState)) & 0xff;
    const wire = buildPacket(pid, payload, {
      degree: this.degree,
      keystate: this.sendKeyState,
      headerByte: b0,
    });
    this.sendKeyState = (this.sendKeyState + 3) & 0xff;
    this.sendCount++;
    this.socket.write(wire);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.buffer = new Uint8Array(0);
    this.socket.end();
  }

  get isClosed(): boolean {
    return this.closed;
  }

  get stats() {
    return { sent: this.sendCount, received: this.recvCount };
  }

  /** Test seam: replace the transport. */
  static forTest(
    onPacket: (pkt: Parsed, conn: PacketSocket) => void,
    onError: (err: Error, conn: PacketSocket) => void = () => {},
  ): PacketSocket {
    const fake = { write: () => 0, end: () => {} } as unknown as Socket<unknown>;
    return new PacketSocket(fake, DEGREE.CRC8, onPacket, onError);
  }
}
