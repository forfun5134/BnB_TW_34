// Connection — owns the receive pipeline for one TCP peer:
//   bytes → frame parse (prefix/length/frameXor/CRC) → opcode router → handler replies.
// Direction counters: S→C body XOR uses R (client RX, init 40), C→S uses T (client TX, init 40),
// each +3 per completed frame (protocol §2).
import { PrefixState } from '../net/prefix';
import { buildFrame, parseFrame, type Degree, type FrameKind } from '../net/framing';
import { readScalar, Reader } from '../net/fieldCodec';

export type PacketHandler = (conn: Connection, opcode: number, body: Reader) => void;

export class Connection {
  readonly prefix = new PrefixState();
  kind: FrameKind = 'connect';
  /** Receive degree (client C→S default = 2, CSendPacket reset; audit L49). */
  rxDegree: Degree = 0;
  /** Transmit degree (post-Connect normal branch sets 3, audit L101). */
  txDegree: Degree = 0;
  /** Session state (set at login / C→S 6 redirect / room join). */
  accountId: string | undefined;
  roomKey: number | undefined;
  /** Stable playerKey for the current room membership (assigned at create/join; 104 compares it). */
  roomPlayerKey: number | undefined;

  private rx = new Uint8Array(64 * 1024);
  private rxLen = 0;
  private alive = true;

  constructor(
    private readonly socket: Bun.Socket,
    private readonly onPacket: PacketHandler,
    onOpen?: (conn: Connection) => void,
  ) {
    onOpen?.(this);
  }

  /** Feed raw socket bytes; complete frames are drained synchronously. */
  push(data: Uint8Array): void {
    if (!this.alive) return;
    this.grow(data.length);
    this.rx.set(data, this.rxLen);
    this.rxLen += data.length;
    this.drain();
  }

  /** Send one field-coded body as a frame (S→C counter = R). */
  send(body: Uint8Array): void {
    if (!this.alive) return;
    const wire = buildFrame(this.kind, this.txDegree, body, this.prefix.txPrefixByte(), this.prefix.txCounter());
    this.socket.write(wire);
    this.prefix.onTxFrame();
  }

  /** Move from Connect (H=1) to Base (H=2) framing after the handshake.
   *  tx = 3 (client receive), rx = 2 (client C→S default) — directions are independent. */
  enterBase(txDegree: Degree = 3, rxDegree: Degree = 2): void {
    this.kind = 'base';
    this.txDegree = txDegree;
    this.rxDegree = rxDegree;
  }

  close(): void {
    if (!this.alive) return;
    this.alive = false;
    try {
      this.socket.end();
    } catch {
      /* peer already gone */
    }
  }

  get isOpen(): boolean {
    return this.alive;
  }

  /** Peer IP (used to correlate the TCP session with the UDP endpoint). */
  remoteAddress(): string | undefined {
    return this.socket.remoteAddress;
  }

  private grow(extra: number): void {
    if (this.rxLen + extra <= this.rx.length) return;
    let cap = this.rx.length;
    while (cap < this.rxLen + extra) cap *= 2;
    const bigger = new Uint8Array(cap);
    bigger.set(this.rx.subarray(0, this.rxLen));
    this.rx = bigger;
  }

  private drain(): void {
    for (;;) {
      if (this.rxLen < 1) return;
      let parsed: ReturnType<typeof parseFrame>;
      try {
        parsed = parseFrame(this.kind, this.rxDegree, this.rx.subarray(0, this.rxLen), this.prefix.rxCounter());
      } catch (err) {
        console.error('[conn] frame error:', err);
        this.close();
        return;
      }
      if (!parsed) return; // incomplete — wait for more bytes

      const { bodyFieldCoded, total } = parsed.frame;
      this.rx.copyWithin(0, total, this.rxLen);
      this.rxLen -= total;
      this.prefix.onRxFrame();

      // opcode is field-coded like any other scalar: Connect writes u8, Base writes u16
      const body = new Reader(bodyFieldCoded);
      const opcode = readScalar(body, this.kind === 'connect' ? 1 : 2, this.rxDegree);
      this.onPacket(this, opcode, body); // cursor sits after the opcode
      if (!this.alive) return;
    }
  }
}
