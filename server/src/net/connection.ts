// TCP connection — frame pipeline: prefix byte → length → frameXor → CRC → field codec.
// Direction: S→C body XOR counter = R (client RX), C→S = T (client TX); both init 40, step 3.
import { PrefixState } from './prefix';
import { buildFrame, parseFrame, type Degree, type FrameKind } from './framing';
import { Reader } from './fieldCodec';

export interface FrameHandler {
  /** kind of the current handshake phase. */
  kind(): FrameKind;
  degree(): Degree;
  /** handle a parsed field-coded body (incl. opcode); return frames to send. */
  onBody(body: Uint8Array): void;
}

export class Connection {
  readonly prefix = new PrefixState();
  private rxBuf = new Uint8Array(64 * 1024);
  private rxLen = 0;
  kind: FrameKind = 'connect'; // Connect handshake first (H=1), then Base (H=2)
  degree: Degree = 0;
  private closed = false;

  constructor(
    readonly socket: Bun.Socket,
    private readonly onPacket: (conn: Connection, opcode: number, r: Reader) => void,
    private readonly onHandshakeDone: (conn: Connection) => void,
  ) {}

  onData(data: Uint8Array): void {
    if (this.closed) return;
    this.ensure(data.length);
    this.rxBuf.set(data, this.rxLen);
    this.rxLen += data.length;
    this.pump();
  }

  private ensure(extra: number): void {
    if (this.rxLen + extra <= this.rxBuf.length) return;
    let cap = this.rxBuf.length;
    while (cap < this.rxLen + extra) cap *= 2;
    const nb = new Uint8Array(cap);
    nb.set(this.rxBuf.subarray(0, this.rxLen));
    this.rxBuf = nb;
  }

  private pump(): void {
    for (;;) {
      if (this.rxLen < 1) return;
      // prefix byte at +0 is consumed by parseFrame via H offset; strip it here
      const buf = this.rxBuf.subarray(0, this.rxLen);
      let parsed;
      try {
        parsed = parseFrame(this.kind, this.degree, buf, this.prefix.rxCounter());
      } catch (e) {
        console.error('[frame] parse error:', e);
        this.close();
        return;
      }
      if (!parsed) return;
      const { bodyFieldCoded, total } = parsed.frame;
      // consume prefix byte (first byte of frame) before dispatch
      const body = bodyFieldCoded;
      const opcode = body.length >= 2 ? (body[0]! << 8) | body[1]! : body[0] ?? 0;
      this.prefix.onRxFrame();
      // shift buffer
      this.rxBuf.copyWithin(0, total, this.rxLen);
      this.rxLen -= total;
      const r = new Reader(body);
      // opcode is inside body (field-coded); re-read raw first bytes as opcode for routing
      this.onPacket(this, opcode, r);
      if (this.kind === 'connect' && opcode === 0xfe) {
        // handshake completion marker handled by onHandshakeDone in handler
      }
    }
  }

  /** Send a field-coded body as one frame (S→C: counter R). */
  send(bodyFieldCoded: Uint8Array): void {
    if (this.closed) return;
    const wire = buildFrame(this.kind, this.degree, bodyFieldCoded, this.prefix.txPrefixByte(), this.prefix.txCounter());
    this.socket.write(wire);
    this.prefix.onTxFrame();
  }

  /** Switch to Base framing after handshake. */
  toBase(degree: Degree): void {
    this.kind = 'base';
    this.degree = degree;
    this.onHandshakeDone(this);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      this.socket.end();
    } catch {
      /* already closed */
    }
  }

  get isClosed(): boolean {
    return this.closed;
  }
}
