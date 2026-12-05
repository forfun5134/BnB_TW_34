/**
 * Logging + a bounded ring buffer of packet events that the HTTP status page
 * exposes.  Keeping this tiny and dependency-free makes the server easy to run
 * from a bare checkout.
 */

export interface PacketEvent {
  at: string;
  direction: 'in' | 'out' | 'error' | 'system';
  session: number;
  pid?: number;
  len?: number;
  fields?: string[];
  complete?: boolean;
  /** How the payload compared to the recovered schema (see decodePayload). */
  quality?: 'exact' | 'trailing' | 'ran-out' | 'no-schema';
  state?: string;
  message?: string;
}

const MAX_EVENTS = 500;

export class Observers {
  private events: PacketEvent[] = [];
  private errors: string[] = [];
  private packetCount = new Map<number, number>();
  /** Client ids that arrived with no handler (the work queue for a real client). */
  private unhandled = new Set<number>();

  private push(ev: Omit<PacketEvent, 'at'>) {
    this.events.push({ at: new Date().toISOString(), ...ev });
    if (this.events.length > MAX_EVENTS) this.events.shift();
    if (ev.direction === 'in' && ev.pid !== undefined) {
      this.packetCount.set(ev.pid, (this.packetCount.get(ev.pid) ?? 0) + 1);
    }
    if (ev.message === 'unhandled client id' && ev.pid !== undefined) {
      this.unhandled.add(ev.pid);
    }
  }

  record(ev: Omit<PacketEvent, 'at'>) {
    this.push(ev);
  }

  trace(msg: string) {
    console.log(msg);
  }

  info(msg: string) {
    console.log(msg);
    this.push({ direction: 'system', session: 0, message: msg });
  }

  warn(msg: string) {
    console.warn(msg);
    this.push({ direction: 'system', session: 0, message: msg });
  }

  error(msg: string) {
    console.error(msg);
    this.errors.push(msg);
    if (this.errors.length > 100) this.errors.shift();
    this.push({ direction: 'system', session: 0, message: msg });
  }

  recent(limit = 100): PacketEvent[] {
    return this.events.slice(-limit);
  }

  counts(): Record<number, number> {
    return Object.fromEntries([...this.packetCount.entries()].sort((a, b) => a[0] - b[0]));
  }

  /** Sorted client ids that were received without a handler. */
  unhandledIds(): number[] {
    return [...this.unhandled].sort((a, b) => a - b);
  }

  recentErrors(): string[] {
    return [...this.errors];
  }
}
