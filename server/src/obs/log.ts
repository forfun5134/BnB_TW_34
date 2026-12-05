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
  /**
   * 'variant' means the id has several observed shapes and the payload matched
   * one of them completely - not a warning, but it is worth seeing in a trace
   * because it identifies which construction site produced the packet.
   */
  quality?: 'exact' | 'trailing' | 'ran-out' | 'no-schema' | 'variant';
  /** index into OUTGOING_SHAPES when quality is 'variant' */
  shape?: number;
  state?: string;
  message?: string;
  /** Machine-readable classification; `message` is for humans only. */
  reason?: UnroutedReason;
}

/** Stable codes for "we received an id we cannot route". */
export type UnroutedReason = 'no-handler' | 'server-client-id';
export const UNROUTED_REASONS: UnroutedReason[] = ['no-handler', 'server-client-id'];

export function isUnrouted(r: UnroutedReason | undefined): boolean {
  return r !== undefined && UNROUTED_REASONS.includes(r);
}

const MAX_EVENTS = 500;

export class Observers {
  private events: PacketEvent[] = [];
  private errors: string[] = [];
  private packetCount = new Map<number, number>();
  /** Every id we have ever put on the wire, regardless of payload. */
  private sentIds = new Set<number>();
  /** Client ids that arrived with no handler (the work queue for a real client). */
  private unhandled = new Set<number>();
  /** Split of the same ids by reason, so the operator can tell a missing
   *  handler from a phantom receive-table entry at a glance. */
  private unrouted = new Map<UnroutedReason, Set<number>>();
  /** Client ids we could not route, keyed by why (see UNROUTED_REASONS). */

  private push(ev: Omit<PacketEvent, 'at'>) {
    // Keep caller-owned field arrays out of the retained event history.
    this.events.push({ at: new Date().toISOString(), ...ev,
      ...(ev.fields ? { fields: [...ev.fields] } : {}) });
    if (this.events.length > MAX_EVENTS) this.events.shift();
    if (ev.direction === 'in' && ev.pid !== undefined) {
      this.packetCount.set(ev.pid, (this.packetCount.get(ev.pid) ?? 0) + 1);
    }
    if (ev.direction === 'out' && ev.pid !== undefined) {
      this.sentIds.add(ev.pid);
    }
    // Keyed on the reason code, not the message text: the message is prose and
    // has already been reworded once, which silently emptied /api/stats.
    if (ev.pid !== undefined && isUnrouted(ev.reason)) {
      this.unhandled.add(ev.pid);
      const set = this.unrouted.get(ev.reason!) ?? new Set<number>();
      set.add(ev.pid);
      this.unrouted.set(ev.reason!, set);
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
    // slice(-0) means the ENTIRE buffer, not zero events. Normalize external
    // query values here so non-HTTP callers receive the same bounded behavior.
    const requested = Number.isFinite(limit) ? Math.trunc(limit) : 100;
    const n = Math.max(0, Math.min(MAX_EVENTS, requested));
    if (n === 0) return [];
    return this.events.slice(-n).map((event) => ({ ...event,
      ...(event.fields ? { fields: [...event.fields] } : {}) }));
  }

  counts(): Record<number, number> {
    return Object.fromEntries([...this.packetCount.entries()].sort((a, b) => a[0] - b[0]));
  }

  /** Sorted client ids that were received without a handler. */
  unhandledIds(): number[] {
    return [...this.unhandled].sort((a, b) => a - b);
  }

  /** Ids we have actually sent this process (not "ids some handler answers"). */
  sentIdSet(): Set<number> {
    return new Set(this.sentIds);
  }

  /**
   * Receive-table ids we have never sent.
   *
   * Keyed on what went on the wire rather than on handler registration: ids
   * like 39 and 12 are *sent* without ever having a handler, so a
   * registration-based list would libel them as gaps.
   */
  pushGaps(all: number[]): number[] {
    return all.filter((pid) => !this.sentIds.has(pid)).sort((a, b) => a - b);
  }

  /** The same ids split by why they could not be routed. */
  unroutedByReason(): Record<string, number[]> {
    const out: Record<string, number[]> = {};
    for (const [reason, ids] of this.unrouted) {
      out[reason] = [...ids].sort((a, b) => a - b);
    }
    return out;
  }

  recentErrors(): string[] {
    return [...this.errors];
  }
}
