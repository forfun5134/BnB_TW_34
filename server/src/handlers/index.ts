import type { DecodedField } from '../protocol/decode.ts';
import type { Session } from '../session.ts';

/**
 * Handler context handed to every packet handler.  Handlers mutate the session
 * and (usually) answer with `send()`.
 */
export interface PacketContext {
  send(pid: number, payload?: Uint8Array): void;
  close(): void;
}

export type Handler = (fields: DecodedField[], ctx: Session) => void;

export const registry = new Map<number, Handler>();

/** Register a client -> server handler.  Later registrations win. */
export function on(pid: number, handler: Handler): void {
  registry.set(pid, handler);
}

export function dispatch(pid: number, fields: DecodedField[], ctx: Session): void {
  const h = registry.get(pid);
  if (h) {
    h(fields, ctx);
    return;
  }
  ctx.unknown(pid);
}

/** Field readers with bounds guards so a short payload never throws. */
export function num(fields: DecodedField[], i: number, dflt = 0): number {
  const f = fields[i];
  return f && typeof f.value === 'number' ? f.value : dflt;
}

export function str(fields: DecodedField[], i: number, dflt = ''): string {
  const f = fields[i];
  return f && typeof f.value === 'string' ? f.value : dflt;
}


/**
 * Server -> client ids we know how to send, in the sense that some handler
 * registration answers them.  `INCOMING` has 209 more ids with a recovered
 * reader but no send path: those are the places a real client can sit waiting
 * for a push that never arrives, so the list is worth being able to ask for
 * rather than guessing at.
 */
export function sendableIds(): number[] {
  return [...registry.keys()].sort((a, b) => a - b);
}
