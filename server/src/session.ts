import type { Socket } from 'bun';
import { PacketSocket } from './net/packetSocket.ts';
import { DEGREE } from './protocol/wire.ts';
import { config } from './config.ts';
import { decodePayload, formatFields, type DecodedField } from './protocol/decode.ts';
import { OUTGOING, INCOMING } from './protocol/opcodes.ts';
import { dispatch, type PacketContext } from './handlers/index.ts';
import type { Store } from './db/store.ts';
import type { Observers } from './obs/log.ts';
import { fieldsForObservation } from './obs/packetFields.ts';

export type SessionState = 'connected' | 'authed' | 'lobby' | 'room';

export interface Character {
  id: number;
  name: string;
  level: number;
}

let nextSessionId = 1;

/**
 * One client connection: owns the crypto state, the decoded packet stream and
 * the (currently tiny) game state.
 */
export class Session implements PacketContext {
  readonly id = nextSessionId++;
  readonly remote: string;
  readonly socket: PacketSocket;

  state: SessionState = 'connected';
  accountId: number | null = null;
  accountName = '';
  sessionRowId: number | null = null;
  character: Character | null = null;
  roomId: number | null = null;

  /** Pending outbound packets are written straight through; this is the hook
   *  the lobby/room code will use once those flows exist. */
  constructor(
    socket: Socket<unknown>,
    readonly store: Store,
    readonly obs: Observers,
    remote: string,
  ) {
    this.remote = remote;
    this.socket = new PacketSocket(
      socket,
      config.degree ?? DEGREE.CRC8,
      (pkt) => this.onPacket(pkt.pid, pkt.payload),
      (err) => this.onError(err),
      config.strictHeader,
    );
  }

  /** Client ids seen this session that had no registered handler. */
  private readonly unhandled = new Set<number>();

  private onPacket(pid: number, payload: Uint8Array): void {
    const decoded = decodePayload(pid, payload);
    const known = OUTGOING[pid] !== undefined;
    const observedFields = fieldsForObservation(pid, decoded.fields);

    if (config.tracePackets) {
      this.obs.trace(
        `#${this.id} <- id=${pid}${known ? '' : ' (unlisted)'} ` +
          `len=${payload.length} ${formatFields(observedFields)} ` +
          `[schema ${decoded.quality}${decoded.leftover ? ` +${decoded.leftover}B` : ''}]`,
      );
    }
    this.obs.record({
      direction: 'in',
      session: this.id,
      pid,
      len: payload.length,
      fields: observedFields.map(serialiseField),
      complete: decoded.complete,
      quality: decoded.quality,
      shape: decoded.shape,
      state: this.state,
    });

    try {
      dispatch(pid, decoded.fields, this);
    } catch (err) {
      this.obs.error(`#${this.id} handler for id ${pid} failed: ${(err as Error).message}`);
    }
  }

  private onError(err: Error): void {
    this.obs.warn(`#${this.id} protocol error: ${err.message}`);
    this.obs.record({ direction: 'error', session: this.id, message: err.message, state: this.state });
    this.close();
  }

  unknown(pid: number): void {
    // A client id we cannot route is worth surfacing, not just tracing: it
    // means either a missing handler or (more likely) an id we mis-recovered.
    // Logged once per id per session so a chatty client cannot flood the log.
    if (this.unhandled.has(pid)) return;
    this.unhandled.add(pid);

    // An id may be valid in BOTH directions. Only a receive-only table entry
    // is a direction warning; a known client sender without a handler is a
    // missing implementation, not evidence that the client reversed direction.
    const reversed = INCOMING[pid] !== undefined && OUTGOING[pid] === undefined;
    // Client receive-stage metadata does not establish server handler state;
    // do not use it to excuse a missing client->server implementation.
    const why = reversed
      ? 'has only a recovered server->client site (no client sender recovered)'
      : 'has no handler (ignored)';
    this.obs.warn(`#${this.id} client id ${pid} ${why}`);
    this.obs.record({
      direction: 'system',
      session: this.id,
      pid,
      message: reversed ? 'client sent a server->client id' : 'unhandled client id',
      reason: reversed ? 'server-client-id' : 'no-handler',
      state: this.state,
    });
  }

  /** Send a server -> client packet.  `payload` is everything after the u16 id. */
  send(pid: number, payload: Uint8Array = new Uint8Array(0)): void {
    if (this.socket.isClosed) return;
    this.socket.send(pid, payload);
    this.obs.record({ direction: 'out', session: this.id, pid, len: payload.length, state: this.state });
  }

  close(): void {
    // Detach first: close may be called again by the transport callback, and a
    // failed DB update must not cause repeated cleanup or keep the socket open.
    const rowId = this.sessionRowId;
    this.sessionRowId = null;
    try {
      if (rowId !== null) this.store.closeSession(rowId);
    } catch (err) {
      // Do not include account/credential fields in cleanup diagnostics.
      this.obs.error(`#${this.id} failed to close persistent session ${rowId}: ${(err as Error).message}`);
    } finally {
      this.socket.close();
    }
  }

  get stats() {
    return this.socket.stats;
  }
}

function serialiseField(f: DecodedField) {
  if (f.value instanceof Uint8Array) return `${f.type}:${Buffer.from(f.value).toString('hex')}`;
  return `${f.type}:${f.value}`;
}
