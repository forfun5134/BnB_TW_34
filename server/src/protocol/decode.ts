import { Reader } from '../protocol/table.ts';
import { OUTGOING, type FieldType } from '../protocol/opcodes.ts';

export type FieldValue = number | string | Uint8Array;

export interface DecodedField {
  type: FieldType;
  value: FieldValue;
}

/**
 * Decode a client -> server payload using the field order in OUTGOING.
 *
 * This is a best-effort schema: the analysis in docs/02 §4-B gives the write
 * order of each sender, and most packets follow it exactly.  When the reader
 * runs out of bytes (or the schema is wrong for the installed client version)
 * we keep whatever fields already decoded and report the rest as unknown, which
 * is enough for logging and for the handlers that only look at leading fields.
 */
export function decodePayload(pid: number, payload: Uint8Array, masked = true): {
  fields: DecodedField[];
  complete: boolean;
} {
  const schema = OUTGOING[pid]?.writes ?? [];
  const r = new Reader(payload, masked);
  const fields: DecodedField[] = [];
  let complete = true;

  for (const type of schema) {
    try {
      switch (type) {
        case 'u8':
          fields.push({ type, value: r.u8() });
          break;
        case 'u16':
          fields.push({ type, value: r.u16() });
          break;
        case 'u32':
          fields.push({ type, value: r.u32() });
          break;
        case 'str16':
          fields.push({ type, value: r.str() });
          break;
        case 'stream': {
          fields.push({ type, value: r.bytes(r.remaining) });
          break;
        }
        case 'bytes': {
          // variable-length blobs: consume what is left
          fields.push({ type, value: r.bytes(r.remaining) });
          break;
        }
      }
    } catch {
      complete = false;
      break;
    }
  }
  return { fields, complete };
}

/** Render a decoded payload for the trace log. */
export function formatFields(fields: DecodedField[]): string {
  return fields
    .map((f) => {
      if (typeof f.value === 'number') return `${f.type}=${f.value}`;
      if (typeof f.value === 'string') return `${f.type}="${f.value}"`;
      return `${f.type}[${f.value.length}]=${Buffer.from(f.value).toString('hex')}`;
    })
    .join(' ');
}
