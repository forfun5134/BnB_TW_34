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
/** How far the payload got relative to the schema. */
export type DecodeQuality =
  /** every schema field consumed and the payload ended exactly there */
  | 'exact'
  /** every schema field consumed, but there are bytes left over */
  | 'trailing'
  /** the payload ran out part-way through the schema */
  | 'ran-out'
  /** no sender has been recovered for this id */
  | 'no-schema';

export function decodePayload(pid: number, payload: Uint8Array, masked = true): {
  fields: DecodedField[];
  complete: boolean;
  quality: DecodeQuality;
  /** bytes the schema did not consume (meaningful for 'trailing') */
  leftover: number;
} {
  // `undefined` means no sender was ever recovered for this id - genuinely
  // unknown.  `[]` means the sender was found and it writes nothing, which is
  // a complete zero-byte payload, not a missing schema.  Eight ids are sent
  // with an empty payload, so the distinction matters when decoding a capture.
  const entry = OUTGOING[pid];
  const schema = entry?.writes;
  const r = new Reader(payload, masked);
  const fields: DecodedField[] = [];
  let complete = true;

  for (const type of schema ?? []) {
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
          // Variable-length blob.  Every `sub_720B20` (fixed bytes) send in the
          // client is preceded by the length it was given, so when the previous
          // field was a u32 that fits, that u32 *is* the length
          // (sub_65879D: u32 NumberOfBytesRead then that many bytes).  Only
          // fall back to "everything that is left" when there is no such hint.
          const hint = fields[fields.length - 1];
          const n = hint && hint.type === 'u32' && typeof hint.value === 'number' &&
            hint.value <= r.remaining ? hint.value : r.remaining;
          fields.push({ type, value: r.bytes(n) });
          break;
        }
      }
    } catch {
      complete = false;
      break;
    }
  }
  const leftover = r.remaining;
  let quality: DecodeQuality;
  if (schema === undefined) quality = 'no-schema';
  else if (!complete) quality = 'ran-out';
  else if (leftover > 0) quality = 'trailing';
  else quality = 'exact';
  return { fields, complete, quality, leftover };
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
