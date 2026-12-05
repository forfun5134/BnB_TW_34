import { Reader } from '../protocol/table.ts';
import { OUTGOING, type FieldType } from '../protocol/opcodes.ts';
import { OUTGOING_SHAPES, OUTGOING_TAGS } from '../protocol/shapes.ts';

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
  | 'no-schema'
  /**
   * The id has several observed payload shapes (different construction sites),
   * and the payload matched one of them completely.  `shape` says which.
   */
  | 'variant';

export type DecodeResult = {
  fields: DecodedField[];
  complete: boolean;
  quality: DecodeQuality;
  /** bytes the schema did not consume (meaningful for 'trailing') */
  leftover: number;
  /** for quality 'variant', the shape that matched (index into OUTGOING_SHAPES) */
  shape?: number;
};

/**
 * Decode an id that has more than one observed shape.
 *
 * 23 ids are built at several call sites that do not agree (tools/outgoing3.py
 * records them; docs/02 §4-B1).  Trusting the single `writes[]` for those ids
 * silently mis-parses every packet built by another site, so try each shape and
 * take the first that consumes the payload exactly.
 *
 * Preference order is `exact` before `trailing`: a short payload will often fit
 * as a "prefix + leftovers", but only one shape explains the whole thing.
 */
function decodeVariant(pid: number, payload: Uint8Array, masked: boolean): DecodeResult {
  const shapes = OUTGOING_SHAPES[pid];
  // An exact fit is the only thing that proves which shape this was: the
  // alternatives have different lengths, so at most one can consume the whole
  // payload.  'variant' means "matched a shape completely", nothing weaker.
  for (let i = 0; i < shapes.length; i++) {
    const r = decodeWithSchema(shapes[i] as FieldType[], payload, masked);
    if (r.quality === 'exact') return { ...r, quality: 'variant', shape: i };
  }
  // Nothing matched.  Report the closest attempt but keep its real quality -
  // relabelling a 'ran-out' or 'trailing' result as 'variant' would tell a
  // capture reader the payload was understood when it was not.
  let best: (DecodeResult & { shape: number }) | undefined;
  for (let i = 0; i < shapes.length; i++) {
    const r = decodeWithSchema(shapes[i] as FieldType[], payload, masked);
    const cand = { ...r, shape: i };
    if (!best) { best = cand; continue; }
    const rank = (d: DecodeResult) => (d.quality === 'trailing' ? 0 : 1);
    if (rank(cand) < rank(best) ||
        (rank(cand) === rank(best) && cand.leftover < best.leftover) ||
        (rank(cand) === rank(best) && cand.leftover === best.leftover &&
         cand.fields.length > best.fields.length)) {
      best = cand;
    }
  }
  return best as DecodeResult;
}

/**
 * Decode an id whose first field is a literal tag selecting the shape.
 *
 * This is not a heuristic: every construction site of these ids writes a
 * distinct integer literal as its first field, so the packet itself says which
 * shape follows.  We read the tag, look up the shape, and decode the rest with
 * that exact schema.  If the tag is unknown the payload is not one of ours and
 * we fall back to trying the alternatives, reporting whatever really happened.
 */
function decodeTagged(pid: number, payload: Uint8Array, masked: boolean): DecodeResult {
  const table = OUTGOING_TAGS[pid];
  const tags = Object.keys(table).map(Number);
  // All shapes of a tagged id start with the same field type, so the width is
  // that of the first field of any shape.
  const first = table[tags[0]]?.[0];
  const width = first === 'u16' ? 2 : first === 'u32' ? 4 : 1;
  if (payload.length >= width) {
    const r = new Reader(payload, masked);
    let tag: number;
    try {
      tag = width === 2 ? r.u16() : width === 4 ? r.u32() : r.u8();
    } catch {
      return decodeVariant(pid, payload, masked);
    }
    const shape = table[tag];
    if (shape !== undefined) {
      const d = decodeWithSchema(shape as FieldType[], payload, masked);
      // The tag told us the shape, so 'exact' is the only acceptable end; a
      // mismatch means the tag truth is wrong, which is worth surfacing rather
      // than hiding behind a successful-looking decode.
      const idx = (OUTGOING_SHAPES[pid] ?? []).findIndex(
        (s) => s.join(',') === (shape as readonly string[]).join(','));
      return { ...d, shape: idx >= 0 ? idx : undefined };
    }
  }
  return decodeVariant(pid, payload, masked);
}

export function decodePayload(pid: number, payload: Uint8Array, masked = true): DecodeResult {
  const entry = OUTGOING[pid];
  if (OUTGOING_TAGS[pid] !== undefined) {
    return decodeTagged(pid, payload, masked);
  }
  if (entry !== undefined && OUTGOING_SHAPES[pid] !== undefined) {
    return decodeVariant(pid, payload, masked);
  }
  return decodeWithSchema(entry?.writes, payload, masked);
}

function decodeWithSchema(
  schema: readonly FieldType[] | undefined,
  payload: Uint8Array,
  masked: boolean,
): DecodeResult {
  // `undefined` means no sender was ever recovered for this id - genuinely
  // unknown.  `[]` means the sender was found and it writes nothing, which is
  // a complete zero-byte payload, not a missing schema.  Eight ids are sent
  // with an empty payload, so the distinction matters when decoding a capture.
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
