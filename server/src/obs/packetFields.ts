import type { DecodedField } from '../protocol/decode.ts';

/**
 * A separate observation-only view. Login shapes vary, so redact every value
 * for client id 4, including partially decoded and binary fields, rather than
 * guessing a password index. Never pass this view to business handlers.
 *
 * This does not sanitize arbitrary free-text messages or other packet ids.
 */
export function fieldsForObservation(pid: number, fields: DecodedField[]): DecodedField[] {
  if (pid !== 4) return fields;
  return fields.map((field) => ({ type: field.type, value: '[REDACTED]' }));
}
