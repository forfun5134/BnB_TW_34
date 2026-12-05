import { expect, test } from 'bun:test';
import { fieldsForObservation } from '../src/obs/packetFields.ts';
import { formatFields, type DecodedField } from '../src/protocol/decode.ts';

test('all login variants redact values without mutating handler inputs', () => {
  const cases: DecodedField[][] = [
    [],
    [{ type: 'str16', value: 'account' }],
    [{ type: 'str16', value: 'account' }, { type: 'str16', value: 'credential-sentinel' }],
    [{ type: 'u8', value: 17 }, { type: 'str16', value: 'account' },
      { type: 'str16', value: 'credential-sentinel' },
      { type: 'bytes', value: new Uint8Array([1, 2, 3]) }],
  ];
  for (const fields of cases) {
    const before = structuredClone(fields);
    const observed = fieldsForObservation(4, fields);
    expect(observed.map((f) => f.type)).toEqual(fields.map((f) => f.type));
    expect(observed.every((f) => f.value === '[REDACTED]')).toBe(true);
    expect(formatFields(observed)).not.toContain('credential-sentinel');
    expect(JSON.stringify(observed)).not.toContain('account');
    expect(fields).toEqual(before);
  }
});

test('non-login packet observation remains unchanged', () => {
  const fields: DecodedField[] = [{ type: 'u8', value: 1 }, { type: 'str16', value: 'chat' }];
  expect(fieldsForObservation(20, fields)).toBe(fields);
  // Scope is explicit: not a general scrubber of arbitrary application text.
  expect(formatFields(fieldsForObservation(20, fields))).toContain('chat');
});
