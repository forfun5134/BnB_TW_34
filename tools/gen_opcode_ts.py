#!/usr/bin/env python3
"""Regenerate server/src/protocol/opcodes.ts from the analysis dumps."""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = json.load(open(os.path.join(ROOT, 'tools/outgoing3.json')))
inc = json.load(open(os.path.join(ROOT, 'tools/incoming2.json')))
# Hand-verified corrections (tools/overrides.json) win over the raw extraction.
ovr = json.load(open(os.path.join(ROOT, 'tools/overrides.json')))
for pid, patch in ovr.get('outgoing', {}).items():
    if pid.startswith('_'):
        continue
    if pid not in out:
        raise SystemExit(f'overrides.json: outgoing id {pid} is not in outgoing3.json')
    out[pid] = {**out[pid], **{k: v for k, v in patch.items() if k != 'why'}}
for pid, patch in ovr.get('incoming', {}).items():
    if pid.startswith('_'):
        continue
    if pid not in inc:
        raise SystemExit(f'overrides.json: incoming id {pid} is not in incoming2.json')
    inc[pid] = {**inc[pid], **{k: v for k, v in patch.items() if k != 'why'}}

HEADER = '''/**
 * Generated from tools/outgoing3.json and tools/incoming2.json — do not edit by hand.
 * Regenerate with: python3 tools/gen_opcode_ts.py
 */

export type FieldType = 'u8' | 'u16' | 'u32' | 'str16' | 'bytes' | 'stream';

/** Client -> server payload layout, in write order (see docs/02 §1.2). */
export const OUTGOING: Record<number, { at: string; writes: FieldType[] }> = {
'''

lines = [HEADER]
for k in sorted(out, key=int):
    v = out[k]
    writes = '[' + ', '.join(f"'{t}'" for t in v['writes']) + ']'
    note = ovr.get('outgoing', {}).get(k, {}).get('why')
    if note:
        lines.append(f'  // {note}\n')
    lines.append(f"  {k}: {{ at: '{v['at']}', writes: {writes} }},\n")
lines.append('};\n\n')
lines.append('/** Server -> client ids and the handler that consumes them (docs/02 §4-A). */\n')
lines.append(
    'export const INCOMING: Record<\n'
    '  number,\n'
    '  { handler: string; stage: string; fields: FieldType[]; strs: string[];\n'
    '    exact: boolean; require?: number;\n'
    '    /** count-driven list: after field `after`, repeat `of` `count` times */\n'
    '    lists?: { after: number; of: FieldType[] }[] }\n'
    '> = {\n')
for k in sorted(inc, key=int):
    v = inc[k]
    fields = '[' + ', '.join(f"'{t}'" for t in v['fields']) + ']'
    strs = json.dumps(v['strs'], ensure_ascii=False)
    # `require` marks a conditional-read packet: the first N fields are always
    # present, the rest only on some status codes (id 45: str16 x3 iff status 2).
    req = v.get('require')
    req_s = f", require: {req}" if req is not None else ''
    lst = v.get('lists')
    lst_s = ''
    if lst:
        parts = [f"{{ after: {l['after']}, of: ["
                 + ', '.join(f"'{t}'" for t in l['of']) + '] }' for l in lst]
        lst_s = ', lists: [' + ', '.join(parts) + ']'
    lines.append(
        f"  {k}: {{ handler: '{v['handler']}', stage: '{v['stage']}', "
        f"fields: {fields}, strs: {strs}, exact: {str(v['exact']).lower()}{req_s}{lst_s} }},\n")
lines.append('};\n')

path = os.path.join(ROOT, 'server/src/protocol/opcodes.ts')
open(path, 'w').write(''.join(lines))
print(f'wrote {path}: {len(out)} outgoing, {len(inc)} incoming')
