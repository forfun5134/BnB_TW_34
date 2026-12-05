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
    patch = {k: v for k, v in patch.items() if k != 'why'}
    if pid not in inc:
        # An override may ADD an id the extractor never reached.  That is only
        # legitimate when the override brings its whole row (handler + fields);
        # a partial patch would produce a half-invented entry.
        if 'handler' not in patch:
            raise SystemExit(f'overrides.json: incoming id {pid} is not in '
                             f'incoming2.json and the override has no handler')
        inc[pid] = {'stage': None, 'dispatcher': None, 'strs': [], 'exact': False}
    inc[pid].update(patch)

HEADER = '''/**
 * Generated from tools/outgoing3.json and tools/incoming2.json — do not edit by hand.
 * Regenerate with: python3 tools/gen_opcode_ts.py
 */

export type FieldType = 'u8' | 'u16' | 'u32' | 'str16' | 'bytes' | 'stream';

/**
 * The two directions are easy to confuse - both tables are keyed by packet id
 * and both list fields in wire order - so the types spell out which one is
 * which.  `decodePayload()` consumes CLIENT_TO_SERVER only; reading a
 * SERVER_TO_CLIENT schema with it yields 'no-schema' at runtime, which has
 * caused two wrong turns already.
 */
/** What the CLIENT writes: decoded by decodePayload(). */
export type ClientToServer = { at: string; writes: FieldType[] };
/** What the SERVER writes: built by the helpers in outgoing.ts. */
export type ServerToClient = {
  handler: string; stage: string; fields: FieldType[]; strs: string[];
  exact: boolean; require?: number;
  /**
   * Count-driven list: after field `after`, repeat `of` `count` times.
   * `slots` overrides the repetition count with a fixed number, and
   * `optional` means each repetition starts with a presence byte and the
   * rest of `then` only follows when it is non-zero (sub_5D0728, id 359).
   */
  lists?: { after: number; of: FieldType[];
            /** Analysis metadata only: count field index, when not `after`. */
            count_from?: number;
            /** Analysis metadata only: client clamps the repetition count. */
            max_count?: number;
            /** Analysis metadata only: fixed wire bytes per list entry. */
            entry_bytes?: number;
            /** fixed repetition count; 'count' = as many as the payload holds */
            slots?: number | 'count';
            /** each repetition starts with a presence byte */
            optional?: boolean; then?: FieldType[];
            /** repetition sits inside another repetition */
            inner?: boolean }[];
};

/** Client -> server payload layout, in write order (see docs/02 §1.2). */
/**
 * CLIENT -> SERVER.  Despite the name, `OUTGOING` means "sent by the client":
 * these are the payloads `decodePayload()` understands.
 */
export const OUTGOING: Record<number, ClientToServer> = {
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
    '/** SERVER -> CLIENT: what we send, and the handler that will read it. */\n'
    'export const INCOMING: Record<number, ServerToClient> = {\n')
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
        def one(l):
            extra = ''
            if l.get('slots') is not None:
                v = l['slots']
                extra += f", slots: {v}" if isinstance(v, int) else f", slots: '{v}'"
            if l.get('optional'):
                extra += ", optional: true"
            if l.get('then'):
                extra += ', then: [' + ', '.join(f"'{t}'" for t in l['then']) + ']'
            for key in ('count_from', 'max_count', 'entry_bytes'):
                if key in l:
                    extra += f', {key}: {l[key]}'
            if l.get('inner'):
                extra += ', inner: true'
            return (f"{{ after: {l['after']}, of: ["
                    + ', '.join(f"'{t}'" for t in l['of']) + ']' + extra + ' }')
        parts = [one(l) for l in lst]
        lst_s = ', lists: [' + ', '.join(parts) + ']'
    lines.append(
        f"  {k}: {{ handler: '{v['handler']}', stage: '{v['stage']}', "
        f"fields: {fields}, strs: {strs}, exact: {str(v['exact']).lower()}{req_s}{lst_s} }},\n")
lines.append('};\n\n')
lines.append('''/**
 * Which table an id belongs to, for assertions and for anyone who reached for
 * the wrong one.  An id may legitimately be in both (the client sends it and
 * the server answers with the same id).
 */
export function directionOf(pid: number): 'client->server' | 'server->client' | 'both' | 'unknown' {
  const up = OUTGOING[pid] !== undefined;
  const down = INCOMING[pid] !== undefined;
  if (up && down) return 'both';
  if (up) return 'client->server';
  if (down) return 'server->client';
  return 'unknown';
}
''')

path = os.path.join(ROOT, 'server/src/protocol/opcodes.ts')
open(path, 'w').write(''.join(lines))
print(f'wrote {path}: {len(out)} outgoing, {len(inc)} incoming')
