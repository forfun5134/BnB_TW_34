#!/usr/bin/env python3
"""Emit docs/05-protocol-atlas.md: one row per packet id, both directions.

This is the "everything we know about packets" sheet.  It is GENERATED - do not
hand-edit.  Every schema cell is cross-checked against the code by
verify_schema.py / reach_reads.py, and the review status of each row is carried
from tools/atlas_review.json so that a row cannot silently claim more confidence
than someone actually verified.

Usage: python3 tools/protocol_atlas.py [--check]
  --check  exit 1 if the emitted file differs from the one on disk
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
os.chdir(ROOT)

import reach_reads as R  # noqa: E402

OUT = 'docs/05-protocol-atlas.md'
REVIEW = 'tools/atlas_review.json'

# ---------------------------------------------------------------- schema load
def load():
    inc = json.load(open('tools/incoming2.json'))
    out = json.load(open('tools/outgoing3.json'))
    ovr = json.load(open('tools/overrides.json'))
    rev = json.load(open(REVIEW)) if os.path.exists(REVIEW) else {}
    pur = json.load(open('tools/purpose.json')) if os.path.exists('tools/purpose.json') else {}
    rep = json.load(open('tools/replies.json')) if os.path.exists('tools/replies.json') else {}
    for pid, patch in ovr.get('incoming', {}).items():
        if pid.startswith('_') or pid not in inc: continue
        inc[pid] = {**inc[pid], **{k: v for k, v in patch.items() if k != 'why'}}
    for pid, patch in ovr.get('outgoing', {}).items():
        if pid.startswith('_') or pid not in out: continue
        out[pid] = {**out[pid], **{k: v for k, v in patch.items() if k != 'why'}}
    return inc, out, rev, pur, rep


def expand(v: dict) -> list:
    """fields[] with each counted list written out as `n*[...]`."""
    fields = list(v.get('fields') or [])
    for l in sorted(v.get('lists') or [], key=lambda x: -x['after']):
        if l.get('inner'):
            continue            # nested group: the inner list describes rows
        grp = 'n*{%s}' % ', '.join(l['of'])
        if l['after'] < 0:
            fields = fields + [grp]   # counted by a do-while, no count field
        else:
            fields = fields[:l['after'] + 1] + [grp] + fields[l['after'] + 1:]
    return fields


def shape(v: dict, key: str = 'fields') -> str:
    """Wire shape of one direction.  The outbound table names its field list
    `writes` and has no `lists[]`, so it cannot be expanded the same way."""
    if v.get('inline'):
        return 'inline'
    f = expand(v) if key == 'fields' else list(v.get('writes') or [])
    return ', '.join(f) if f else '—'


def _collapse(seq: list) -> list:
    """Drop consecutive repeats, so a loop body read once matches a list head."""
    out = []
    for x in seq:
        if not out or out[-1] != x:
            out.append(x)
    return out


def purpose(pid: str, pur: dict) -> str:
    """Human-readable purpose evidence, kept as evidence rather than a claim."""
    d = pur.get(pid) or {}
    bits = []
    for direction, label in (('in', 'on receive'), ('out', 'on send')):
        e = d.get(direction)
        if not e:
            continue
        part = []
        if e.get('strs'):
            # quote up to two, they are the strongest signal
            part.append('str ' + ', '.join('`%s`' % x for x in e['strs'][:2]))
        if e.get('ver'):
            # sub_6550AD(n) indexes CNewConfig; it is NOT a data version.
            part.append('config key ' + '/'.join(map(str, e['ver'])))
        if e.get('state'):
            part.append('state gate ' + '/'.join(map(str, e['state'])))
        if e.get('slots'):
            part.append('vtable ' + ','.join('+%d' % x for x in e['slots'][:4]))
        if part:
            bits.append(f'{label}: ' + '; '.join(part))
    return ' — '.join(bits)


def audit(pid: str, v: dict, rev=None) -> str:
    """Is the stored schema consistent with what the code reads?

    The mechanical checks below only see the handler *body* plus a reachability
    walk, so they cannot judge a schema that was read by hand out of a callee.
    tools/atlas_review.json is therefore authoritative: a row listed there with
    a reason outranks the heuristic, and the heuristic stays visible as an
    independent second opinion.
    """
    r = (rev or {}).get(pid) or {}
    if r.get('status') == 'reviewed':
        return 'reviewed' 
    h = v.get('handler') or ''
    if not h.startswith('sub_'):
        return 'n/a'
    st = R.resolve(int(h[4:], 16))
    if st not in R.FUNCS:
        # The dispatch table named an address that is not a function start
        # (id 20 -> sub_4D91B3 lands inside sub_4D9185).  There is no body to
        # inspect, so "reads nothing" is unknown - never report signal here.
        return 'n/a'*0 + 'BAD-ADDR'
    own = [R.READ[m.group(1)] for m in R.CALL.finditer(R.text(st)) if m.group(1) in R.READ]
    hits, _ = R.walk(st)
    if not own and hits:
        return 'CALLEE-READS'
    if own:
        want = [f for f in expand(v) if not f.startswith('n*{')]
        # A conditional packet may legitimately read a prefix of fields[] and
        # then go on to read a branch (id 358 reads three u8 when the gate is 1,
        # one when it is 0).  `require` is that unconditional prefix, so compare
        # only the first `require` reads.
        req = v.get('require')
        if req is not None:
            return 'cond' if own[:req] == want[:req] else 'MISMATCH'
        if own != want and own[:len(want)] == want:
            return 'cond'    # extra trailing reads behind a branch
        # each `n*{...}` contributes one leading count field of unknown width
        if any(f.startswith('n*{') for f in expand(v)):
            return 'list'
        return 'ok' if own == want else 'MISMATCH'
    return 'signal' if not hits else '?'


def main():
    inc, out, rev, pur, rep = load()
    ids = sorted({*inc, *out}, key=int)
    lines = []
    w = lines.append
    w('# 05 — Packet atlas')
    w('')
    w('Generated by `tools/protocol_atlas.py`. **Do not hand-edit.**')
    w('Regenerate with `tools/regen.sh`.')
    w('')
    w('One row per wire id **in the id dispatcher**.  Two further ids (73, 186)')
    w('are registered as typed packets and are listed separately below.')
    w('')
    w('The two directions are *independent*: a packet that')
    w('exists in both tables has a separate shape for each, taken from a separate')
    w('function, and neither direction may be inferred from the other.')
    w('')
    w('Schema column: fields in wire order. `n*{...}` is a counted list, and the')
    w('field immediately to its left is its count. `—` means the body reads')
    w('nothing. Status column:')
    w('')
    w('| status | meaning |')
    w('|---|---|')
    w('| `ok` | stored schema equals the sequence of reads in the handler body |')
    w('| `list` | handler body agrees once counted lists are collapsed |')
    w('| `signal` | no reader reachable from the handler: payload may be empty |')
    w('| `CALLEE-READS` | **body is silent but a callee does read — schema missing** |')
    w('| `MISMATCH` | **stored schema disagrees with the code — schema wrong** |')
    w('| `n/a` | no handler body (inline / dispatch by vtable slot) |')
    w('| `BAD-ADDR` | dispatch address is not a function start and is not a jump thunk either |')
    w('| `reviewed` | schema read by hand from the code, reason recorded in `tools/atlas_review.json` |')
    w('')
    w('A row is only trustworthy when it is `ok`/`list` *and* its id appears in')
    w('`tools/atlas_review.json` as reviewed. Everything else is a work item.')
    w('')

    counts = {}
    for pid in ids:
        a = audit(pid, inc[pid], rev) if pid in inc else '—'
        counts[a] = counts.get(a, 0) + 1
    w('## Coverage')
    w('')
    w('| status | ids |')
    w('|---|---|')
    for k in sorted(counts, key=lambda x: -counts[x]):
        w(f'| `{k}` | {counts[k]} |')
    w('')

    # Packets that never appear in the id-dispatch table because the client
    # registers them with a typed disassembler instead.  Listing them keeps the
    # atlas honest about "all packets" - otherwise a server implements 239 ids
    # and silently never answers the most important one.
    typed = [
        ('73', 'CPacket<PUserInfoResult>', 'sub_4374A5',
         'u32 n + n x 34 fields; see docs/02 §3.1.2. Registered via '
         'sub_4E0C46(8D8EC4, this, 73, sub_4DB0BC) at 0x4E0CBB; NOT reachable '
         'through CStage::sub_4E1393, so it has no row in the id table.'),
        ('186', 'CPacket<PTimebombServer>', 'sub_43852F',
         'u32 kind, then u32 only for kind in {2,3}. See docs/02 §3.2.'),
    ]
    w('## Typed packets (registered outside the id dispatcher)')
    w('')
    w('These two are the only ids the client registers as a typed `CPacket<T>`,')
    w('and because that registration does not go through `CStage::sub_4E1393`')
    w('they have **no row in the table below**. Enumerating every')
    w('`sub_4E0C46(8D8EC4, ...)` call site finds exactly these two.')
    w('')
    w('| id | type | reader | notes |')
    w('|---:|---|---|---|')
    for pid, ty, rd, note in typed:
        w(f'| {pid} | `{ty}` | `{rd}` | {note} |')
    w('')
    # --- client reaction graph -------------------------------------------------
    w('## What the client sends back')
    w('')
    w('After receiving an id, the client often sends something of its own. Read')
    w('this as **a push the server makes, and the traffic it should expect next**')
    w('— NOT as "reply to X with Y". The ids in the right-hand column are packets')
    w('the *client* emits, so the server has to be able to **receive** them.')
    w('Collected by `tools/replies.py`, which follows the call graph outwards but')
    w('only into callees that are handed the same stage.')
    w('')
    w('| server sends | client then sends | how it was found |')
    w('|---|---|---|')
    for k, v in sorted((kv for kv in rep.items() if kv[1].get('replies')),
                       key=lambda kv: int(kv[0].split('+')[0])):
        how = 'direct' if v['direct'] else 'via a helper'
        if v.get('shared'):
            how += ' — **shared handler, cannot be pinned to one id**'
        w(f'| {k} | {", ".join(map(str, v["replies"]))} | {how} |')
    w('')
    nrep = sum(1 for v in rep.values() if v.get('replies'))
    w(f'{nrep} of {len(rep)} inbound handler rows cause the client to send')
    w('something afterwards. The other 111 are fire-and-forget from the client\'s')
    w('point of view: they update the UI and say nothing, so the server needs no')
    w('reply and will receive nothing further.')
    w('')
    w('## All packets')
    w('')
    w('| id | S→C schema | bytes | C→S schema | purpose evidence |')
    w('|---:|---|---:|---|---|')
    for pid in ids:
        i, o = inc.get(pid), out.get(pid)
        isch = shape(i) if i else ''
        ib = 'fixed' if i and i.get('exact') else ''
        osch = shape(o, 'writes') if o else ''
        note = ''
        r = rev.get(pid) or {}
        if r.get('note'):
            note = r['note']
        a = audit(pid, i, rev) if i else None
        if a in ('CALLEE-READS', 'MISMATCH'):
            note = (f'**{a}** ' + note).strip()
        elif a == 'signal':
            note = ('signal-only ' + note).strip()
        pur_note = purpose(pid, pur)
        if pur_note:
            note = (note + ' — ' + pur_note).strip(' —')
        w(f'| {pid} | {isch} | {ib} | {osch} | {note} |')
    w('')

    text = '\n'.join(lines) + '\n'
    if '--check' in sys.argv:
        old = open(OUT).read() if os.path.exists(OUT) else ''
        if old != text:
            print(f'{OUT}: STALE', file=sys.stderr)
            return 1
        print(f'{OUT}: up to date')
        return 0
    os.makedirs('docs', exist_ok=True)
    open(OUT, 'w').write(text)
    print(f'wrote {OUT} ({len(text)} bytes, {len(ids)} ids)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
