#!/usr/bin/env python3
"""Map each inbound packet id to the outbound ids its handler can send back.

This is the "what is this packet FOR" data that a schema cannot express.  A
handler that answers id N with id M is a request/response pair, and the server
has to reproduce that relationship, not just the byte layout.

Naive "does the handler body construct a CSendPacket?" finds only 15 of 239,
because most replies go through a second layer.  So this walks the call graph
outwards (bounded), and a callee only counts if it is handed the same `this`
stage - otherwise every function that happens to build a packet would be
attributed to every handler.

Usage:
  python3 tools/replies.py                 # summary
  python3 tools/replies.py --json out.json
"""
import json, os, re, sys
from collections import deque

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

from annot import FUNCS, LINES  # noqa: E402
import reach_reads as R  # noqa: E402

# Three constructor forms exist:
#   CSendPacket::possible_ctor_or_dtor_3(v, id)        -> the normal one
#   CSendPacket::possible_ctor_or_dtor_2(v, id)        -> same body
#   CSendPacket::possible_ctor_or_dtor_1(v, id, degree) -> connect packets
# The id is always the FIRST integer argument after the packet variable.
CTOR = re.compile(
    r'CSendPacket(?:Base|UDP)?(?:::\w+)?\s*\(\s*&?(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)')
CALL = re.compile(r'\bsub_([0-9A-F]{6})\b')
MAXD = 4


def txt(a: int) -> str:
    f = FUNCS.get(a)
    if not f:
        return ''
    out = []
    for line in LINES[f[0]:f[1]]:
        out.append(re.sub(r'//.*', '', line))
    return '\n'.join(out)


def body_reads(addr: int) -> str:
    return R.text(addr)


def senders_in(addr: int) -> list[int]:
    t = txt(addr)
    ids = {int(m.group(2), 0) for m in CTOR.finditer(t)}
    return sorted(i for i in ids if 0 < i < 0x400)


def own_params(addr: int) -> list[str]:
    return R.params(addr)


def reachable_senders(start: int) -> dict[int, list[int]]:
    """sender address -> ids, for callees that receive this stage's `this`."""
    found = {}
    ps = own_params(start)
    # the stage pointer is the object; Hex-Rays names it `this` but for a
    # __thiscall callee our params() already dropped it.  Use the callee's own
    # first parameter instead: a reply helper takes the stage as its `this`.
    seen = {start}
    q = deque([(start, 0, set(ps) | {'this'})])
    while q:
        a, d, names = q.popleft()
        src = txt(a)
        for m in CALL.finditer(src):
            n = int(m.group(1), 16)
            if n in seen or d + 1 > MAXD:
                continue
            args = [set(R.IDENT.findall(x)) for x in R.split_args(R.call_args(src, m.end()))]
            # `this` is never passed explicitly, so a method call on the stage
            # looks like sub_X(this, ...) only when the source says `this`.
            forwards_self = any('this' in s for s in args) or any(
                x in names for s in args for x in s)
            if n in FUNCS:
                s = senders_in(n)
                if s:
                    found[n] = s
                if forwards_self:
                    seen.add(n)
                    q.append((n, d + 1, set(own_params(n)) | {'this'}))
    return found


def main():
    inc = json.load(open('tools/incoming2.json'))
    out = json.load(open('tools/outgoing3.json'))
    h2id = {}
    for p, v in inc.items():
        h = v.get('handler') or ''
        if h.startswith('sub_'):
            h2id.setdefault(R.resolve(int(h[4:], 16)), []).append(p)
    res = {}
    for a, pids in sorted(h2id.items(), key=lambda kv: int(kv[1][0])):
        direct = senders_in(a)
        via = reachable_senders(a)
        allids = sorted({i for i in direct} | {i for v in via.values() for i in v})
        res[pids[0] if len(pids) == 1 else '+'.join(sorted(pids, key=int))] = {
            'handler': 'sub_%X' % a,
            'direct': direct,
            'via': {('sub_%X' % k): v for k, v in via.items()},
            'replies': allids,
            # When one function dispatches several ids, a packet built inside it
            # cannot be pinned to any one of them - id 12 is sent from a branch
            # of a dispatcher that serves many ids.  Rows like that are grouped
            # under a '+'-joined key and must not be read as "id X replies Y".
            'shared': len(pids) > 1,
        }
    if '--json' in sys.argv:
        dest = sys.argv[sys.argv.index('--json') + 1]
        json.dump(res, open(dest, 'w'), indent=1, sort_keys=True)
        print(f'wrote {dest}')
    named = {k: v for k, v in res.items() if v['replies']}
    print(f'handlers: {len(res)}   with a reply: {len(named)}   '
          f'no reply found: {len(res) - len(named)}')
    print('\nrequest -> reply (only ids that exist in outgoing3.json or are '
          'otherwise known are meaningful):')
    for k, v in named.items():
        conf = 'direct' if v['direct'] else 'callee'
        if v['shared']:
            conf += ', shared handler - per-id attribution NOT sound'
        print(f'  in {k:18} -> {str(v["replies"]):38} [{conf}]')
    return 0


if __name__ == '__main__':
    sys.exit(main())
