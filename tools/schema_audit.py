#!/usr/bin/env python3
"""Cross-check the recovered schemas against the handlers, not against each other.

`tools/incoming2.json` is produced by one extractor and `tools/protocol_atlas.py`
renders it; a bug in the extractor therefore shows up as "self-consistent" in
both.  This tool re-reads the C and asks three questions the extractor cannot
answer about itself:

1. CONDITIONAL READS - is a read done inside an `if` whose condition is a config
   key (`sub_6550AD(n)`) or a nation bitmask (`sub_655101(n)` / `sub_655057(n)`)?
   If so the flat schema claims fields that a TW client may never send, or claims
   fewer than a KR client would.  (`id 73` is the known instance: field #9 only
   exists when nation bit 4 is set.)

2. MULTI-VARIABLE READS - do reader calls use more than one variable name?
   This is a textual warning, NOT pointer/alias analysis. Inspect assignments
   to establish whether the arguments really refer to the same packet.

The report does not compare field counts or prove gate dominance. `reads` is
only the frequency for the most common argument name; `reads_after` counts all
textual reader calls after the first gate, including other variable names and
mutually exclusive paths. Consequently reads_after can exceed reads. Loops,
callee reads and alias-only handlers need separate source review.

Usage: schema_audit.py [--json PATH] [--strict]
Exit code 1 with --strict when a category has entries, so the test suite can gate
on it; without --strict it only reports.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402

READERS = ('7228C0', '722920', '722990', '7229F0', '722A50',
           '7231A0', '723680', '7236A0', '722A70')
READ = r'sub_(?:' + '|'.join(READERS) + r')\s*\(\s*(\w+)'
GATE = r'(?:sub_655101|sub_655057|sub_6550AD)\s*\(\s*(\d+)\s*\)'


def body_of(handler):
    if not handler or not handler.startswith('sub_'):
        return None
    a = int(handler[4:], 16)
    if a not in FUNCS:
        return None
    s, e = FUNCS[a][0], FUNCS[a][1]
    return re.sub(r'//.*', '', '\n'.join(LINES[s - 1:e]))


def packet_var(body):
    args = [m.group(1) for m in re.finditer(READ, body)]
    if not args:
        return None, 0
    # Break equal-frequency ties lexically, not by randomized set order.
    var = max(sorted(set(args)), key=args.count)
    return var, args.count(var)


def gated_reads(body):
    """Ids whose reads happen after a config/nation gate has already been hit."""
    out = []
    for m in re.finditer(GATE, body):
        after = body[m.end():]
        n = len(re.findall(READ, after))
        if n:
            out.append({'gate': m.group(0), 'key': int(m.group(1)), 'reads_after': n})
            break
    return out


def audit():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, 'tools/incoming2.json'), encoding='utf-8') as fh:
        inc = json.load(fh)

    cond, alias = [], []
    for pid, v in inc.items():
        if not v:
            continue
        h = v.get('handler')
        body = body_of(h)
        if body is None:
            continue
        nfields = len(v.get('fields') or [])
        var, total = packet_var(body)
        if var is None:
            continue

        g = gated_reads(body)
        if g:
            cond.append({'id': int(pid), 'handler': h, **g[0],
                         'fields': nfields, 'reads': total})

        # Reads through another name; identity is not established by frequency.
        others = [m.group(1) for m in re.finditer(READ, body) if m.group(1) != var]
        if others:
            alias.append({'id': int(pid), 'handler': h, 'packet': var,
                          'also_read_via': sorted(set(others))})

    return {'conditional_reads': cond, 'aliased_reads': alias}


def main(argv):
    data = audit()
    path = None
    strict = '--strict' in argv
    for i, a in enumerate(argv):
        if a == '--json' and i + 1 < len(argv):
            path = argv[i + 1]

    c = sorted(data['conditional_reads'], key=lambda x: x['id'])
    print(f'conditional reads (config key / nation bitmask): {len(c)}')
    for e in c:
        print(f"  id {e['id']:3d} {e['handler']:11s} {e['gate']:20s} "
              f"fields={e['fields']:2d} reads={e['reads']:2d} gated={e['reads_after']:2d}")
    a = sorted(data['aliased_reads'], key=lambda x: x['id'])
    print(f'\naliased reads (packet copied to a local): {len(a)}')
    for e in a:
        print(f"  id {e['id']:3d} {e['handler']:11s} pkt={e['packet']} "
              f"also={','.join(e['also_read_via'])}")

    if path:
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=1, ensure_ascii=False)
        print(f'\nwrote {path}')
    if strict and (c or a):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
