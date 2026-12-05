#!/usr/bin/env python3
"""Write tools/overrides.json back into the extraction tables.

Why this is needed
------------------
`overrides.json` was only merged into server/src/protocol/opcodes.ts.  That is
enough for the server, but it left two other readers looking at the raw
extraction:

  * tools/cond_audit.py reads tools/incoming2.json directly
  * tools/verify_schema.py reads it through protocol_atlas.load()

So a correction made by hand was invisible to both auditors, and they kept
reporting the OLD value (ids 24/25 were still attributed to sub_4DD3B1 in the
baseline long after the handler was known to be sub_4CB8F4).  Two tools
disagreeing about the same table is exactly what this project keeps trying to
avoid.

Writing the correction into incoming2.json/outgoing3.json also feeds it back
through incoming2.py's carry-forward, so the wrong value stops being resurrected
on the next run: the carried list is meant to be a work queue, and this empties
items from it.

Usage: python3 tools/apply_overrides.py [--check]
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
os.chdir(ROOT)


def apply(path, key, dry=False):
    all_ovr = json.load(open('tools/overrides.json'))
    ovr = all_ovr.get(key, {})
    removed = (all_ovr.get('_removed') or {}).get(key, {})
    table = json.load(open(path))
    changed = []
    for pid in removed:
        if str(pid) in table:
            if not dry:
                del table[str(pid)]
            changed.append(str(pid))
    # `_removed` wins over an override: a row can be re-created by a later
    # extraction, and if the id is listed as removed there is nothing to merge
    # into.  (Deleting the override alone was the bug that left 349 and, later,
    # 67/68/70/71 behind.)
    for pid in removed:
        ovr.pop(pid, None)
    for pid, patch in ovr.items():
        if pid.startswith('_'):
            continue
        body = {k: v for k, v in patch.items() if k != 'why'}
        if pid not in table:
            if key == 'incoming' and 'handler' in body:
                table[pid] = {'stage': None, 'dispatcher': None, 'strs': [], 'exact': False}
            else:
                continue
        if dry:
            if any(table[pid].get(k) != v for k, v in body.items()):
                changed.append(pid)
            continue
        before = {k: table[pid].get(k) for k in body}
        table[pid].update(body)
        # a hand-verified row is no longer a carried guess
        if patch.get('exact'):
            table[pid].pop('carried', None)
        if before != {k: table[pid].get(k) for k in body}:
            changed.append(pid)
    return table, changed


def dump(path, table):
    with open(path, 'w') as f:
        json.dump(table, f, indent=1, ensure_ascii=False, sort_keys=True)


def main():
    dry = '--check' in sys.argv
    inc, ci = apply('tools/incoming2.json', 'incoming', dry)
    out, co = apply('tools/outgoing3.json', 'outgoing', dry)
    if dry:
        # --check must not print "already applied" when it is not.
        if ci or co:
            print(f'overrides NOT applied: incoming {ci}, outgoing {co}')
            return 1
        print('overrides already applied')
        return 0
    dump('tools/incoming2.json', inc)
    dump('tools/outgoing3.json', out)
    print(f'applied overrides: {len(ci)} incoming, {len(co)} outgoing row(s) changed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
