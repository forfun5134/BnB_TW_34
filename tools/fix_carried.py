#!/usr/bin/env python3
"""Repair `carried` rows in tools/incoming2.json that the C actually resolves.

`incoming2.py` keeps the previous value for any id its constraint solver cannot
place.  That is a reasonable default, but the stored value is never checked
again - and at least one was simply wrong (id 23 was recorded as `sub_4DD3B1`
for four years of runs, when the dispatch chain `v3-17-3-2 == 0` puts it at
`sub_4C81EB` alongside id 22).

This script uses the independent parser in dispatch_audit.py to decide:

  * derived exactly one handler for the id  -> replace the row, mark exact
  * derived several, one of which is stored -> keep it, drop `carried`
  * derived nothing                          -> leave it alone (still unknown)
  * derived something that disagrees with a NON-carried row -> refuse, print

The last rule is the important one: if a row that the solver produced is
contradicted by the parser, that is a disagreement between two tools and needs
a human, not an automatic rewrite.

Usage: python3 tools/fix_carried.py [--apply]
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

import dispatch_audit as D          # noqa: E402
from annot import FUNCS            # noqa: E402


def main():
    apply = '--apply' in sys.argv
    inc = json.load(open('tools/incoming2.json'))
    derived = D.derive_all(inc)

    fixed, confirmed, unknown, conflicts = [], [], [], []
    for pid in sorted(int(k) for k in inc):
        row = inc[str(pid)]
        got = derived.get((row.get('dispatcher'), pid))
        if not got:
            if row.get('carried'):
                unknown.append(pid)
            continue
        if len(got) == 1:
            h = next(iter(got))
            if row['handler'] != h:
                if row.get('carried'):
                    fixed.append((pid, row['handler'], h, row['dispatcher']))
                    if apply:
                        row['handler'] = h
                        row['exact'] = True
                        row.pop('carried', None)
                else:
                    conflicts.append((pid, row['handler'], h))
            else:
                confirmed.append(pid)
                if row.get('carried') and apply:
                    row['exact'] = True
                    row.pop('carried', None)
        elif row['handler'] in got:
            confirmed.append(pid)
            if row.get('carried') and apply:
                row['exact'] = True
                row.pop('carried', None)

    for pid, old, new, disp in fixed:
        print(f'fix  id {pid}: {old} -> {new}   ({disp})')
    print(f'\n{len(fixed)} carried row(s) corrected')
    print(f'{len(confirmed)} row(s) independently confirmed by the parser')
    print(f'{len(conflicts)} disagreement(s) with a non-carried row')
    for c in conflicts:
        print(f'  id {c[0]}: table {c[1]}, parser {c[2]}')
    print(f'{len(unknown)} carried row(s) the parser still cannot place')

    if apply:
        json.dump(inc, open('tools/incoming2.json', 'w'), indent=1, ensure_ascii=False)
        print('\nwrote tools/incoming2.json')
    return 1 if conflicts else 0


if __name__ == '__main__':
    sys.exit(main())
