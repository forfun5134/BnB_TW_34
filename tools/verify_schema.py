#!/usr/bin/env python3
"""Report every packet id whose stored schema disagrees with the binary.

This used to carry its own copy of the comparison logic and drifted from
tools/protocol_atlas.py - two auditors disagreeing about the same tables is
worse than one.  It now delegates to the atlas and only adds the client->server
side, which the atlas shows but does not grade.

Usage:
  python3 tools/verify_schema.py            # report
  python3 tools/verify_schema.py --strict   # exit 1 on any unresolved issue
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

import protocol_atlas as A  # noqa: E402
import reach_reads as R     # noqa: E402

GOOD = {'ok', 'list', 'cond', 'reviewed', 'signal', 'n/a'}


def main():
    inc, out, rev, _pur, _rep = A.load()

    print('=== server -> client ===')
    bad = []
    for pid in sorted(inc, key=int):
        a = A.audit(pid, inc[pid], rev)
        if a not in GOOD:
            bad.append(pid)
            print(f'  {a:12} {pid}: {inc[pid].get("handler")}')
    print(f'  {len(bad)} unresolved of {len(inc)}')

    print('\n=== client -> server (advisory: textual writes vs table) ===')
    wbad = []
    for pid in sorted(out, key=int):
        v = out[pid]
        at = v.get('at') or ''
        if not at.startswith('0x'):
            continue
        st = int(at, 16)
        if st not in R.FUNCS:
            print(f'  BAD-ADDR     {pid}: {at} is not a function start')
            wbad.append(pid)
            continue
        code = [k for k in (R.SLOT.get(m.group(0)[4:])
                            for m in R.WRITE_RE.finditer(R.text(st))) if k]
        want = list(v.get('writes') or [])
        # Only a hint.  outgoing3.py rewrites `writes` to drop a *later* write
        # to the same packet variable, while a textual scan sees every call, so
        # code != want is normal (a conditional field, a second packet built in
        # the same function).  A difference where the table claims MORE writes
        # than the function contains is the interesting direction.
        if code and len(code) < len(want):
            wbad.append(pid)
            print(f'  {pid}: table={want}')
            print(f'       code={code}')
    print(f'  {len(wbad)} disagreement(s) of {len(out)}')

    if '--strict' in sys.argv and (bad or wbad):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
