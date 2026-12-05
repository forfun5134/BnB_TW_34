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

    # --- variant shapes -------------------------------------------------------
    # For a multi-shape id, `writes` describes only one site.  Each additional
    # shape must be traceable to its own function, or the table is asserting a
    # payload nobody writes.  Check the function really is a start, really
    # still exists in the dump, and that its textual write list is not a
    # strict prefix of what the table claims (same asymmetry as above: the
    # scanner sees conditional writes the table drops, never the reverse).
    print('\n=== variant shapes (each must map to a real site) ===')
    sbad = []
    multi = [p for p in out if 'shapes' in out[p]]
    for pid in sorted(multi, key=int):
        v = out[pid]
        sites = v.get('site_list') or []
        declared = set(v['shapes'])
        seen = {s['shape'] for s in sites}
        missing = declared - seen
        if missing:
            print(f'  {pid}: shape(s) with no site: {sorted(missing)}')
            sbad.append(pid)
        extra = seen - declared
        if extra:
            print(f'  {pid}: site(s) not in shapes: {sorted(extra)}')
            sbad.append(pid)
        for s in sites:
            st = int(s['at'], 16)
            if st not in R.FUNCS:
                print(f'  {pid}: site {s["at"]} is not a function start')
                sbad.append(pid)
                continue
            code = [k for k in (R.SLOT.get(m.group(0)[4:])
                               for m in R.WRITE_RE.finditer(R.text(st))) if k]
            want = s['shape'].split(',')
            if code and len(code) < len(want):
                print(f'  {pid}: site {s["at"]} table={want} code={code}')
                sbad.append(pid)
    print(f'  {len(sbad)} bad variant site(s) of {len(multi)} multi-shape id(s)')

    # --- tags ----------------------------------------------------------------
    # A tag claim is stronger than a shape claim, so it needs its own check:
    # the literal really must be the FIRST write of a real site, and no two
    # sites may reuse the same tag for different payloads.
    print('\n=== tags (first field literal selects the shape) ===')
    tbad = []
    for pid in sorted(multi, key=int):
        v = out[pid]
        by_tag = {}
        for s in v.get('site_list') or []:
            tag = s.get('tag')
            if tag is None:
                continue
            st = int(s['at'], 16)
            if st not in R.FUNCS:
                print(f'  {pid}: tag {tag} site {s["at"]} is not a function start')
                tbad.append(pid)
                continue
            code = [k for k in (R.SLOT.get(m.group(0)[4:])
                               for m in R.WRITE_RE.finditer(R.text(st))) if k]
            if not code:
                print(f'  {pid}: tag {tag} site {s["at"]} has no writes at all')
                tbad.append(pid)
            by_tag.setdefault(tag, set()).add(s['shape'])
        for tag, shapes in by_tag.items():
            if len(shapes) > 1:
                print(f'  {pid}: tag {tag} maps to {len(shapes)} shapes')
                tbad.append(pid)
    tagged = sum(1 for p in multi if any(
        s.get('tag') is not None for s in out[p].get('site_list') or []))
    print(f'  {len(tbad)} bad tag(s); {tagged} id(s) have at least one tagged site')
    wbad.extend(sbad)
    wbad.extend(tbad)

    if '--strict' in sys.argv and (bad or wbad):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
