#!/usr/bin/env python3
"""Check every `inline` incoming row: does its branch really touch the payload?

`incoming2.py` marks a leaf `inline` when the branch handles the id without
calling a named handler.  It then reports `fields: []` / `exact: true`, i.e.
"this packet has no payload".  That inference is only valid if the branch also
reads nothing - and for id 64 it is false: the branch calls sub_4DAA8D ->
sub_61D6AF, which does `sub_722A70(a2, stream)` and parses a CISmartStream.

So this script reads each `inline` branch and looks for a packet read.  It walks
the branch body, follows direct calls one level, and reports any reader it finds
with the address, so the claim can be checked by hand.
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

from annot import FUNCS, LINES          # noqa: E402
import dispatch_audit as D              # noqa: E402

READERS = {
    0x7228C0: 'u8', 0x722920: 'u16', 0x722990: 'u32', 0x7229F0: 'u64',
    0x722A50: 'bytes', 0x722A70: 'stream', 0x7231A0: 'str16', 0x723680: 'str16',
    0x7236A0: 'str16', 0x7245A0: 'decodebuffer',
}


def calls(lines):
    out = []
    for l in lines:
        for c in D.CALL.finditer(l):
            out.append(int(c.group(1)[4:], 16))
    return out


def reads(va, depth=1):
    """[(reader_addr, type, via)] found in this function or a direct callee."""
    if va not in FUNCS:
        return []
    st, en = FUNCS[va][:2]
    lines = [re.sub(r'//.*', '', LINES[i - 1]) for i in range(st, en)]
    found = []
    for a in calls(lines):
        if a in READERS:
            found.append((a, READERS[a], hex(va)))
    if depth > 0:
        for a in set(calls(lines)):
            if a in READERS or a not in FUNCS:
                continue
            for r in reads(a, depth - 1):
                found.append((r[0], r[1], r[2]))
    return found


def main():
    inc = json.load(open('tools/incoming2.json'))
    bad = []
    for pid in sorted(int(k) for k in inc):
        row = inc[str(pid)]
        if row.get('handler') != 'inline':
            continue
        va = int(row['dispatcher'], 16)
        if va not in FUNCS:
            continue
        # locate the branch that owns this id, then look at what it calls
        # Scan only the branch that owns this id.  Walking the whole function
        # (the first version of this script) reported every reader in the file
        # for every row, which is worse than no answer.
        lines = D.body(va)
        label_at = {}
        for i, l in enumerate(lines):
            m = D.LABEL.match(l.strip())
            if m:
                label_at[m.group(1)] = i
        r = []
        for pid2, i in D.branch_index(va):
            if pid2 != pid:
                continue
            for va2 in D.branch_calls(lines, i, label_at):
                # one level down is where the packet parse usually lives
                r.extend(reads(va2, depth=1) or [(va2, '?', hex(va2))])
        if r:
            types = sorted({x[1] for x in r})
            bad.append((pid, r))
            print(f'  id {pid} (inline, {row.get("stage") or "?"} in {row["dispatcher"]}): '
                  f'reaches {types} via {sorted({hex(x[0]) for x in r})}')
    print(f'\n{len(bad)} of the inline rows actually read the payload')
    print('Note: the reader may belong to a different branch of the same function,')
    print('so each hit needs to be confirmed against the branch itself.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
