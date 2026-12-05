#!/usr/bin/env python3
"""Report the payload reads a stage dispatcher branch actually performs.

Written to check the claim "handler: inline ⇒ this packet has no payload".
`incoming2.py` makes that inference from the absence of a named handler call,
which is a different thing from the absence of a read.  For id 64 it is wrong:
the branch is `goto LABEL_35` into `sub_4DB638` -> `sub_61D6AF`, and that
function ends with `sub_722A70(a2, stream)`.

Usage: python3 tools/inline_payload.py 0x4E1393 64 260 263
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

from annot import FUNCS, LINES      # noqa: E402
import dispatch_audit as D          # noqa: E402

TYPES = {
    0x7228C0: 'u8', 0x722920: 'u16', 0x722990: 'u32', 0x7229F0: 'u64',
    0x722A50: 'bytes', 0x722A70: 'stream', 0x7231A0: 'str16', 0x723680: 'str16',
    0x7236A0: 'str16', 0x7245A0: 'decodebuffer',
}


def direct_reads(lines):
    out = []
    for l in lines:
        for a, t in TYPES.items():
            if f'sub_{a:X}(' in l:
                # a read only counts if the packet is the argument
                m = re.search(rf'sub_{a:X}\((?:[^,]*,\s*)?a2\b', l)
                if m:
                    out.append(t)
    return out


def callee_reads(va, depth=2, seen=None):
    """Reads performed by va or, recursively, by what it calls."""
    seen = seen or set()
    if va in seen or va not in FUNCS:
        return []
    seen.add(va)
    st, en = FUNCS[va][:2]
    lines = [re.sub(r'//.*', '', LINES[i - 1]) for i in range(st, en)]
    out = direct_reads(lines)
    if depth > 0:
        for l in lines:
            for c in D.CALL.finditer(l):
                out += callee_reads(int(c.group(1)[4:], 16), depth - 1, seen)
    return out


def main():
    va = int(sys.argv[1], 16)
    want = {int(x) for x in sys.argv[2:]}
    lines = D.body(va)
    label_at = {}
    for i, l in enumerate(lines):
        m = D.LABEL.match(l.strip())
        if m:
            label_at[m.group(1)] = i
    for pid, i in D.branch_index(va):
        if want and pid not in want:
            continue
        types = []
        for callee in D.branch_calls(lines, i, label_at):
            types += callee_reads(callee)
        # a read directly in the branch body counts too
        indent = D._indent(lines[i])
        body = []
        for j in range(i + 1, min(i + 40, len(lines))):
            s = lines[j].strip()
            if s and D._indent(lines[j]) <= indent and s.startswith(('if', 'else')):
                break
            body.append(lines[j])
        types += direct_reads(body)
        print(f'id {pid:4} line {i:5}  reads: {types or "none"}')


if __name__ == '__main__':
    main()
