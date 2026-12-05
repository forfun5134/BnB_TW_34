#!/usr/bin/env python3
"""Annotate each client -> server packet with the *argument expressions* of its
writer calls.

docs/02 §4-B gives the field type sequence, which says how many bytes to read
but not what they mean.  The argument expression at the call site usually does
(`v12`, `*(this+40)`, `a2`, `Str`, `sub_437E70(...)`), and the names of nearby
locals/strings fill in the rest.

Output: tools/semantics.json  { id: { at, class, calls: [[type, expr], ...], strs: [...] } }
"""
import bisect
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from annot import FUNCS, LINES  # noqa: E402

SLOT = {
    '720A40': 'u8', '720A60': 'u16', '720A80': 'u32', '720AA0': 'u64',
    '720AD0': 'str16', '720AF0': 'str16c', '720B20': 'bytes', '720B50': 'blob32',
    '7213F0': 'u8', '721480': 'u16', '721510': 'u32', '7215A0': 'u64',
    '721620': 'bytes', '7216B0': 'blob32', '722DC0': 'str16', '722EE0': 'str16c',
}

spans = sorted((v[0], v[1], k) for k, v in FUNCS.items())
starts = [s[0] for s in spans]


def owner(ln):
    i = bisect.bisect_right(starts, ln) - 1
    return spans[i][2] if i >= 0 else None


# CSendPacket::possible_ctor_or_dtor_2 / _3 / _1(v, id[, degree])
CTOR = re.compile(
    r'CSendPacket(?:::\w+)?\s*\(\s*&?(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*(?:,\s*\w+\s*)?\)')
WRITE = re.compile(
    r'(?:CSendPacketBase::)?(sub_72(?:0A40|0A60|0A80|0AA0|0AD0|0AF0|0B20|0B50'
    r'|213F0|21480|21510|215A0|21620|216B0|22DC0|22EE0))\s*\(\s*&?(\w+)\s*,\s*(.+)\)\s*;')


def class_of(addr):
    sig = FUNCS.get(addr, (0, 0, '', ''))[2]
    m = re.search(r'(\w+)::\w+\(', sig)
    return m.group(1) if m else ''


def main():
    # Same per-variable event stream as tools/outgoing3.py, so the type sequence
    # here is *identical* to that table; the addition is the argument text.
    events = {}
    for ln, line in enumerate(LINES, 1):
        a = owner(ln)
        if a is None:
            continue
        for m in CTOR.finditer(line):
            events.setdefault(a, []).append((ln, 'ctor', m.group(1), m.group(2)))
        for m in WRITE.finditer(line):
            events.setdefault(a, []).append((ln, 'write', m.group(2),
                                             (SLOT[m.group(1)[4:]], m.group(3).strip())))

    out = {}
    for a, evs in events.items():
        evs.sort(key=lambda e: e[0])
        live = {}
        for ln, kind, var, val in evs:
            if kind == 'ctor':
                live[var] = int(val, 0)
            else:
                pid = live.get(var)
                if pid is None or pid <= 0 or pid > 0x400:
                    continue
                e = out.setdefault(str(pid), {'at': hex(a), 'class': class_of(a),
                                              'calls': [], 'strs': []})
                e['calls'].append(list(val))
        for pid, e in out.items():
            i, j, _, _ = FUNCS[a]
            for line in LINES[i:j]:
                for s in re.finditer(r'"([^"\\]{4,48})"', line):
                    if s.group(1) not in e['strs']:
                        e['strs'].append(s.group(1))
    path = os.path.join(HERE, 'semantics.json')
    json.dump(out, open(path, 'w'), indent=1, ensure_ascii=False)
    print(f'{len(out)} ids -> {path}')
    return

def _legacy():
    out = {}
    for ln, line in enumerate(LINES, 1):
        a = owner(ln)
        if a is None:
            continue
        for m in CTOR.finditer(line):
            pid = int(m.group(2), 0)
            if pid <= 0 or pid > 0x400:
                continue
            var = m.group(1)
            i, j, _, _ = FUNCS[a]
            calls, strs = [], []
            for k in range(ln, j):
                text = LINES[k]
                w = WRITE.search(text)
                if w and w.group(2) == var:
                    calls.append([SLOT[w.group(1)[4:]], w.group(3).strip()])
                for s in re.finditer(r'"([^"\\]{4,48})"', text):
                    if s.group(1) not in strs:
                        strs.append(s.group(1))
                if 'possible_ctor_or_dtor_0' in text and var in text:
                    break
            if not calls:
                continue
            entry = out.setdefault(str(pid), {'at': hex(a), 'class': class_of(a),
                                              'sites': [], 'strs': []})
            entry['sites'].append({'var': var, 'calls': calls})
            for s in strs:
                if s not in entry['strs']:
                    entry['strs'].append(s)
    path = os.path.join(HERE, 'semantics.json')
    json.dump(out, open(path, 'w'), indent=1, ensure_ascii=False)
    print(f'{len(out)} ids -> {path}')
    for pid in sorted(out, key=int):
        v = out[pid]
        site = v['sites'][0]
        desc = ' '.join(f"{t}({e})" for t, e in site['calls'])
        print(f"{pid:>4} {v['class'] or '?':22s} {desc[:150]}")


if __name__ == '__main__':
    main()
