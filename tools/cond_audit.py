#!/usr/bin/env python3
"""Find handlers that read payload fields *inside a branch*.

This is the bug class that produced three separate defects (ids 4, 7, 45) and
one near-miss (186): a handler whose field list is correct in *count* but where
the later fields only exist for some status values.  Sending the full list is
fine, but sending only the unconditional prefix when the tail is required - or
assuming the tail is always there - breaks a real client.

Detection: strip comments and string literals (they contain reader names), then
compute brace depth for every reader call.  A read at depth >= 2 sits inside an
`if`/`for` inside the function body (depth 1 is the body itself), so it is
conditional by construction.

Usage:
  python3 tools/cond_audit.py            # report + compare against baseline
  python3 tools/cond_audit.py --write    # rewrite tools/cond_baseline.json
Exit code 1 on conditional/loop membership or extracted-evidence drift, or a
new loop without lists metadata. Existing missing-list exceptions remain reported.
"""
import json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402

READERS = {'sub_7228C0': 'u8', 'sub_722920': 'u16', 'sub_722990': 'u32',
           'sub_7229F0': 'u64', 'sub_722A50': 'bytes', 'sub_722A70': 'stream', 'sub_7231A0': 'str16',
           # 7236A0 reads a str16 into a caller-supplied string; missing it here
           # (and in incoming2.py) is what hid whole fields from whole families
           # of handlers.
           'sub_723680': 'str16', 'sub_7236A0': 'str16'}
PAT = re.compile(r'\b(?:' + '|'.join(READERS) + r')(?=\s*\()')
BASE = 'tools/cond_baseline.json'


def blank_literals(t):
    out = list(t); i = 0; n = len(t)
    while i < n:
        if t.startswith('//', i):
            j = t.find('\n', i); j = n if j < 0 else j
            for k in range(i, j): out[k] = ' '
            i = j
        elif t.startswith('/*', i):
            j = t.find('*/', i + 2); j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != '\n': out[k] = ' '
            i = j
        elif t[i] == '"':
            j = i + 1
            while j < n and t[j] != '"':
                j += 2 if t[j] == '\\' else 1
            for k in range(i, min(j + 1, n)):
                if out[k] != '\n': out[k] = ' '
            i = j + 1
        else:
            i += 1
    return ''.join(out)


def depths(t):
    d = []; cur = 0
    for ch in t:
        if ch == '{': cur += 1; d.append(cur)
        elif ch == '}': d.append(cur); cur -= 1
        else: d.append(cur)
    return d


def merged_incoming():
    """incoming2.json with tools/overrides.json applied (as gen_opcode_ts does)."""
    inc = json.load(open('tools/incoming2.json'))
    ovr = json.load(open('tools/overrides.json')).get('incoming', {})
    for pid, patch in ovr.items():
        if pid.startswith('_') or pid not in inc:
            continue
        inc[pid] = {**inc[pid], **{k: v for k, v in patch.items() if k != 'why'}}
    return inc


def loop_bodies(text):
    """Yield braced do/for/while bodies, never a later unrelated block.

    Text must already have comments/string literals blanked. Unbraced bodies
    are deliberately not inferred; a do-while trailer has no following brace.
    """
    for match in re.finditer(r'\b(do|for|while)\b', text):
        pos = match.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if match.group() != 'do':
            if pos >= len(text) or text[pos] != '(':
                continue
            depth = 1
            pos += 1
            while pos < len(text) and depth:
                depth += (text[pos] == '(') - (text[pos] == ')')
                pos += 1
            if depth:
                continue
            while pos < len(text) and text[pos].isspace():
                pos += 1
        if pos >= len(text) or text[pos] != '{':
            continue
        start = pos
        depth = 1
        pos += 1
        while pos < len(text) and depth:
            depth += (text[pos] == '{') - (text[pos] == '}')
            pos += 1
        if depth == 0:
            yield match.group(), text[start:pos]


def scan_lists(inc):
    """Handlers whose loop body performs the reads: a count-driven list.

    Distinct from a conditional tail: the *count* tells how many times the same
    field group repeats, so a fixed-length schema silently truncates the packet
    after its first entry (sub_5CB203 / sub_4DB54F / sub_4DC567 / sub_5310DF).
    """
    found = {}
    for pid, v in inc.items():
        m = re.match(r'sub_([0-9A-F]+)', v.get('handler') or '')
        if not m:
            continue
        f = FUNCS.get(int(m.group(1), 16))
        if not f:
            continue
        t = blank_literals('\n'.join(LINES[f[0]:f[1]]))
        for kind, body in loop_bodies(t):
            kinds = [READERS[x.group(0)] for x in PAT.finditer(body)]
            if kinds:
                found.setdefault(pid, dict(handler=v['handler'], loop=kind,
                                           in_loop=kinds, schema=v['fields']))
    return found


def scan(include_nested_only=False):
    inc = merged_incoming()
    rows = {}
    for pid, v in inc.items():
        m = re.match(r'sub_([0-9A-F]+)', v.get('handler') or '')
        if not m:
            continue
        f = FUNCS.get(int(m.group(1), 16))
        if not f:
            continue
        clean = blank_literals('\n'.join(LINES[f[0]:f[1]]))
        dep = depths(clean)
        hits = [(mm.start(), READERS[mm.group(0)]) for mm in PAT.finditer(clean)]
        if not hits:
            continue
        flat = [k for p, k in hits if dep[p] < 2]
        nested = [k for p, k in hits if dep[p] >= 2]
        if nested and (flat or include_nested_only):
            rows[pid] = dict(handler=v['handler'], flat=flat, nested=nested,
                             schema=v['fields'])
    return rows


def evidence_changes(current, baseline, keys):
    """Compare extracted evidence too, not just the stored schema summary."""
    return [p for p in sorted(set(current) & set(baseline), key=int)
            if any(current[p].get(k) != baseline[p].get(k) for k in keys)]


def main():
    rows = scan()
    nested_only = {p: r for p, r in scan(True).items() if p not in rows}
    inc = merged_incoming()
    loops = scan_lists(inc)
    base_lists = json.load(open(BASE)).get('lists', {}) if os.path.exists(BASE) else {}
    new_lists = sorted(set(loops) - set(base_lists), key=int)
    missing = sorted([p for p in loops if not inc[p].get('lists')], key=int)
    baseline_known = json.load(open(BASE)).get('lists', {}) if os.path.exists(BASE) else {}
    newly_missing = [p for p in missing if p not in baseline_known]
    if '--write' in sys.argv:
        cur = json.load(open(BASE)) if os.path.exists(BASE) else {'ids': {}}
        # --write used to only ADD, so an id whose handler changed (24 and 25
        # were re-attributed from sub_4DD3B1 to sub_4CB8F4) stayed in the
        # baseline forever and kept reporting GONE.  Rewriting means the
        # baseline is "what the code says now", which is what it is for.
        stale = set(cur['ids']) - set(rows)
        for pid in stale:
            print(f'  dropping {pid} ({cur["ids"][pid].get("handler")} no longer reads a conditional field)')
            del cur['ids'][pid]
        old_nested = cur.get('nested_only', {})
        cur['nested_only'] = {p: {**old_nested.get(p, {}), **r,
                                 'status': old_nested.get(p, {}).get('status', 'unreviewed')}
                              for p, r in nested_only.items()}
        cur['lists'] = {p: dict(handler=v['handler'], loop=v['loop'],
                                in_loop=v['in_loop'], schema=v['schema'],
                                recorded=bool(inc[p].get('lists')))
                        for p, v in scan_lists(json.load(open('tools/incoming2.json'))).items()}
        for pid, r in rows.items():
            old = cur['ids'].get(pid, {})
            cur['ids'][pid] = {**old, **r,
                               'status': old.get('status', 'unreviewed')}
        json.dump(cur, open(BASE, 'w'), indent=1, ensure_ascii=False)
        print(f'wrote {BASE}: {len(cur["ids"])} ids')
        return 0

    base = json.load(open(BASE))['ids'] if os.path.exists(BASE) else {}
    nested_base = json.load(open(BASE)).get('nested_only', {}) if os.path.exists(BASE) else {}
    nested_new = sorted(set(nested_only) - set(nested_base), key=int)
    nested_gone = sorted(set(nested_base) - set(nested_only), key=int)
    nested_changed = evidence_changes(nested_only, nested_base,
                                      ('handler', 'flat', 'nested', 'schema'))

    new = sorted(set(rows) - set(base), key=int)
    gone = sorted(set(base) - set(rows), key=int)
    changed = evidence_changes(rows, base, ('handler', 'flat', 'nested', 'schema'))
    changed_loops = evidence_changes(loops, base_lists,
                                     ('handler', 'loop', 'in_loop', 'schema'))
    gone_loops = sorted(set(base_lists) - set(loops), key=int)
    unreviewed = sorted([p for p in rows if base.get(p, {}).get('status') != 'verified'], key=int)

    print(f'conditional readers: {len(rows)}  baseline: {len(base)}')
    print(f'  verified: {len(rows) - len(unreviewed)}  unreviewed: {len(unreviewed)}')
    if unreviewed:
        print('  unreviewed ids: ' + ', '.join(unreviewed))
    for p in new:
        print(f'  NEW  {p} {rows[p]["handler"]} flat={rows[p]["flat"]} nested={rows[p]["nested"]}')
    for p in gone:
        print(f'  GONE {p} {base[p]["handler"]} (handler no longer reads a field?)')
    for p in changed:
        print(f'  CHANGED {p} evidence={rows[p]} (baseline {base[p]})')
    for p in changed_loops:
        print(f'  CHANGED LOOP {p} evidence={loops[p]} (baseline {base_lists[p]})')
    for p in gone_loops:
        print(f'  GONE LOOP {p}')
    pending_nested = sorted([p for p in nested_only
                             if nested_base.get(p, {}).get('status') != 'verified'], key=int)
    print(f'\nnested-only candidates: {len(nested_only)}; unreviewed: {len(pending_nested)}')
    if pending_nested:
        print('  pending nested-only ids: ' + ', '.join(pending_nested))
    for label, ids in [('NEW', nested_new), ('GONE', nested_gone), ('CHANGED', nested_changed)]:
        for p in ids:
            print(f'  {label} NESTED {p}')
    print(f'\ncount-driven loops: {len(loops)}  recorded in schema: {len(loops) - len(missing)}')
    if missing:
        # Say "id" - this used to read "no lists[] (known backlog): 4", which
        # everyone (me included) read as "4 packets" when it is id 4.
        print('  loop reads but schema has no lists[] (allowed exception, id): '
              + ', '.join(missing))
    for p in new_lists:
        print(f'  NEW LOOP {p} {loops[p]["handler"]} {loops[p]["loop"]} body={loops[p]["in_loop"]} schema={loops[p]["schema"]}')
    # Known missing-list exceptions remain visible; extracted evidence and
    # loop membership must not drift silently even when schema stays unchanged.
    if (new or gone or changed or newly_missing or new_lists or changed_loops or gone_loops
            or nested_new or nested_gone or nested_changed):
        print('\nre-run with --write after checking, or update the baseline by hand')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
