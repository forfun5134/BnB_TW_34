#!/usr/bin/env python3
"""List the ids that exist in both directions with different field lists.

An id is not directional, but a packet is.  The two tables in
server/src/protocol/opcodes.ts each hold one schema per id, so an id that the
client sends AND the server sends can only be represented correctly if both
sides agree - and for 68 of the 107 shared ids they do not.

This does not decide who is right; it produces the work list.  See
docs/04-shared-ids.md for the ids that have been read by hand.

Usage:
  python3 tools/direction_diff.py            # summary
  python3 tools/direction_diff.py --md       # rewrite the table in docs/04
  python3 tools/direction_diff.py --json     # tools/direction_diff.json
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
os.chdir(ROOT)


def load():
    out = json.load(open('tools/outgoing3.json'))
    inc = json.load(open('tools/incoming2.json'))
    rows = []
    for pid in sorted({int(k) for k in out} & {int(k) for k in inc}):
        c2s = out[str(pid)].get('writes') or []
        s2c = inc[str(pid)].get('fields') or []
        if not c2s or not s2c:
            continue
        if c2s != s2c:
            rows.append({'id': pid, 'c2s': c2s, 's2c': s2c})
    return rows


def main():
    rows = load()
    if '--json' in sys.argv:
        json.dump(rows, open('tools/direction_diff.json', 'w'), indent=0)
        print(f'wrote tools/direction_diff.json ({len(rows)} ids)')
        return 0
    if '--md' in sys.argv:
        md = ['| id | 客戶端 → 伺服器 | 伺服器 → 客戶端 |', '|---|---|---|']
        for r in rows:
            md.append(f"| {r['id']} | `{' '.join(r['c2s'])}` | `{' '.join(r['s2c'])}` |")
        table = '\n'.join(md)
        path = 'docs/04-shared-ids.md'
        doc = open(path).read()
        doc = re.sub(r'（此處由.*?\n\n', table + '\n\n', doc, count=1, flags=re.S)
        # the marker disappears after the first rewrite; keep it idempotent
        if '| id | 客戶端 → 伺服器 |' in doc and table not in doc:
            start = doc.index('| id | 客戶端 → 伺服器 |')
            end = doc.index('\n\n## 已逐一讀 C 驗證的例子')
            doc = doc[:start] + table + doc[end:]
        open(path, 'w').write(doc)
        print(f'rewrote the table in {path} ({len(rows)} rows)')
        return 0
    print(f'{len(rows)} shared ids have different field lists in the two directions')
    for r in rows[:20]:
        print(f"  {r['id']:4} c2s={' '.join(r['c2s'])[:40]:42} s2c={' '.join(r['s2c'])[:40]}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
