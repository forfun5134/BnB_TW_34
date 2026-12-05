#!/usr/bin/env python3
"""Regenerate docs/02-packet-structures.md §4-A from tools/incoming2.json.

The table used to be hand-maintained, which meant it silently drifted from the
generator every time the read set changed (e.g. when `str16` was added to
`READ`).  It is now a pure projection of the JSON, so the two can never disagree.

Usage:
    python3 tools/incoming2.py     # refresh the JSON
    python3 tools/gen_docs_4a.py   # rewrite §4-A
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOC = os.path.join(ROOT, 'docs/02-packet-structures.md')

HEADER = """### 4-A. 伺服器 → 客戶端（incoming，共 {n} 個 id）

由各 stage 的 `+184` 派發（見 §2.2）。`讀取欄位` 是 handler 內
`CReceivedPacketBase` 讀取呼叫的順序（= 線路順序）；`stage` 是處理它的類別。
標記：

* `✱` — 只由「減法鏈」的範圍推定，非精確命中。
* `◦` — 本次解析沒能定位（走的是非 id 條件的分支），沿用上一版的條目。
* `vtbl+N` — base stage 用**自己的 vtable**（`*this + N`）轉呼叫，
  真正的 handler 由實際 stage 物件決定，因此欄位未知。
* `inline` — 該分支**完全不讀 payload**。客戶端讀完 `u16` opcode 就停，
  所以 payload 是**確定為空**，不是「未知」——這是可以安全送出的 id。

> 本表由 `tools/gen_docs_4a.py` 從 `tools/incoming2.json` 產生，**請勿手改**；
> 改讀取規則請改 `tools/incoming2.py` 的 `READ`，再跑兩個腳本。"""


def main():
    inc = json.load(open(os.path.join(HERE, 'incoming2.json')))
    rows = [
        '| id | stage | 處理函式 | 讀取欄位 |',
        '|---|---|---|---|',
    ]
    for pid in sorted(inc, key=int):
        v = inc[pid]
        star = '' if v['exact'] else ' ✱'
        if v.get('carried'):
            star = ' ◦'
        stage = f"`{v['stage']}`" if v['stage'] else '（未命名）'
        cols = ' '.join(v['fields']) or '（空）'
        rows.append(f"| {pid}{star} | {stage} | `{v['handler']}` | `{cols}` |")
    table = HEADER.format(n=len(inc)) + '\n\n' + '\n'.join(rows) + \
        '\n\n> 完整機器可讀版本：`tools/incoming2.json`。\n'

    s = open(DOC).read()
    start = s.index('### 4-A. 伺服器 → 客戶端')
    end = s.index('\n### 4-B', start)
    s = s[:start] + table + s[end:]
    open(DOC, 'w').write(s)
    print(f'rewrote §4-A: {len(inc)} rows -> {DOC}')


if __name__ == '__main__':
    main()
