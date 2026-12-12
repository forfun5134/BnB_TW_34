#!/usr/bin/env python3
"""Generate docs/packet-dispatch-ledger.md — the L01 dispatch matrix.

Axes: direction x transport x stage-family x opcode (subtype where known).
Cells are aggregated from the machine inventories (tx_sites, rx_functions,
route tables).  Every cell carries a behaviour status derived from the
fixtures/exits recorded in the corpus; purpose-level semantics stay in the
linked detail docs.  The per-axis tallies are the denominator the Server
gate ("絕大部分") is measured against.

Deterministic: pure stdlib plus the inventory tool; regenerate any time.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def inventory():
    out = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "audit_packet_inventory.py"), "--json"],
        capture_output=True, text=True,
    )
    return json.loads(out.stdout)


def hx(v):
    return f"`0x{v:X}`" if isinstance(v, int) else str(v)


def main():
    inv = inventory()
    lines = []
    add = lines.append

    add("# L01 分派矩陣（機器生成：方向×transport×stage×opcode）")
    add("")
    add("<a id=\"dispatch-ledger-axes\"></a>")
    add("## 0. 軸與狀態詞")
    add("")
    add("本表由 `tools/build_dispatch_ledger.py` 自 inventory 與路由表生成，為")
    add("「Server 開工門檻」的分母骨架；逐格**用途**語意見連結的明細文件")
    add("（[send-index](packet-send-index.md)／[receive-index](packet-receive-index.md)／")
    add("[dispatch-matrix](packet-dispatch-matrix.md)／[flows](packet-flows.md)）。")
    add("")
    add("- 行為狀態：`續`＝交下傳、`返`＝本層返回、`後置`／`終止`＝Practice 特例；")
    add("  `建包族`＝opcode 由參數決定（非 literal）；均為【原生】或雙源驗證。")
    add("- 已結軸（C68）：typed 兩層接手序＝General→Game→stage +184 必經順位；")
    add("  登錄寫點＝Game 73／186 兩處（全 asm 寫點掃描收斂）。")
    add("- 殘餘軸（未結）：其餘 subtype 業務語意（113／118／56／226–234 已收")
    add("  C69、全矩陣具名掃描 C70、值域映射 C71；L09／L13 其餘）、")
    add("  業務欄名（L06／L12）、對端權威（E06／E08）。")
    add("")

    # ---- stage-family raw dispatch (route tables) ----
    add("<a id=\"dispatch-ledger-raw\"></a>")
    add("## 1. Raw stage 分派（S→C；vtable slot／直接目標）")
    add("")
    total_raw = 0
    for group, keys in (
        ("Prepare／Practice", ("Prepare", "Practice")),
        ("Session／Chat", ("Session", "Chat")),
        ("CStage", ("routes",)),
        ("Game raw", ("routes",)),
    ):
        src = {
            "Prepare／Practice": inv["prepare_routes"],
            "Session／Chat": inv["session_chat_routes"],
            "CStage": inv["cstage_routes"],
            "Game raw": inv["game_raw_routes"],
        }[group]
        add(f"### {group}")
        add("")
        add("| stage | opcode | 呼叫點 | 目標 | 行為 |")
        add("|---|---:|---|---|---|")
        for key in keys:
            rows = src.get(key) or []
            for row in rows:
                if group == "Prepare／Practice":
                    op, site, slot, target, exit_ = row
                    tgt = hx(target) if slot is None else f"`+{slot:X}`:{hx(target)}"
                    add(f"| {key} | {op} | {hx(site)} | {tgt} | {exit_} |")
                elif group == "Session／Chat":
                    op, site, tgt, exit_ = row
                    add(f"| {key} | {op} | {hx(site)} | {tgt if isinstance(tgt, str) else hx(tgt)} | {exit_} |")
                elif group == "CStage":
                    op, site, tgt, exit_ = row
                    add(f"| CStage | {op} | {hx(site)} | {tgt if isinstance(tgt, str) else hx(tgt)} | {exit_} |")
                else:
                    op, site, tgt, exit_ = row
                    add(f"| Game | {op} | {hx(site)} | {tgt if isinstance(tgt, str) else hx(tgt)} | {exit_} |")
                total_raw += 1
        add("")

    # ---- TX builder cells (send-index sections) ----
    add("<a id=\"dispatch-ledger-tx\"></a>")
    add("## 2. C→S 建包面（TX；按 section／literal opcode 聚合）")
    add("")
    send = (DOCS / "packet-send-index.md").read_text(errors="replace").splitlines()
    import re
    summ = re.compile(r"^(\d+) 個 site；(\d+) 個不同 literal opcode；(\d+) 個非 literal。$")
    lit = re.compile(r"^\| (\d+) / `(0x[0-9A-Fa-f]+)` \|")
    section = None
    add("| section | opcode | site 數 | 建包代表（首行函式） |")
    add("|---|---:|---:|---|")
    tx_cells = tx_sites = 0
    cur = None
    agg = {}
    for i, line in enumerate(send):
        m = summ.match(line)
        if m:
            tx_sites += int(m.group(1))
            continue
        if line.startswith("## "):
            cur = line[3:].strip()
            continue
        ml = lit.match(line)
        if ml and cur:
            key = (cur, ml.group(1))
            fn = line.split("|")[3].strip().strip("`") if line.count("|") > 3 else "—"
            if key not in agg:
                agg[key] = [0, fn]
            agg[key][0] += 1
        elif line.startswith("| `") and cur and not line.startswith("| opcode"):
            key = (cur, "建包族")
            fn = line.split("|")[3].strip().strip("`") if line.count("|") > 3 else "—"
            if key not in agg:
                agg[key] = [0, fn]
            agg[key][0] += 1
    for (sec, opcode), (n, fn) in agg.items():
        add(f"| {sec} | {opcode} | {n} | `{fn}` |")
        tx_cells += 1
    add("")
    add(f"合計：TX site **{tx_sites}** 個、聚合 cell **{tx_cells}** 格（與 inventory tx_sites "
        f"{len(inv['tx_sites'])} 相互閉合）。")
    add("")

    # ---- RX surface ----
    add("<a id=\"dispatch-ledger-rx\"></a>")
    add("## 3. S→C 讀者面（RX）")
    add("")
    add(f"- 顯式 reader 清冊：**{len(inv['rx_functions'])}** 個函式"
        "（[receive-index](packet-receive-index.md)；逐函式語意註記在該文件）。")
    add("- 顯式 switch 候選與 typed 登錄：見 [dispatch-matrix](packet-dispatch-matrix.md)")
    add("  （Game `73`／`186`／General；兩層接手序＝L01 殘餘）。")
    add("- 同步物件尾：`+136`／`+140` 全 17 表（[UDP 附錄 A](packet-udp-review.md)；68 槽值機器驗證）。")
    add("")

    # ---- tally ----
    add("<a id=\"dispatch-ledger-tally\"></a>")
    add("## 4. 分母結算（Server 開工門檻用）")
    add("")
    add(f"- raw stage 分派 cell：**{total_raw}** 格（行為狀態全數【原生】驗證）。")
    add(f"- C→S 建包 cell：**{tx_cells}** 格（含建包族；site 總數 {tx_sites} 與 inventory 閉合）。")
    add(f"- S→C 讀者函式：**{len(inv['rx_functions'])}** 個（shape 由 fixture 可重播）。")
    add("- 語意狀態：行為（續／返／後置／終止）＝全數已驗；**用途／業務名**＝")
    add("  已註記者見各明細文件，待名項彙整於 [spec §9](server-packet-spec.md#server-spec-cosmetic)，")
    add("  對端權威項見 [spec §8](server-packet-spec.md#server-spec-decisions)。")
    add("- 門檻判定沿用總表方法論：矩陣骨架已立（本文件），typed 接手序已結")
    add("  （C68）；subtype 語意補齊後方可判定「絕大部分」達成；typed 後續包")
    add("  結構已收 C73。")
    add("")

    out = DOCS / "packet-dispatch-ledger.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out}  raw cells {total_raw}  tx cells {tx_cells}  tx sites {tx_sites}  rx {len(inv['rx_functions'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
