#!/usr/bin/env python3
"""C→S coverage diff: send-index TCP builders × server C2S registry (C140).

Re-derives the r104 inventory finding:
  * opcodes with at least one TCP C→S builder row in docs/packet-send-index.md
  * minus the values registered in server/src/protocol/opcodes.ts `C2S`
  * classified into three layers:
      game   - a builder fn name carries a game-domain class marker
      dir    - some docs file already writes the direction-aware `C→S `N`` form
      bare   - the bare backtick `N` appears somewhere but never with direction
      none   - no mention in any docs/*.md
Output is deterministic (sorted, no timestamps). Exit code 0 always unless
the inputs cannot be parsed; this tool reports, it does not gate.

Usage: python3 tools/audit_c2s_coverage.py [--json]
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

GAME_FN_RE = re.compile(
    r"CGameMsgCache|CGO[A-Z]|CGONpc|CMapAction|CScriptObject|CGameItemMan"
    r"|CGameStage|CItemBoxOwner|CUserMarketStage|CInventoryWnd"
    r"|CExchangeStage|CGachapon|CBasket|CBombOwner|CPreload",
    re.I,
)


def send_index_tcp_opcodes():
    ops = {}
    in_tcp = False
    for line in (ROOT / "docs" / "packet-send-index.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("## TCP"):
            in_tcp = True
            continue
        if in_tcp and line.startswith("## "):
            break
        if not in_tcp or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 5:
            continue
        m = re.match(r"(\d+)\s*/", cells[0])
        if not m:
            continue
        n = int(m.group(1))
        ops.setdefault(n, []).append(cells[2] if len(cells) > 2 else "")
    return ops


def server_c2s_opcodes():
    text = (ROOT / "server" / "src" / "protocol" / "opcodes.ts").read_text(encoding="utf-8")
    block = text.split("export const C2S = {", 1)[1].split("} as const", 1)[0]
    block = "\n".join(line.split("//", 1)[0] for line in block.splitlines())
    return {int(v) for v in re.findall(r":\s*(-?\d+),", block)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    tcp = send_index_tcp_opcodes()
    impl = server_c2s_opcodes()
    unconsumed = sorted(set(tcp) - impl)

    docs = {p.name: p.read_text(encoding="utf-8") for p in sorted((ROOT / "docs").glob("*.md"))}
    layers = {"game": [], "dir": [], "bare": [], "none": []}
    for n in unconsumed:
        fns = " ".join(tcp[n])
        if GAME_FN_RE.search(fns):
            layers["game"].append(n)
            continue
        if any(re.search(r"C→S `%d`" % n, t) for t in docs.values()):
            layers["dir"].append(n)
            continue
        if any(re.search(r"`%d`" % n, t) for t in docs.values()):
            layers["bare"].append(n)
        else:
            layers["none"].append(n)

    out = {
        "tcp_opcodes": len(tcp),
        "tcp_rows": sum(len(v) for v in tcp.values()),
        "server_c2s": len(impl),
        "unconsumed": len(unconsumed),
        "game": len(layers["game"]),
        "dir": len(layers["dir"]),
        "bare": len(layers["bare"]),
        "none": len(layers["none"]),
        "candidates": layers["bare"] + layers["none"],
        "layers": layers,
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, sort_keys=True))
        return
    print(f"send-index TCP C2S: {out['tcp_opcodes']} opcodes / {out['tcp_rows']} builder rows")
    print(f"server C2S registry: {out['server_c2s']} opcodes")
    print(f"unconsumed: {out['unconsumed']}")
    print(f"  game (fn-name marker): {out['game']} {layers['game']}")
    print(f"  direction-aware covered: {out['dir']} {layers['dir']}")
    print(f"  bare-mention only: {out['bare']} {layers['bare']}")
    print(f"  no mention: {out['none']} {layers['none']}")
    print(f"candidates (bare+none): {out['candidates']}")


if __name__ == "__main__":
    sys.exit(main())
