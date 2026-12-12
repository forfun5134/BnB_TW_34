#!/usr/bin/env python3
"""Audit every ``../CA.exe.c#L<line>`` link in docs/*.md.

Each link must resolve into the pinned CA.exe.c listing and agree with its
label:

  * the line number is in range and the target line is non-empty;
  * when the label cites PE address(es) (``0x62C8E2`` or bare ``54295A``),
    the target line's enclosing C function - the nearest ``//----- (00XXXXXX)``
    header at or above the line - must equal the enclosing function of at
    least one cited address (a label may cite a mid-function address, and may
    list several addresses);
  * labels without any PE address only need the non-empty check.

Also scans all docs for stale review totals (counts/ranges that disagree with
the current register) and flags leftovers.

Exit code 0 when every link resolves and no stale total remains.
Usage: python3 tools/audit_c_links.py [--json]
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LINK_RE = re.compile(r"\[([^\]]{0,80})\]\(\.\./CA\.exe\.c#L(\d+)\)")
HDR_RE = re.compile(r"^\s*//----- \(0*([0-9A-Fa-f]{5,8})\)")
LABEL_ADDR_RE = re.compile(r"0x([0-9A-Fa-f]{5,8})|(?<![0-9A-Za-z_+#.\-])([0-9A-Fa-f]{6,8})(?![0-9A-Za-z_])")

# Current register totals (packet-review-register.md) for the stale-total scan.
CURRENT_RANGE_LAST = "120"    # docs cite ranges "C01–C120"
CURRENT_TOTAL = 146
STALE_RANGE_RE = re.compile(r"C01–C(\d+)")
STALE_TOTAL_RE = re.compile(r"共\s*(\d+)\s*條審核事項")
STALE_MAIN_RE = re.compile(r"主項總數\s*\*\*(\d+)\*\*")
# Live-count claims: docs that quote the validated link total or the
# strong/weak split must match the numbers this run just derived.
CLAIM_N_RE = re.compile(r"([\d,]+)\*{0,2} 條 `(?:\.\./)?CA\.exe\.c#L")
CLAIM_SW_RE = re.compile(r"strong ([\d,]+)／weak ([\d,]+)")


def load_c():
    lines = open(ROOT / "CA.exe.c", errors="replace").read().splitlines()
    entries = []          # (addr, line) sorted by addr
    header_of = [None] * (len(lines) + 2)
    cur = None
    for i, l in enumerate(lines, 1):
        m = HDR_RE.match(l)
        if m:
            cur = int(m.group(1), 16)
            entries.append((cur, i))
        header_of[i] = cur
    entries.sort()
    return lines, entries, header_of


def enclosing(entries, addr):
    lo, hi, ans = 0, len(entries) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        if entries[mid][0] <= addr:
            ans = entries[mid][0]
            lo = mid + 1
        else:
            hi = mid - 1
    return ans


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    lines, entries, header_of = load_c()
    problems = []
    claims = []
    stats = {"links": 0, "strong": 0, "weak": 0}
    for path in sorted((ROOT / "docs").glob("*.md")):
        text = path.read_text(errors="replace")
        rel = str(path.relative_to(ROOT))
        for ln, line in enumerate(text.splitlines(), 1):
            for m in LINK_RE.finditer(line):
                stats["links"] += 1
                label, n = m.group(1), int(m.group(2))
                if not (1 <= n <= len(lines)):
                    problems.append(f"{rel}:{ln} -> L{n} out of range")
                    continue
                if not lines[n - 1].strip():
                    problems.append(f"{rel}:{ln} -> L{n} target line is blank")
                addrs = set()
                if label.strip() != str(n):   # line-number label (e.g. [488152])
                    for am in LABEL_ADDR_RE.finditer(label):
                        tok = am.group(1) or am.group(2)
                        v = int(tok, 16)
                        if v != n and 0x401000 <= v < 0x7F3044:
                            addrs.add(v)
                if addrs:
                    stats["strong"] += 1
                    want = header_of[n]
                    if not any(enclosing(entries, a) == want for a in addrs):
                        got = sorted({hex(a) for a in addrs})
                        problems.append(
                            f"{rel}:{ln} label {got} not in target fn "
                            f"{hex(want) if want else '?'} (L{n})")
                else:
                    stats["weak"] += 1
        for m in STALE_RANGE_RE.finditer(text):
            if m.group(1) != CURRENT_RANGE_LAST:
                problems.append(f"{rel}: stale range C01–C{m.group(1)}")
        for m in STALE_TOTAL_RE.finditer(text):
            if int(m.group(1)) != CURRENT_TOTAL:
                problems.append(f"{rel}: stale total 共{m.group(1)}條")
        for m in STALE_MAIN_RE.finditer(text):
            if int(m.group(1)) != CURRENT_TOTAL:
                problems.append(f"{rel}: stale 主項總數 {m.group(1)}")
        for m in CLAIM_N_RE.finditer(text):
            claims.append((rel, "link-count", int(m.group(1).replace(",", ""))))
        for m in CLAIM_SW_RE.finditer(text):
            claims.append((rel, "strong-weak",
                           (int(m.group(1).replace(",", "")),
                            int(m.group(2).replace(",", "")))))

    for rel, kind, val in claims:
        if kind == "link-count":
            if val != stats["links"]:
                problems.append(f"{rel}: stale link-count claim {val} != live {stats['links']}")
        elif val != (stats["strong"], stats["weak"]):
            problems.append(f"{rel}: stale strong/weak claim {val} != live "
                            f"{stats['strong']}/{stats['weak']}")

    ok = not problems
    if args.json:
        print(json.dumps({"ok": ok, "stats": stats, "problems": problems},
                         ensure_ascii=False, indent=1))
    else:
        print("CA.exe.c link audit:")
        for k, v in stats.items():
            print(f"  {k}: {v}")
        for p in problems:
            print(f"  FLAG {p}")
        print("OK" if ok else f"FAILED ({len(problems)} problems)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
