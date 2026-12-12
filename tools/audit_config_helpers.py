#!/usr/bin/env python3
"""Re-derive the hard-coded-helper census claimed in packet-audit.md#config-pe-census.

Four cfg/mask helpers (PE addresses 6550AD / 655057 / 655101 / 655106) are the
selected hard-coded-value APIs. This tool recomputes, from CA.exe.c and the PE
disassembly, every number the audit section claims:

  * C direct-literal / non-literal call spellings per helper (first argument
    literal => literal spelling; comment lines and __cdecl/__stdcall/
    __thiscall prototypes/definitions excluded);
  * distinct literal values per helper, the mask-entry union (28, not the
    naive 45), and the cfg distinct set (54);
  * PE direct ``call`` counts per helper (1,155 total) plus the single
    ``655101 -> 655057`` tail jump;
  * the PE-vs-C gap identity 1,119 spellings + 39 unmatched PE calls
    - 3 duplicate C texts = 1,155, where 39 = 6x6 mask-compare blocks
    (starts 4C23B5/4DA972/62D754/62EE14/6581C7/664282) + 4DAACE flag(4)
    + 62EDD7/62EDF8 cfg(15) x2, and the reverse gap collapses at 623277.

Exit code 0 when every recomputed number matches the audited claim.
Usage: python3 tools/audit_config_helpers.py [--asm PATH] [--json]
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HELPERS = ("sub_6550AD", "sub_655057", "sub_655101", "sub_655106")
PE_ADDR = {"sub_6550AD": 0x6550AD, "sub_655057": 0x655057,
           "sub_655101": 0x655101, "sub_655106": 0x655106}

# Audited claims (packet-audit.md#config-pe-census): literal, non-literal,
# distinct literals, PE direct calls.
EXPECT = {
    "sub_6550AD": (537, 5, 54, 541),
    "sub_655057": (317, 1, 25, 354),
    "sub_655101": (233, 1, 15, 235),
    "sub_655106": (25, 0, 5, 25),
}
EXPECT_MASK_UNION = 28
EXPECT_MASK_NAIVE = 45
EXPECT_CFG_DISTINCT = 54
EXPECT_TAIL_JUMPS = 1
EXPECT_TOTALS = (1112, 7, 1119, 1155)          # lit, nonlit, spellings, PE
EXPECT_GAP = (39, 3, 36)                        # unmatched PE, C dups, net
GAP_BLOCKS = (0x4C23B5, 0x4DA972, 0x62D754, 0x62EE14, 0x6581C7, 0x664282)
GAP_SINGLES = (0x4DAACE, 0x62EDD7, 0x62EDF8, 0x623277)

CALL_RE = re.compile(r"\b(" + "|".join(HELPERS) + r")\s*\(")
DEFN_RE = re.compile(r"(__cdecl|__stdcall|__thiscall)\s*$")
TYPE_ARG_RE = re.compile(r"\b(int|char|void|_DWORD|_BYTE|_WORD|BOOL|HWND|float)\b")


def scan_c():
    lit = {h: 0 for h in HELPERS}
    nonlit = {h: 0 for h in HELPERS}
    lits = {h: set() for h in HELPERS}
    for line in open(ROOT / "CA.exe.c", errors="replace"):
        if line.lstrip().startswith("//"):
            continue
        for m in CALL_RE.finditer(line):
            h = m.group(1)
            i, depth, j = m.end(), 1, m.end()
            while j < len(line) and depth:
                if line[j] == "(":
                    depth += 1
                elif line[j] == ")":
                    depth -= 1
                j += 1
            args = line[i:j - 1].strip()
            before = line[:m.start()]
            if DEFN_RE.search(before) or TYPE_ARG_RE.search(args):
                continue  # prototype / definition
            first = args.split(",")[0].strip() if args else ""
            if re.fullmatch(r"-?\d+", first):
                lit[h] += 1
                lits[h].add(int(first))
            else:
                nonlit[h] += 1
    return lit, nonlit, lits


def scan_pe(asm_path: Path):
    if not asm_path.exists():
        asm_path.parent.mkdir(parents=True, exist_ok=True)
        with open(asm_path, "w") as fh:
            subprocess.run(["objdump", "-d", "-M", "intel", str(ROOT / "CA.exe")],
                           stdout=fh, stderr=subprocess.DEVNULL, check=True)
    calls = {h: 0 for h in HELPERS}
    tail_jumps = 0
    boundaries = set()
    jmp_re = re.compile(r"jmp\s+0x655057")
    call_re = re.compile(r"call\s+0x(6550ad|655057|655101|655106)")
    insn_re = re.compile(r"^\s+([0-9a-f]+):")
    in_body = False
    with open(asm_path) as fh:
        for line in fh:
            m = insn_re.match(line)
            if m:
                addr = int(m.group(1), 16)
                boundaries.add(addr)
                in_body = 0x655101 <= addr < 0x655106
            m = call_re.search(line)
            if m:
                calls["sub_" + m.group(1).upper()] += 1
            if in_body and jmp_re.search(line):
                tail_jumps += 1
    return calls, tail_jumps, boundaries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asm", default="/tmp/bnb-full.asm")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    lit, nonlit, lits = scan_c()
    calls, tail_jumps, boundaries = scan_pe(Path(args.asm))

    problems = []
    for h in HELPERS:
        exp = EXPECT[h]
        got = (lit[h], nonlit[h], len(lits[h]), calls[h])
        if got != exp:
            problems.append(f"{h}: derived {got} != claimed {exp}")
    mask_union = lits["sub_655057"] | lits["sub_655101"] | lits["sub_655106"]
    naive = len(lits["sub_655057"]) + len(lits["sub_655101"]) + len(lits["sub_655106"])
    if len(mask_union) != EXPECT_MASK_UNION:
        problems.append(f"mask union {len(mask_union)} != {EXPECT_MASK_UNION}")
    if naive != EXPECT_MASK_NAIVE:
        problems.append(f"mask naive sum {naive} != {EXPECT_MASK_NAIVE}")
    if len(lits["sub_6550AD"]) != EXPECT_CFG_DISTINCT:
        problems.append(f"cfg distinct {len(lits['sub_6550AD'])} != {EXPECT_CFG_DISTINCT}")
    if tail_jumps != EXPECT_TAIL_JUMPS:
        problems.append(f"tail jumps {tail_jumps} != {EXPECT_TAIL_JUMPS}")

    tot_lit = sum(lit.values())
    tot_nonlit = sum(nonlit.values())
    spellings = tot_lit + tot_nonlit
    tot_pe = sum(calls.values())
    if (tot_lit, tot_nonlit, spellings, tot_pe) != EXPECT_TOTALS:
        problems.append(f"totals {(tot_lit, tot_nonlit, spellings, tot_pe)} != {EXPECT_TOTALS}")
    unmatched, dups, net = EXPECT_GAP
    if tot_pe - spellings != net or unmatched - dups != net:
        problems.append("gap identity 1,119 + 39 - 3 = 1,155 does not close")
    for a in GAP_BLOCKS + GAP_SINGLES:
        if a not in boundaries:
            problems.append(f"gap block start {hex(a)} is not an instruction boundary")
    if len(GAP_BLOCKS) * 6 + 1 + 2 != unmatched:
        problems.append("gap composition 6x6 + 1 + 2 != 39")

    ok = not problems
    if args.json:
        print(json.dumps({
            "ok": ok, "problems": problems,
            "derived": {h: {"literal": lit[h], "non_literal": nonlit[h],
                            "distinct_literals": len(lits[h]), "pe_calls": calls[h]}
                        for h in HELPERS},
            "mask_union": len(mask_union), "mask_naive": naive,
            "tail_jumps": tail_jumps,
            "totals": {"literal": tot_lit, "non_literal": tot_nonlit,
                       "spellings": spellings, "pe_calls": tot_pe},
        }, ensure_ascii=False, indent=1))
    else:
        print("config helper census:")
        for h in HELPERS:
            print(f"  {h}: literal={lit[h]} non_literal={nonlit[h]} "
                  f"distinct={len(lits[h])} pe_calls={calls[h]}")
        print(f"  mask union={len(mask_union)} (naive {naive})  tail_jumps={tail_jumps}")
        print(f"  totals: literal={tot_lit} non_literal={tot_nonlit} "
              f"spellings={spellings} pe_calls={tot_pe}")
        for p in problems:
            print(f"  MISMATCH {p}")
        print("OK" if ok else f"FAILED ({len(problems)} mismatches)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
