#!/usr/bin/env python3
"""Audit struct offsets and small constants cited in docs/*.md.

Companion to audit_doc_addresses.py (which checks 5-8 digit address tokens):
this tool checks the remaining citation classes -

  * ``+N`` / ``+0xN`` struct offsets. Two source conventions are accepted,
    because the corpus mixes byte offsets (``stage+10476`` = PE displacement
    ``0x28ec``) and dword-index offsets (``*(this+2619)`` as in CA.exe.c):
    pass when the byte value appears as an asm operand displacement, or when
    CA.exe.c carries the decimal index form or the hex literal.
  * ``0xN`` constants with 2-4 hex digits (wire opcodes, checksums, strides):
    pass when the value appears in the asm operands or in CA.exe.c hex
    literals (leading-zero forms normalised).

Pure decimal counts/strides without a ``+`` marker are out of scope.
Exit code 0 when every cited offset/constant resolves.
Usage: python3 tools/audit_doc_offsets.py [--asm PATH] [--json]
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_CONTEXTS = (
    re.compile(r"CA\.exe\.c#L\d+"),
    re.compile(r"\[[0-9A-Fa-f]{5,8}\]\([^)]*\)"),
)

OFFSET_RE = re.compile(r"(?<![0-9A-Za-z_])\+(0x[0-9A-Fa-f]{1,6}|[0-9]{1,7})(?![0-9A-Za-z_])")
CONST_RE = re.compile(r"(?<![0-9A-Za-z_.])0x([0-9A-Fa-f]{2,4})(?![0-9A-Fa-f])")

# Documented expected-fail test vectors (C48 negative controls, cited in the register).
ALLOWLIST = {
    "+99991": "negative control (C48): deliberately bogus offset",
    "0xdead": "negative control (C48): deliberately bogus constant",
}


def load_asm_hex(asm_path: Path):
    if not asm_path.exists():
        asm_path.parent.mkdir(parents=True, exist_ok=True)
        with open(asm_path, "w") as fh:
            subprocess.run(["objdump", "-d", "-M", "intel", str(ROOT / "CA.exe")],
                           stdout=fh, stderr=subprocess.DEVNULL, check=True)
    vals = set()
    imm_re = re.compile(r"0x([0-9a-f]+)")
    with open(asm_path) as fh:
        for line in fh:
            for m in imm_re.finditer(line):
                vals.add(int(m.group(1), 16))
    return vals


def load_c_literals():
    hexes, pluses = set(), set()
    hx = re.compile(r"0x([0-9A-Fa-f]+)")
    pl = re.compile(r"\+\s*(\d{1,7})")
    with open(ROOT / "CA.exe.c", errors="replace") as fh:
        for line in fh:
            for m in hx.finditer(line):
                hexes.add(int(m.group(1), 16))
            for m in pl.finditer(line):
                pluses.add(int(m.group(1)))
    return hexes, pluses


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asm", default="/tmp/bnb-full.asm")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    asm_vals = load_asm_hex(Path(args.asm))
    c_hex, c_plus = load_c_literals()

    stats = {"offsets": 0, "offsets_ok": 0, "consts": 0, "consts_ok": 0}
    flagged = []
    for path in sorted((ROOT / "docs").glob("*.md")):
        for ln, raw in enumerate(path.read_text(errors="replace").splitlines(), 1):
            line = raw
            for pat in SKIP_CONTEXTS:
                line = pat.sub(" ", line)
            for m in OFFSET_RE.finditer(line):
                tok = m.group(1)
                v = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
                stats["offsets"] += 1
                if ("+" + tok).lower() in ALLOWLIST:
                    stats["allowlisted"] = stats.get("allowlisted", 0) + 1
                elif v in asm_vals or v in c_plus or v in c_hex:
                    stats["offsets_ok"] += 1
                else:
                    flagged.append((str(path.relative_to(ROOT)), ln, "+" + tok, "offset-unresolved"))
            for m in CONST_RE.finditer(line):
                tok = m.group(1)
                v = int(tok, 16)
                stats["consts"] += 1
                if ("0x" + tok).lower() in ALLOWLIST:
                    stats["allowlisted"] = stats.get("allowlisted", 0) + 1
                elif v in asm_vals or v in c_hex:
                    stats["consts_ok"] += 1
                else:
                    flagged.append((str(path.relative_to(ROOT)), ln, "0x" + tok, "const-unresolved"))

    ok = not flagged
    if args.json:
        print(json.dumps({"ok": ok, "stats": stats, "flagged": flagged},
                         ensure_ascii=False, indent=1))
    else:
        print("docs offset/const audit:")
        for k, v in stats.items():
            print(f"  {k}: {v}")
        for f in flagged:
            print(f"  FLAG {f[0]}:{f[1]} {f[2]} ({f[3]})")
        print("OK" if ok else f"FAILED ({len(flagged)} unresolved)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
