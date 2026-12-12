#!/usr/bin/env python3
"""Audit every absolute address cited in docs/*.md against the PE image.

Three-way cross-check (doc text -> PE sections -> disassembly):
  * code-range tokens (VA inside .text) must be an instruction boundary,
    a direct call/jmp target, or a named function in CA.exe.c (sub_XXXXXX).
    (objdump linear sweep desyncs across embedded data in .text, so a bare
    boundary check alone yields false positives; call targets and the C
    listing are the authority.)
  * data-range tokens (VA inside .rdata/.data/STLPORT_/.rsrc) must appear in
    the disassembly as an operand (mem or immediate).
  * documented non-VA conventions are recognised by context: file offsets
    (``file 0x...``), objdump range endpoints (``--start-address=/--stop-address=``
    and ``0xAAA–0xBBB`` span ends).
  * known phantoms recorded in the register (C46 erratum) are allow-listed.

Exit code 0 when every cited address resolves or is allow-listed.
Usage: python3 tools/audit_doc_addresses.py [--asm PATH] [--json]
Default asm cache: /tmp/bnb-full.asm (regenerated with objdump when missing).
"""
import argparse
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Addresses that are cited on purpose but are not PE virtual addresses, or are
# documented phantoms. Key = lowercase hex without 0x prefix.
ALLOWLIST = {
    "45f112": "documented phantom (C46): mid-instruction address, cited in erratum text",
    "50a4e2": "documented phantom (C46): mid-instruction address, cited in erratum text",
    "488152": "CA.exe.c line number (C32 link label and C46 erratum text), not a VA",
}

SKIP_CONTEXTS = (
    re.compile(r"CA\.exe\.c#L\d+"),           # C line-number links
    re.compile(r"\[[0-9A-Fa-f]{5,8}\]\([^)]*\)"),  # markdown link labels
)

TOK_RE = re.compile(r"(?<![0-9A-Za-z_+#.\-])(?:0x)?([0-9A-Fa-f]{5,8})(?![0-9A-Fa-fx])")
RANGE_END_RE = re.compile(r"[–—]\s*0x?$")
STOP_ADDR_RE = re.compile(r"--(?:start|stop)-address=0x?$")
FILE_OFF_RE = re.compile(r"[Ff]ile\s*`?0x?$")


def pe_sections(path: Path):
    d = path.read_bytes()
    e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", d, coff + 2)[0]
    opt_size = struct.unpack_from("<H", d, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", d, opt)[0]
    base = struct.unpack_from("<I", d, opt + 28)[0] if magic == 0x10B else 0
    sec_off = opt + opt_size
    out = []
    for i in range(nsec):
        o = sec_off + i * 40
        name = d[o:o + 8].rstrip(b"\0").decode(errors="replace")
        vsize, vaddr, _rsize, _raddr = struct.unpack_from("<IIII", d, o + 8)
        out.append((name, base + vaddr, base + vaddr + vsize))
    return out


def load_asm(asm_path: Path):
    if not asm_path.exists():
        asm_path.parent.mkdir(parents=True, exist_ok=True)
        with open(asm_path, "w") as fh:
            subprocess.run(["objdump", "-d", "-M", "intel", str(ROOT / "CA.exe")],
                           stdout=fh, stderr=subprocess.DEVNULL, check=True)
    boundaries, targets, mentions = set(), set(), set()
    insn_re = re.compile(r"^\s+([0-9a-f]+):")
    tgt_re = re.compile(r"(?:call|jmp)\s+0x([0-9a-f]+)")
    imm_re = re.compile(r"0x([0-9a-f]{5,8})")
    with open(asm_path) as fh:
        for line in fh:
            m = insn_re.match(line)
            if m:
                boundaries.add(int(m.group(1), 16))
            m = tgt_re.search(line)
            if m:
                targets.add(int(m.group(1), 16))
            for m in imm_re.finditer(line):
                mentions.add(int(m.group(1), 16))
    return boundaries, targets, mentions


def load_c_functions():
    fns = set()
    name_re = re.compile(r"\bsub_([0-9A-Fa-f]{5,8})\b")
    with open(ROOT / "CA.exe.c", errors="replace") as fh:
        for line in fh:
            for m in name_re.finditer(line):
                fns.add(int(m.group(1), 16))
    return fns


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asm", default="/tmp/bnb-full.asm")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    secs = pe_sections(ROOT / "CA.exe")
    boundaries, targets, asm_mentions = load_asm(Path(args.asm))
    c_fns = load_c_functions()

    def region(v):
        for name, a, b in secs:
            if a <= v < b:
                return name
        return None

    stats = {"tokens": 0, "code_ok": 0, "data_ok": 0, "non_va": 0, "allowlisted": 0, "out_of_image": 0}
    flagged = []
    for path in sorted((ROOT / "docs").glob("*.md")):
        for ln, raw in enumerate(path.read_text(errors="replace").splitlines(), 1):
            line = raw
            for pat in SKIP_CONTEXTS:
                line = pat.sub(" ", line)
            for m in TOK_RE.finditer(line):
                tok = m.group(1)
                v = int(tok, 16)
                stats["tokens"] += 1
                start = m.start(1)
                pre = line[max(0, start - 24):start]
                post = line[m.end(1):m.end(1) + 24]
                if RANGE_END_RE.search(pre) or STOP_ADDR_RE.search(pre) or FILE_OFF_RE.search(pre):
                    stats["non_va"] += 1
                    continue
                reg = region(v)
                if reg is None:
                    stats["out_of_image"] += 1
                    continue
                if tok.lower() in ALLOWLIST:
                    stats["allowlisted"] += 1
                    continue
                if reg == ".text":
                    if v in boundaries or v in targets or v in c_fns:
                        stats["code_ok"] += 1
                    else:
                        flagged.append((str(path.relative_to(ROOT)), ln, tok, "code-not-resolved"))
                else:
                    if v in asm_mentions:
                        stats["data_ok"] += 1
                    else:
                        flagged.append((str(path.relative_to(ROOT)), ln, tok, "data-no-asm-mention"))

    ok = not flagged
    if args.json:
        print(json.dumps({"ok": ok, "stats": stats, "flagged": flagged},
                         ensure_ascii=False, indent=1))
    else:
        print("docs address audit:")
        for k, v in stats.items():
            print(f"  {k}: {v}")
        for f in flagged:
            print(f"  FLAG {f[0]}:{f[1]} {f[2]} ({f[3]})")
        print("OK" if ok else f"FAILED ({len(flagged)} unresolved)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
