#!/usr/bin/env python3
"""One-shot validation battery: run every audit twice, require byte-identical
outputs, then check the pinned input hashes.

Battery (each tool runs twice and the two outputs are compared byte-for-byte):
  * audit_packet_inventory.py (+ --json)  - review-ID sets and census cross-check
  * verify_packet_codecs.py               - 66 native/codec behaviour groups (unicorn)
  * audit_doc_addresses.py                - cited VA address resolution
  * audit_doc_offsets.py                  - cited struct offsets and constants
  * audit_c_links.py                      - CA.exe.c line links and stale totals
  * audit_doc_structure.py                - ID citations, F composition, table
                                            shape, class arithmetic, five-way
                                            vocabulary, completeness lint
  * audit_config_helpers.py             - hard-coded helper census re-derivation
  * audit_doc_claims.py                 - quantified-claim registry: every doc
                                          number restating a tool measurement
                                          must equal the live value
Finally SHA-256 of CA.exe / CA.exe.c must match the pinned values, and the
"`verify_packet_codecs` N 組" claim must equal the passing-group count.

Exit code 0 only when every run succeeds and every pair is identical.
Usage: python3 tools/run_all_audits.py [--skip-verify]
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PINNED = {
    "CA.exe": "f11287744a295710554eb480e221963443e6dd76002c7414a1e57d2eb7b0b14f",
    "CA.exe.c": "78786f2acc1a0fb887e5d9c229558f0257b58ead9b8fb22ffbc1c753b3eab2b3",
}

AUDITS = [
    ("inventory", ["tools/audit_packet_inventory.py"]),
    ("inventory-json", ["tools/audit_packet_inventory.py", "--json"]),
    ("addresses", ["tools/audit_doc_addresses.py"]),
    ("offsets", ["tools/audit_doc_offsets.py"]),
    ("c-links", ["tools/audit_c_links.py"]),
    ("structure", ["tools/audit_doc_structure.py"]),
    ("helpers", ["tools/audit_config_helpers.py"]),
    ("claims", ["tools/audit_doc_claims.py"]),
    ("manifest", ["tools/audit_vtable_manifest.py"]),
    ("ledger", ["tools/build_dispatch_ledger.py"]),
    ("c2s-coverage", ["tools/audit_c2s_coverage.py"]),
]
VERIFY = ("verify", ["tools/verify_packet_codecs.py"])


def ensure_unicorn():
    deps = Path("/tmp/bnb-deps")
    if not (deps / "unicorn").exists():
        subprocess.run([sys.executable, "-m", "pip", "install", "--target",
                        str(deps), "unicorn==2.1.4"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return deps


def run_twice(name, argv, env):
    outs = []
    codes = []
    for _ in range(2):
        p = subprocess.run([sys.executable] + argv, cwd=ROOT, env=env,
                           capture_output=True)
        outs.append(p.stdout)
        codes.append(p.returncode)
    identical = outs[0] == outs[1]
    ok = all(c == 0 for c in codes) and identical
    print(f"  {name:<14} exit={codes[0]}/{codes[1]} "
          f"{'IDENTICAL' if identical else 'DIFFER'}  "
          f"{'ok' if ok else 'FAIL'}")
    return ok, outs[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-verify", action="store_true")
    args = ap.parse_args()

    env = dict(os.environ)
    if not args.skip_verify:
        env["PYTHONPATH"] = str(ensure_unicorn()) + os.pathsep + env.get("PYTHONPATH", "")

    ok = True
    print("validation battery (each run twice, byte-compared):")
    for name, argv in AUDITS:
        rok, _ = run_twice(name, argv, env)
        ok = rok and ok
    if not args.skip_verify:
        vok, vout = run_twice(*VERIFY, env)
        ok = vok and ok
        # live cross-check: the doc claim "`verify_packet_codecs` N 組" must
        # equal the number of passing groups this run just produced.
        passed = vout.decode(errors="replace").count("passed")
        rx = re.compile(r"verify_packet_codecs` ([\d,]+) 組")
        sites, bad = 0, []
        for path in sorted((ROOT / "docs").glob("*.md")):
            for m in rx.finditer(path.read_text(errors="replace")):
                sites += 1
                if int(m.group(1).replace(",", "")) != passed:
                    bad.append(f"{path.name}: claim {m.group(0)} != live {passed}")
        vok2 = bool(sites) and not bad
        print(f"  verify-groups  live={passed} claim-sites={sites}  "
              f"{'ok' if vok2 else 'FAIL'}")
        for b in bad:
            print(f"    FLAG {b}")
        ok = ok and vok2

    print("pinned input hashes:")
    for fname, want in PINNED.items():
        got = hashlib.sha256((ROOT / fname).read_bytes()).hexdigest()
        good = got == want
        print(f"  {fname:<10} {got[:16]}…  {'ok' if good else 'MISMATCH != ' + want[:16] + '…'}")
        ok = ok and good

    print("BATTERY OK" if ok else "BATTERY FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
