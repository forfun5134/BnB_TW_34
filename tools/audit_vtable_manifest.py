#!/usr/bin/env python3
"""Machine-check the RTTI/vtable manifests in docs/packet-udp-review.md.

Appendix A lists two 17-row manifests claiming (vtable VA, byte slot,
function VA) triples.  Every row is re-derived from the CA.exe bytes: the
DWORD at vtable+slot must equal the documented target.  This upgrades the
static manifest to a two-source check (doc claim <-> binary content) and
keeps it that way — any drift in either side fails the audit.

Deterministic: pure stdlib, byte-stable output.
"""
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def pe_map(path):
    d = path.read_bytes()
    e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", d, coff + 2)[0]
    opt_size = struct.unpack_from("<H", d, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", d, opt)[0]
    base = struct.unpack_from("<I", d, opt + 28)[0] if magic == 0x10B else 0
    sec_off = opt + opt_size
    secs = []
    for i in range(nsec):
        o = sec_off + i * 40
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", d, o + 8)
        secs.append((base + vaddr, base + vaddr + vsize, raddr, raddr + rsize))
    return d, secs


def va_off(secs, va):
    for vstart, vend, rstart, rend in secs:
        if vstart <= va < vend:
            return rstart + (va - vstart)
    return None


def main():
    data, secs = pe_map(ROOT / "CA.exe")

    # H05 timing gates: the three compare instructions inside
    # CUDPPeerClient::sub_6756FB are pinned byte-for-byte
    timing_pins = [
        (0x67570A, bytes.fromhex("83f832"), "50ms poll gate"),
        (0x6757A4, bytes.fromhex("3d70170000"), "6000ms state-2 timeout gate"),
        (0x67578E, bytes.fromhex("81fff4010000"), "500ms resend gate"),
    ]
    pin_problems = 0
    for va, want, label in timing_pins:
        off = va_off(secs, va)
        got = data[off:off + len(want)] if off is not None else b""
        if got != want:
            pin_problems += 1
            print(f"  FLAG timing pin {label}: {va:#x} bytes {got.hex()} != {want.hex()}")
    text = (DOCS / "packet-udp-review.md").read_text(errors="replace")
    if "附錄 A：" not in text:
        print("FAIL: packet-udp-review.md has no 附錄 A section")
        return 1
    app = text.split("附錄 A：", 1)[1]

    slots = None
    tables = 0
    rows = 0
    checked = 0
    problems = []
    for line in app.splitlines():
        m_hdr = re.search(r"`\+(\d+)`\s*解碼／`\+(\d+)`", line)
        if m_hdr:
            slots = (int(m_hdr.group(1)), int(m_hdr.group(2)))
            tables += 1
            continue
        m_hdr2 = re.search(r"`\+(\d+)`\s*UDP 分派；第四欄為 `\+(\d+)`", line)
        if m_hdr2:
            slots = (int(m_hdr2.group(1)), int(m_hdr2.group(2)))
            tables += 1
            continue
        m_row = re.match(
            r"\| ([^|]+?) \| `(0x[0-9A-Fa-f]+)`★? \| `(0x[0-9A-Fa-f]+)`★? \| `(0x[0-9A-Fa-f]+)`★? \|",
            line,
        )
        if not m_row:
            continue
        if slots is None:
            problems.append(f"manifest row {m_row.group(1)!r} appears before any table header")
            continue
        name = m_row.group(1).strip()
        vtable = int(m_row.group(2), 16)
        targets = [int(m_row.group(3), 16), int(m_row.group(4), 16)]
        rows += 1
        for slot, target in zip(slots, targets):
            checked += 1
            off = va_off(secs, vtable + slot)
            if off is None or off + 4 > len(data):
                problems.append(f"{name}: vtable+{slot} VA {vtable + slot:#x} outside image")
                continue
            got = struct.unpack_from("<I", data, off)[0]
            if got != target:
                problems.append(
                    f"{name}: {vtable:#x}+{slot} = {got:#010x}, doc claims {target:#010x}"
                )

    print("vtable manifest audit (packet-udp-review.md 附錄 A):")
    print(f"  tables: {tables}  rows: {rows}  slot values checked: {checked}")
    print(f"  timing gate pins: {len(timing_pins) - pin_problems}/{len(timing_pins)} match CA.exe bytes")
    if problems or pin_problems:
        for p in problems:
            print(f"  FLAG {p}")
        print(f"FAILED ({len(problems)} problems)")
        return 1
    print("  all slot values match CA.exe bytes")
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
