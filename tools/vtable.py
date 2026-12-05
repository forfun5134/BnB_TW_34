"""把 CLobbyStage 的虚表槽解析成真实函数（自动展开 jmp thunk 与 ret-stub）。"""
import struct

D = open('CA.exe', 'rb').read()
BASE = 0x400000
SECS = ((0x1000, 0x3f2044, 0x1000, 0x3f3000),
        (0x3f4000, 0xc63f4, 0x3f4000, 0xc7000),
        (0x4bb000, 0xbc4c0, 0x4bb000, 0x17000))


def off(va):
    r = va - BASE
    for sva, vsz, ro, rs in SECS:
        if sva <= r < sva + max(vsz, rs):
            return ro + (r - sva)
    return None


def rd32(va):
    o = off(va)
    return struct.unpack_from('<I', D, o)[0]


def resolve(va, depth=0):
    """返回 (kind, target)。kind ∈ {'fn','stub'}"""
    if depth > 6:
        return ('fn', va)
    o = off(va)
    if o is None:
        return ('fn', va)
    b = D[o:o + 8]
    if b[0] == 0xE9:                       # jmp rel32
        rel = struct.unpack('<i', b[1:5])[0]
        return resolve(va + 5 + rel, depth + 1)
    if b[0] == 0xEB:                       # jmp rel8
        rel = struct.unpack('<b', b[1:2])[0]
        return resolve(va + 2 + rel, depth + 1)
    if b[0] == 0xC3:                       # ret
        return ('stub', va)
    if b[0] == 0xC2:                       # ret imm16
        return ('stub', va)
    return ('fn', va)


def slot_fn(table, idx):
    return resolve(rd32(table + 4 * idx))


# CLobbyStage 主虚表（this[0]）；sub_4E1393 位于槽 100 之前的 95？
CLOBY = 0x809450
if __name__ == '__main__':
    print('slot0', hex(rd32(CLOBY)))
    for off_ in (188, 192, 196, 200, 212, 216, 220, 224, 236, 244, 252, 304, 312, 316, 324):
        i = off_ // 4
        kind, tgt = slot_fn(CLOBY, i)
        print(f'off {off_:3d} slot {i:2d} -> {kind} {tgt:#x}')
