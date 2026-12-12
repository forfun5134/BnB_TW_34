"""Offline regression for the supplied CA.exe PE32 (no network or full Client).

Requires Python 3.9+ and Unicorn 2.1.4. Use ordinary Python, not -O.
"""
if not __debug__:
    raise SystemExit("This verifier uses assertions. Run it without -O/PYTHONOPTIMIZE.")

import hashlib
import random
import struct as st
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, UC_PROT_NONE, UC_PROT_READ
from unicorn.x86_const import (
    UC_X86_REG_EAX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_ESP,
)
root = Path(__file__).resolve().parents[1]
b = (root / 'CA.exe').read_bytes()
assert hashlib.sha256(b).hexdigest() == 'f11287744a295710554eb480e221963443e6dd76002c7414a1e57d2eb7b0b14f'
p=st.unpack_from('<I',b,60)[0]; num=st.unpack_from('<H',b,p+6)[0]; opt=st.unpack_from('<H',b,p+20)[0]; image=st.unpack_from('<I',b,p+52)[0]; size=st.unpack_from('<I',b,p+80)[0]
u=Uc(UC_ARCH_X86,UC_MODE_32); u.mem_map(image,size)
for i in range(num):
 sec=p+24+opt+40*i; virt,va,n,off=st.unpack_from('<4I',b,sec+8)
 if n: u.mem_write(image+va,b[off:off+n])
S=0x10000000; u.mem_map(S,0x20000); end=S+0x100; s1=S+0x300; s2=S+0x500; p1=S+0x1000; p2=S+0x2000; wire=S+0x3000; raw=S+0x5000; vt=S+0x8000; dummy=S+0x9000
u.mem_write(vt+16,st.pack('<I',dummy)); u.mem_write(dummy,bytes.fromhex('b8 01 00 00 00 c2 04 00'))
def call(addr, *args, this=0, stop_at=end, stack_top=S + 0x18000, budget=1000000):
    sp = stack_top
    u.mem_write(sp, st.pack(f'<{len(args) + 1}I', end, *(x & 0xFFFFFFFF for x in args)))
    u.reg_write(UC_X86_REG_ESP, sp)
    u.reg_write(UC_X86_REG_ECX, this)
    u.emu_start(addr, end, count=budget)
    actual = u.reg_read(UC_X86_REG_EIP)
    assert actual == stop_at, (f'0x{addr:X}', f'stopped at 0x{actual:X}', f'expected 0x{stop_at:X}')
    return u.reg_read(UC_X86_REG_EAX), u.reg_read(UC_X86_REG_EDX)
def enc(buf,k):
 t=k^0x53351d9c; prev=0; n=len(buf)//4; out=bytearray()
 for i in range(n):
  w=int.from_bytes(buf[4*i:4*i+4],'little'); out.extend((w^prev^t).to_bytes(4,'little')); prev=w; t=(t-1674226915)&0xffffffff
 tail=prev if n else t
 return bytes(out)+bytes(a^c for a,c in zip(buf[4*n:],tail.to_bytes(4,'little')))
def crc(buf,k,bits,poly):
 m=(1<<bits)-1; k &= m
 for a in buf:
  k ^= a << (bits-8)
  for _ in range(8): k=((k<<1) ^ (poly if k>>(bits-1) else 0)) & m
 return k
def blob(buf):
 out=bytearray(); sizes=(4,2,1); masks={4:0x96ca5395,2:0xa569,1:0x5a}
 for n in sizes:
  while len(buf)>=n:
   out.extend((int.from_bytes(buf[:n],'little')^masks[n]).to_bytes(n,'big')); buf=buf[n:]
 return bytes(out)
for target,mask in [(0x6f2750,0),(0x6f2a20,0x71b18589)]:
 u.mem_write(p1,bytes.fromhex('1234567887654321')); eax,edx=call(target,p1); assert (edx<<32|eax)==(0x1234567887654321^mask)
r=random.Random(20261205)
for n in range(68):
 for k in (0,40,43,0x89abcdef):
  v=r.randbytes(n); u.mem_write(p1,v or bytes(1)); call(0x720f10,p1,p2,n,k); c=bytes(u.mem_read(p2,n)) if n else b''; assert c==enc(v,k)
  call(0x720fb0,p2,raw,n,k); assert not n or bytes(u.mem_read(raw,n))==v
  assert call(0x6f2400,k,p1,n)[0]==crc(v,k,32,0x04c11db7)
  assert call(0x6f2590,k,p1,n)[0]&255==crc(v,k,8,7)
  call(0x6f2900,p2,p1,n); c=bytes(u.mem_read(p2,n)) if n else b''; assert c==blob(v)
  call(0x6f2ab0,raw,p2,n); assert not n or bytes(u.mem_read(raw,n))==v
for base in (False,True):
 for mode in range(4):
  for n in range(2,39):
   data=r.randbytes(n); k=40; offset=(2 if base else 1); lenwidth=(4 if mode==3 else 2); overhead=(4 if mode==1 else (1 if mode else 0)); total=offset+lenwidth+len(data)+overhead
   u.mem_write(s1,st.pack('<8I',vt,0,4096,p1,0,0,len(data),mode)); u.mem_write(s2,st.pack('<9I',vt,0,4096,p2,0,0,0,0,mode)); u.mem_write(p1,data); u.mem_write(wire,bytes([0xa5])*total)
   assert call(0x721230 if base else 0x721e00,wire,total,0,0,k,this=s1)[0]==1
   length=(len(data)^(0x96ca5395 if mode==3 else (0xa569 if mode else 0))).to_bytes(lenwidth,'big'); body=enc(data,k) if mode else data
   ch=crc(data,k,8*overhead,{1:7,4:0x04c11db7}.get(overhead,0)).to_bytes(overhead,'big') if overhead else b''
   want=bytes([0xa5])*offset+length+body+ch
   assert bytes(u.mem_read(wire,total))==want
   assert call(0x7219d0 if base else 0x722560,wire,total,this=s2)[0]==total
   result=call(0x7217c0 if base else 0x722370,wire,total,0,0,k,this=s2)[0]
   assert result == 1, (base, mode, n, ch.hex(), result)
   assert bytes(u.mem_read(p2,n))==data
  print('paired mode passed', ('base' if base else 'connect'), mode, 37)
def verify_frame_size_boundaries():
    """Valid, allocated frames beyond the small-vector baseline."""
    mem = 0x10A00000
    source, dest, frame = (mem + off for off in (0, 0x11000, 0x22000))
    send_obj, recv_obj = mem + 0x33000, mem + 0x33100
    private_vt, accept = mem + 0x33200, mem + 0x33300
    count = 0
    u.mem_map(mem, 0x34000)
    try:
        u.mem_write(private_vt + 16, st.pack('<I', accept))
        u.mem_write(accept, bytes.fromhex('b8 01 00 00 00 c2 04 00'))
        for base, (write, length, read) in enumerate(((0x721E00, 0x722560, 0x722370),
                                                       (0x721230, 0x7219D0, 0x7217C0))):
            for degree, lengths in enumerate(((0x7FFF, 0x8000, 0xFFFF),) * 3 + ((0xFFFF, 0x10000),)):
                for n in lengths:
                    data = bytes(range(256)) * (n // 256) + bytes(range(n % 256))
                    overhead = (0, 4, 1, 1)[degree]
                    lw = 4 if degree == 3 else 2
                    head = 1 + base
                    total = head + lw + n + overhead
                    u.mem_write(source, data)
                    u.mem_write(frame, b'\xA5' * total)
                    u.mem_write(send_obj, st.pack('<8I', private_vt, 0, 0x11000, source, 0, 0, n, degree))
                    u.mem_write(recv_obj, st.pack('<9I', private_vt, 0, 0x11000, dest, 0, 0, 0, 0, degree))
                    # Independent full-frame reference, using keys near the 32-bit counter wrap.
                    k = 0xFFFFFFFE if n % 2 else 1
                    mask = (0, 0xA569, 0xA569, 0x96CA5395)[degree]
                    expected = b'\xA5' * head + (n ^ mask).to_bytes(lw, 'big')
                    expected += enc(data, k) if degree else data
                    if overhead:
                        expected += crc(data, k, 8 * overhead, 7 if overhead == 1 else 0x04C11DB7).to_bytes(overhead, 'big')
                    assert call(write, frame, total, 0, 0, k, this=send_obj)[0] == 1
                    assert bytes(u.mem_read(frame, total)) == expected
                    assert call(length, frame, total, this=recv_obj)[0] == total
                    assert call(read, frame, total, 0, 0, k, this=recv_obj)[0] == 1
                    assert bytes(u.mem_read(dest, n)) == data
                    count += 1
    finally:
        u.mem_unmap(mem, 0x34000)
    print(f'native frame size boundaries passed ({count} Base/Connect round trips; allocated buffers)')


verify_frame_size_boundaries()


def verify_string_size_boundaries():
    mem = 0x10A00000
    tx, rx, text, decoded = (mem + off for off in (0, 0x100, 0x200, 0x300))
    src, wire_buf, alloc_buf = (mem + off for off in (0x1000, 0xA000, 0x13000))
    hooks, allocations = [], []

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def alloc(*_):
        sp = u.reg_read(UC_X86_REG_ESP)
        requested = get(get(sp + 4))
        assert not allocations and 0x7FFF <= requested <= 0x9000, requested
        allocations.append(requested)
        u.reg_write(UC_X86_REG_EAX, alloc_buf)
        u.reg_write(UC_X86_REG_ESP, sp + 4)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    u.mem_map(mem, 0x31000)
    u.mem_map(0, 0x1000)
    u.mem_write(0, b'\xFF' * 4)
    try:
        hooks.append(u.hook_add(UC_HOOK_CODE, alloc, begin=0x401589, end=0x401589))
        paths = ((0x818EB4, 0x720AD0, 0x7236A0, None),
                 (0x818EB4, 0x720AF0, 0x723300, 0x10203040),
                 (0x827A34, 0x720E10, 0x723760, None),
                 (0x827A34, 0x720E30, 0x723570, 0x89ABCDEF))
        for vtable, writer, reader, key in paths:
            for degree in range(4):
                for n in (0, 7, 0x7FFF, 0x8000):
                    allocations.clear()
                    data = (b'A\0B\xE3' * 8192)[:n]
                    u.mem_write(src, data + b'\0')
                    u.mem_write(text, st.pack('<6I', src, 0, 0, 0, src + n, src + n + 1))
                    u.mem_write(tx, st.pack('<8I', vtable, 0, 0x9000, wire_buf, 0, 0, 1, degree))
                    u.mem_write(wire_buf, b'\xEE')
                    expected_len = n if n <= 0x7FFF else 0
                    encoded = data[:expected_len]
                    if key is not None:
                        encoded = enc(encoded, key)  # includes degree zero
                    elif degree:
                        encoded = blob(encoded)
                    expected = st.pack('>H', expected_len ^ (0xA569 if degree else 0)) + encoded
                    result = call(writer, text, *((key,) if key is not None else ()), this=tx)[0]
                    assert result == len(expected) and get(tx + 24) == 1 + result
                    assert bytes(u.mem_read(wire_buf, 1 + result)) == b'\xEE' + expected
                    u.mem_write(rx, st.pack('<9I', 0, 0, 0x9000, wire_buf, 0, 0, 1 + result, 1, degree))
                    if key is None:
                        call(reader, decoded, this=rx, stack_top=mem + 0x30000)
                        assert get(rx + 28) == 1 + result
                    else:
                        u.mem_write(decoded, st.pack('<6I', 0, 0, 0, 0, decoded, decoded + 16))
                        assert call(reader, 1, decoded, key, this=rx, stack_top=mem + 0x30000)[0] == result
                        assert get(rx + 28) == 1  # offset reader; caller advances its cursor
                    def check_decoded():
                        ptr = decoded if get(decoded + 20) == decoded + 16 else get(decoded)
                        assert get(decoded + 16) == ptr + expected_len
                        assert bytes(u.mem_read(ptr, expected_len + 1)) == data[:expected_len] + b'\0'

                    check_decoded()
                    if key is not None:
                        sequential = 0x723720 if vtable == 0x818EB4 else 0x7237E0
                        assert call(sequential, decoded, key, this=rx, stack_top=mem + 0x30000)[0] == result
                        assert get(rx + 28) == 1 + result
                        check_decoded()
    finally:
        for handle in hooks:
            u.hook_del(handle)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x31000)
    print('native Base/Connect string boundaries passed (64 ordinary/keyed cases, embedded NUL)')


verify_string_size_boundaries()

print('primitive cases',68*4)
print('ASCII 123456789 CRCs',hex(crc(b'123456789',0,8,7)),hex(crc(b'123456789',0,32,0x04c11db7)))
for mode,data in [(2,bytes.fromhex('a52559')), (3,bytes.fromhex('a52559')),(3,bytes.fromhex('a567')),(1,bytes.fromhex('a52559'))]:
 print('example',mode,data.hex(),enc(data,40).hex(),hex(crc(data,40,8,7)),hex(crc(data,40,32,0x04c11db7)))
def verify_smart_stream_and_ssd():
    """Native zlib/stream and SSD wrappers, with isolated heap and file I/O."""
    mem = 0x10D00000
    tx, rx, output, stream, name, data, buf, stubs, heap = (
        mem + off for off in (0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x1000, 0x2000, 0x4000)
    )
    cache = heap_end = mem + 0x300000
    live, hooks = {}, []
    bump = heap
    file_data = bytearray()
    position, handle, calls = 0, 0x51, []
    mode, file_open = None, False
    active_boot_name, write_boot = None, False
    boot_files, denied_boot = {}, set()

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def args(n):
        sp = u.reg_read(UC_X86_REG_ESP)
        return st.unpack(f'<{n}I', u.mem_read(sp + 4, 4 * n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def reserve(size):
        nonlocal bump
        start = bump
        bump += (max(1, size) + 15) & ~15
        assert bump <= heap_end, size
        live[start] = size
        u.mem_write(start, bytes(max(size, 1)))
        return start

    def forget(ptr):
        if ptr:
            del live[ptr]

    def create():
        nonlocal file_open, position, active_boot_name, write_boot
        filename, access, share, security, disposition, attrs, template = args(7)
        assert not file_open and (security, attrs, template) == (0, 0x80, 0)
        if mode == 'bootstrap':
            path = bytes(u.mem_read(filename, 20)).split(b'\0', 1)[0]
            assert path in (b'multisvr.ssd', b'multisvrn.ssd', b'csysstr.ssd', b'csysqstr.ssd',
                            b'fxdynimginfo.ssd', b'filterstr.ssd')
            write_boot = access == 0x40000000
            assert (access, share, disposition) == ((0x40000000, 0, 2) if write_boot else (0x80000000, 1, 3))
            calls.append(('boot-open', path, 'write' if write_boot else 'read'))
            if (write_boot and path in denied_boot) or (not write_boot and path not in boot_files):
                active_boot_name = None
                ret(28, 0xFFFFFFFF)
                return
            active_boot_name, position, file_open = path, 0, True
            file_data[:] = b'' if write_boot else boot_files[path]
            ret(28, handle)
            return
        assert filename in (name, cache + 72728)
        assert bytes(u.mem_read(filename, 1)) == (b'i' if filename == name else b'c')
        expected = (0x40000000, 0, 2) if mode in ('write', 'denied') else (0x80000000, 1, 3)
        assert (access, share, disposition) == expected
        calls.append('open')
        if mode in ('missing', 'denied'):
            ret(28, 0xFFFFFFFF)
            return
        if mode == 'write':
            file_data.clear()
        position = 0
        file_open = True
        ret(28, handle)

    def transfer(writing):
        nonlocal position
        fd, ptr, length, actual, overlapped = args(5)
        assert file_open and fd == handle and overlapped == 0
        calls.append(('write' if writing else 'read', length))
        if writing:
            assert (mode == 'write' or mode == 'bootstrap' and write_boot) and position == len(file_data)
            file_data.extend(u.mem_read(ptr, length))
        else:
            assert (mode == 'read' or mode == 'bootstrap' and not write_boot) and position + length <= len(file_data)
            u.mem_write(ptr, bytes(file_data[position:position + length]))
        position += length
        put(actual, length)
        ret(20, 1)

    def seek():
        nonlocal position
        fd, delta, high, whence = args(4)
        assert file_open and fd == handle and high == 0 and whence in (0, 2)
        position = (len(file_data) if whence == 2 else 0) + delta
        calls.append(('seek', position))
        ret(16, position)

    def close():
        nonlocal file_open, active_boot_name
        assert file_open and args(1) == (handle,)
        if active_boot_name is not None:
            if write_boot:
                boot_files[active_boot_name] = bytes(file_data)
            active_boot_name = None
        file_open = False
        calls.append('close')
        ret(4, 1)

    def realloc():
        ptr, size = args(2)
        assert ptr == 0
        ret(value=reserve(size))

    def copy_ascii_name():
        dst, src, count = args(3)
        text = bytes(u.mem_read(src, 16)).split(b'\0', 1)[0]
        assert count == 32 and len(text) < 16 and text.isascii()
        u.mem_write(dst, text.ljust(count, b'\0'))
        ret(value=dst)

    def input_clear():
        forget(get(stream + 8))
        u.mem_write(stream, bytes(32))

    def verify_inner(document, stamp):
        assert get(stream + 12) == len(document) and get(stream + 20) == stamp
        assert not document or bytes(u.mem_read(get(stream + 8), len(document))) == document
        assert get(stream + 16) == 0
        if document:
            assert call(0x724A70, this=stream)[0] == 0x12345678
            text = call(0x724C30, stream + 0x40, this=stream)[0]
            ptr = text if get(text + 20) == text + 16 else get(text)
            assert get(text + 16) - ptr == len(document) - 8
            assert bytes(u.mem_read(ptr, len(document) - 7)) == document[8:] + b'\0'
            # Native std::string's destructor uses the CRT, not the stream heap model.
            call(0x402362, this=text)
            assert get(stream + 16) == len(document)

    imports = ((0x7F4214, create), (0x7F41FC, lambda: transfer(True)),
               (0x7F4204, lambda: transfer(False)), (0x7F419C, seek), (0x7F4278, close))
    saved = {address: get(address) for address, _ in imports}
    saved.update((address, get(address)) for address in (0x921760, 0x7F4624, 0x8D1928, 0x8D89F4, 0x8D2A28, 0x921774, 0x967B60))
    u.mem_map(mem, 0x325000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for i, (address, fn) in enumerate(imports):
            stub = stubs + i * 4
            put(address, stub)
            hook(stub, fn)
        hook(0x6B6779, lambda: ret(value=reserve(args(1)[0])))
        hook(0x6B740A, realloc)
        hook(0x6E1430, lambda: ret(value=reserve(args(3)[1] * args(3)[2])))
        hook(0x6B6627, lambda: (forget(args(1)[0]), ret()))
        hook(0x401589, lambda: ret(value=reserve(get(args(1)[0]))))
        hook(0x4015A6, lambda: (forget(args(1)[0]), ret()))
        u.mem_write(name, b'isolation.ssd\0')
        for value, expected_mode in ((None, 0), (b'A\0BC', 0), (b'X' * 14, 0),
                                     (b'X' * 15, 1), (b'Compress\0me' * 32, 1)):
            document = b'' if value is None else st.pack('<2I', 0x12345678, len(value)) + value
            u.mem_write(output, bytes(36))
            u.mem_write(data, document + b'\xCC')
            put(output + 8, data)
            put(output + 12, len(document))
            put(output + 16, 0x800)
            call(0x7239D0, this=output)
            envelope = bytes(u.mem_read(get(output + 20), get(output + 24)))
            assert envelope[:1] == b'\x18' and get(output + 28) == 1
            block = envelope[5:]
            assert st.unpack_from('<I', envelope, 1)[0] == len(block) and block[0] == expected_mode
            if expected_mode:
                assert st.unpack_from('<I', block, 1)[0] == len(document) and zlib.decompress(block[5:]) == document
                assert len(block[5:]) + 4 < len(document)
                if value == b'X' * 15:
                    assert len(block[5:]) + 4 == len(document) - 1
            else:
                assert block[1:] == document
            if value == b'X' * 14:  # strict branch: equality stays raw
                assert len(zlib.compress(document, 9)) + 4 == len(document)
            stamp = zlib.adler32(block, 0)
            assert get(output + 32) == stamp  # mode=0, empty has checksum zero
            for table, writer in ((0x818EB4, 0x720B50), (0x827A34, 0x720E90)):
                for degree in range(4):
                    u.mem_write(tx, st.pack('<8I', table, 0, 2048, buf, 0, 0, 0, degree))
                    expected = (st.pack('>I', len(envelope) ^ 0x96CA5395) + blob(envelope)) if degree else envelope
                    assert call(writer, output, this=tx)[0] == get(tx + 24) == len(expected)
                    assert bytes(u.mem_read(buf, len(expected))) == expected
                    u.mem_write(buf + len(expected), b'\xB4')
                    u.mem_write(rx, st.pack('<9I', 0, 0, 2048, buf, 0, 0, len(expected) + 1, 0, degree))
                    assert call(0x722A70, stream, this=rx)[0] == len(expected)
                    assert get(rx + 28) == len(expected)
                    assert call(0x7228C0, this=rx)[0] & 0xFF == (0xB4 ^ (0x5A if degree else 0))
                    verify_inner(document, stamp)
                    input_clear()
            mode = 'write'
            calls.clear()
            assert call(0x723DD0, name, output)[0] == 1
            assert calls == ['open', ('write', 4), ('write', 4), ('write', len(envelope)), 'close']
            assert file_data == b'ssi1' + st.pack('<I', zlib.adler32(envelope, 0)) + envelope
            mode = 'read'
            calls.clear()
            assert call(0x724870, name, stream)[0] == 1
            assert calls == ['open', ('read', 4), ('read', 4), ('seek', len(file_data)),
                             ('seek', 8), ('read', len(envelope)), 'close']
            verify_inner(document, stamp)
            input_clear()
            forget(get(output + 20))
            assert not live and not file_open
            bump = heap

        for filename in ('multisvr.ssd', 'csysstr.ssd', 'filterstr.ssd', 'fxdynimginfo.ssd'):
            file_data[:] = (root / filename).read_bytes()
            inflater = zlib.decompressobj()
            raw = inflater.decompress(file_data[18:]) + inflater.flush()
            assert inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail
            assert st.unpack_from('<I', file_data, 4)[0] == zlib.adler32(file_data[8:], 0)
            assert st.unpack_from('<I', file_data, 9)[0] == len(file_data) - 13
            assert st.unpack_from('<I', file_data, 14)[0] == len(raw)
            assert call(0x724870, name, stream, budget=10000000)[0] == 1
            assert get(stream + 12) == len(raw) and get(stream + 20) == zlib.adler32(file_data[13:], 0)
            assert bytes(u.mem_read(get(stream + 8), len(raw))) == raw
            input_clear()
            assert not live and not file_open
            bump = heap

        # The reader also accepts five-byte empty envelopes, a distinct
        # normal representation from the writer's six-byte empty output.
        u.mem_write(buf, b'\x18' + bytes(4) + b'\xEE')
        u.mem_write(rx, st.pack('<9I', 0, 0, 2048, buf, 0, 0, 6, 0, 0))
        assert call(0x722A70, stream, this=rx)[0] == get(rx + 28) == 5
        assert not get(stream + 8)
        assert call(0x7228C0, this=rx)[0] & 255 == 0xEE
        verify_inner(b'', 0)

        mode = 'denied'
        u.mem_write(output, bytes(36))
        calls.clear()
        saved_bytes = bytes(file_data)
        assert call(0x723DD0, name, output)[0] == 0 and calls == ['open']
        assert file_data == saved_bytes and not file_open

        # Feed the channel cache handler through real SSD helpers and memory-only
        # Win32 calls. Compare save -> reload -> missing against the native list.
        hook(0x6BA942, copy_ascii_name)  # Windows CRT locale is not initialized
        filename = b'channel2_042.ssd\0'
        u.mem_write(cache + 72728, filename)
        marker = 0x13572468
        put(cache + 48140, marker)
        label = b'Local'
        batch = (st.pack('<HI', 1, len(label)) + label
                 + st.pack('<HBBHBBBBHHBB', 0x8912, 0x22, 10, 0xCA04, 0x41,
                           7, 0x61, 0x71, 0x8512, 0x9612, 0xB1, 0xC1))
        envelope = b'\x18' + st.pack('<I', len(batch) + 1) + b'\0' + batch

        def channel_input(payload):
            u.mem_write(buf, payload + b'\xEE')
            u.mem_write(rx, st.pack('<9I', 0, 0, 2048, buf, 0, 0, len(payload) + 1, 0, 0))
            assert call(0x65CE39, rx, this=cache)[0] == 1
            assert get(rx + 28) == len(payload) and call(0x7228C0, this=rx)[0] & 255 == 0xEE
            assert get(cache + 8) == 1 and get(cache + 48140) == marker
            assert bytes(u.mem_read(cache + 12, 32)) == label.ljust(32, b'\0')
            assert bytes(u.mem_read(cache + 43020, 1)) == b'\x12'
            assert bytes(u.mem_read(cache + 47116, 1)) == b'\x02'
            assert not live and not file_open

        mode = 'write'
        calls.clear()
        channel_input(b'\x01' + envelope)
        assert calls[0] == 'open' and calls[-1] == 'close'
        assert zlib.adler32(file_data[8:], 0) == st.unpack_from('<I', file_data, 4)[0]
        assert file_data[:4] == b'ssi1' and file_data[8] == 0x18
        assert st.unpack_from('<I', file_data, 9)[0] == len(file_data) - 13
        if file_data[13] == 1:
            assert st.unpack_from('<I', file_data, 14)[0] == len(batch)
            assert zlib.decompress(file_data[18:]) == batch
        else:
            assert file_data[13] == 0 and file_data[14:] == batch
        saved_bytes = bytes(file_data)
        mode = 'read'
        put(cache + 8, 0)
        u.mem_write(cache + 12, bytes(32))
        calls.clear()
        channel_input(b'\0')
        assert calls[0] == 'open' and calls[-1] == 'close' and file_data == saved_bytes
        mode = 'missing'
        calls.clear()
        channel_input(b'\0')
        assert calls == ['open'] and file_data == saved_bytes

        mode = 'missing'
        calls.clear()
        assert call(0x724870, name, stream)[0] == 0 and calls == ['open']
        assert not live and not file_open and get(0) == 0xFFFFFFFF
        # Run the server-list consumers beyond the boot dispatcher probes.
        # File APIs see memory-backed names; inet_ntoa only formats four bytes.
        mode = 'bootstrap'
        servers, flags, ip_text, override = cache + 0x14000, cache + 0x14400, cache + 0x14500, cache + 0x14600
        put(0x921760, flags)
        inet_calls = []

        def format_ipv4():
            packed = st.pack('<I', args(1)[0])
            inet_calls.append(packed)
            u.mem_write(ip_text, '.'.join(str(part) for part in packed).encode('ascii') + b'\0')
            ret(4, ip_text)

        u.mem_write(stubs + 0x40, b'\xCC')
        put(0x7F4624, stubs + 0x40)
        hook(stubs + 0x40, format_ipv4)

        def encoded_stream(raw):
            return b'\x18' + st.pack('<I', len(raw) + 1) + b'\0' + raw

        def stream_field(raw, degree):
            envelope = encoded_stream(raw)
            return (st.pack('>I', len(envelope) ^ 0x96CA5395) + blob(envelope)) if degree else envelope

        def saved_raw(path):
            contents = boot_files[path]
            assert contents[:4] == b'ssi1' and contents[8] == 24
            assert st.unpack_from('<I', contents, 4)[0] == zlib.adler32(contents[8:], 0)
            assert st.unpack_from('<I', contents, 9)[0] == len(contents) - 13
            if contents[13] == 0:
                return contents[14:]
            assert contents[13] == 1
            raw = zlib.decompress(contents[18:])
            assert st.unpack_from('<I', contents, 14)[0] == len(raw)
            return raw

        def str32(raw):
            return st.pack('<I', len(raw)) + raw

        def vector(offset, stride):
            start, end, cap = st.unpack('<3I', u.mem_read(servers + offset, 12))
            assert start <= end <= cap and (end - start) % stride == 0
            return range(start, end, stride)

        def str_at(address):
            start = address if get(address + 20) == address + 16 else get(address)
            return bytes(u.mem_read(start, get(address + 16) - start))

        def groups():
            return [(get(row), str_at(row + 4), str_at(row + 28), get(row + 52)) for row in vector(20, 60)]

        def endpoints():
            return [(get(row), str_at(row + 4), get(row + 28), get(row + 32)) for row in vector(32, 36)]

        def extra_rows(offset):
            return [(get(row), get(row + 4), str_at(row + 8), str_at(row + 32)) for row in vector(offset, 56)]

        def reply(region, degree, leading, primary=None, secondary=None, other=None, *, want, io):
            put(flags, region)
            byte = lambda v: bytes([v ^ (0x5A if degree else 0)])
            packet = byte(leading) + (stream_field(primary, degree) if primary is not None else b'')
            if region & 68:
                packet += byte(other) + (stream_field(secondary, degree) if secondary is not None else b'')
            u.mem_write(buf, packet + byte(0xDB))
            u.mem_write(rx, st.pack('<9I', 0, 0, 2048, buf, 0, 0, len(packet) + 1, 0, degree))
            calls.clear()
            inet_calls.clear()
            assert call(0x660D5A, rx, this=servers)[0] == want
            assert get(rx + 28) == len(packet) and call(0x7228C0, this=rx)[0] & 255 == 0xDB
            assert [entry for entry in calls if isinstance(entry, tuple) and entry[0] == 'boot-open'] == io
            assert not file_open

        pfile, sfile = b'multisvr.ssd', b'multisvrn.ssd'
        boot_files[pfile] = (root / pfile.decode('ascii')).read_bytes()
        boot_image = boot_files[pfile]
        bundled = saved_raw(pfile)
        u.mem_write(override, b'\0')
        put(flags, 8)
        calls.clear()
        assert call(0x660B22, override, this=servers)[0] == 1
        assert calls[0] == ('boot-open', pfile, 'read') and get(servers + 108) == zlib.adler32(boot_image[13:], 0)
        assert get(servers + 44) == 0 and not vector(20, 60) and len(endpoints()) == 16
        assert [row[2:] for row in endpoints()] == [st.unpack_from('<HB', bundled, 7 + 7 * i) for i in range(16)]
        assert inet_calls == [bundled[3 + 7 * i:7 + 7 * i] for i in range(16)]
        boot_stamp = get(servers + 108)
        known_endpoints = endpoints()
        reply(8, 3, 0, want=0, io=[])
        assert endpoints() == known_endpoints and boot_files[pfile] == boot_image

        # Use documentation-only synthetic endpoints and short synthetic names.
        address = bytes([192, 0, 2, 34])
        primary = (b'\1' + str32(b'Group') + str32(b'Example') + st.pack('<IH', 0xDD448821, 1)
                   + address + st.pack('<HB', 4242, 5) + b'\x23')
        secondary = b'\x02\x00' + str32(b'Left') + str32(b'One') + b'\x07' + str32(b'Right') + str32(b'Two')
        reply(8, 3, 2, primary, want=1, io=[('boot-open', pfile, 'write')])
        assert inet_calls == [address] and endpoints() == [(1, b'192.0.2.34', 4242, 5)]
        assert groups() == [(0, b'Group', b'Example', 0xDD448821)]
        assert get(servers + 44) == 0x23 and saved_raw(pfile) == primary
        assert get(servers + 108) == boot_stamp  # update handler does not rewrite loaded stamp

        # An explicit startup list is in memory even when the next update skips saving.
        u.mem_write(override, b'198.51.100.8\0')
        calls.clear()
        assert call(0x660B22, override, this=servers)[0] == 1 and not calls
        assert endpoints() == [(1, b'198.51.100.8', 3838, 0)] and get(servers + 144) == 1
        assert get(servers + 108) == 0
        previous = boot_files[pfile]
        reply(8, 0, 1, primary, want=1, io=[])
        assert endpoints() == [(1, b'192.0.2.34', 4242, 5)] and boot_files[pfile] == previous

        # In the dual branch, only exactly 1 updates each table, and only the
        # primary update contributes to the return flag used by the caller.
        reply(4, 3, 2, other=2, want=0, io=[])
        reply(64, 3, 0, secondary=secondary, other=1, want=0, io=[('boot-open', sfile, 'write')])
        assert extra_rows(8) == [(0, 0, b'Left', b'One')]
        assert extra_rows(116) == [(0, 7, b'Right', b'Two')]
        assert saved_raw(sfile) == secondary and get(servers + 112) == 0
        # Both updates write despite the startup override; secondary open failure
        # is ignored by this handler (primary remains the return flag).
        denied_boot.add(sfile)
        changed = b'\x01\x00' + str32(b'New') + str32(b'Row')
        previous = boot_files[sfile]
        reply(4, 3, 1, primary, changed, 1, want=1,
              io=[('boot-open', pfile, 'write'), ('boot-open', sfile, 'write')])
        assert saved_raw(pfile) == primary and boot_files[sfile] == previous
        assert extra_rows(8) == [(0, 0, b'New', b'Row')] and not extra_rows(116)
        assert (get(servers + 108), get(servers + 112)) == (0, 0)
        denied_boot.clear()

        # Reload both stored files through the actual startup cache chooser.
        calls.clear()
        u.mem_write(override, b'\0')
        assert call(0x660B22, override, this=servers)[0] == 1
        assert endpoints() == [(1, b'192.0.2.34', 4242, 5)] and extra_rows(8)[0][2:] == (b'Left', b'One')
        assert extra_rows(116)[0][2:] == (b'Right', b'Two') and get(servers + 144) == 0
        assert get(servers + 108) == zlib.adler32(boot_files[pfile][13:], 0)
        assert get(servers + 112) == zlib.adler32(boot_files[sfile][13:], 0)
        assert [entry for entry in calls if isinstance(entry, tuple) and entry[0] == 'boot-open'] == [
            ('boot-open', pfile, 'read'), ('boot-open', sfile, 'read')]
        # Seed a separate fallback copy of the last native vectors, then
        # clear the active primary vectors via a normal empty-list update.
        call(0x65F64F, servers + 20, this=servers + 48)
        call(0x65F72B, servers + 32, this=servers + 60)
        expected_primary = (groups(), endpoints())
        expected_extra = (extra_rows(8), extra_rows(116))
        put(servers + 144, 1)
        reply(8, 3, 1, b'\0\0\0\0', want=1, io=[])
        assert not endpoints() and not vector(20, 60)
        del boot_files[pfile], boot_files[sfile]
        put(flags, 64)
        calls.clear()
        assert call(0x660B22, override, this=servers)[0] == 1
        assert calls == [('boot-open', pfile, 'read'), ('boot-open', sfile, 'read')]
        assert (groups(), endpoints()) == expected_primary
        assert (extra_rows(8), extra_rows(116)) == expected_extra
        assert not any(get(servers + off) for off in (108, 112, 144))
        # Run the native destructors for the active and fallback vectors.
        for offset, destroy in ((8, 0x65E86A), (20, 0x65E89D), (32, 0x65E903),
                                (48, 0x65E89D), (60, 0x65E903), (116, 0x65E86A)):
            call(destroy, this=servers + offset)
        assert not live and not file_open

        bump = heap
        # Two distinct managers use the same local-cache wrapper. Verify native
        # lookup/overlay and distinguish a cache stamp in RAM from durable bytes.
        def lower_ascii():
            v = args(1)[0]
            assert v < 128
            ret(value=v + 32 if 65 <= v <= 90 else v)

        hook(0x6CF296, lower_ascii)  # substitute uninitialized Windows CRT locale only

        def string_data(*pairs):
            return st.pack('<H', len(pairs)) + b''.join(str32(key) + str32(val) for key, val in pairs)

        def disk_image(raw):
            envelope = encoded_stream(raw)
            return b'ssi1' + st.pack('<I', zlib.adler32(envelope, 0)) + envelope

        for path, ctor, consumer, lookup, dtor, obj in (
            (b'csysstr.ssd', 0x657F0F, 0x65814A, 0x657E73, 0x657EC1, cache + 0x14800),
            (b'csysqstr.ssd', 0x657BE7, 0x657DDC, 0x657A17, 0x657B99, cache + 0x14A00),
        ):
            original = string_data((b'Demo', b'First'), (b'Persistent', b'Keep'))
            boot_files[path] = disk_image(original)
            assert call(ctor, this=obj)[0] == obj and get(obj + 88) == zlib.adler32(b'\0' + original, 0)
            assert get(obj + 80) == 0 and get(obj + 76) == len(original)

            def query(key):
                u.mem_write(data, key + b'\0')
                call(0x40274F, data, 0, this=stream + 0x80)
                result = call(lookup, stream + 0x80, this=obj)[0]
                out = str_at(result)
                call(0x402362, this=stream + 0x80)
                return out

            def string_reply(updated, raw=None, *, opens):
                expected = b'' if raw is None else stream_field(raw, 3)
                payload = bytes([updated ^ 0x5A]) + expected
                u.mem_write(buf, payload + b'\xEE')
                u.mem_write(rx, st.pack('<9I', 0, 0, 2048, buf, 0, 0, len(payload) + 1, 0, 3))
                calls.clear()
                assert call(consumer, rx, this=obj)[0] == (updated != 0)
                assert get(rx + 28) == len(payload)
                assert call(0x7228C0, this=rx)[0] & 255 == (0xEE ^ 0x5A)
                assert [entry for entry in calls if isinstance(entry, tuple) and entry[0] == 'boot-open'] == opens
                assert not file_open

            # Lookup falls back to its argument until the manager consumes cache data.
            assert query(b'DEMO') == b'DEMO'
            string_reply(0, opens=[])
            assert query(b'dEmO') == b'First' and query(b'Persistent') == b'Keep'
            newer = string_data((b'dEmO', b'Older'), (b'DEMO', b'Newest'))
            string_reply(2, newer, opens=[('boot-open', path, 'write')])
            assert saved_raw(path) == newer
            assert query(b'dEmO') == b'Newest' and query(b'Persistent') == b'Keep'
            assert get(obj + 88) == zlib.adler32(b'\0' + newer, 0) and get(obj + 80) == len(newer)
            previous = boot_files[path]
            string_reply(1, newer, opens=[])
            assert boot_files[path] == previous

            denied_boot.add(path)
            freshest = string_data((b'Demo', b'RAM only'))
            string_reply(1, freshest, opens=[('boot-open', path, 'write')])
            assert get(obj + 88) == zlib.adler32(b'\0' + freshest, 0)
            assert query(b'Demo') == b'RAM only' and boot_files[path] == previous
            denied_boot.clear()
            string_reply(1, freshest, opens=[])  # same stamp will not retry after denied save
            assert boot_files[path] == previous
            assert get(obj + 76) == get(obj + 80) == len(freshest)
            string_reply(0, opens=[])  # cached cursor is at EOF; the live map is unchanged
            assert query(b'Demo') == b'RAM only' and get(obj + 80) == len(freshest)
            assert query(b'Missing') == b'Missing'
            call(dtor, this=obj)
            assert not live
            assert call(ctor, this=obj)[0] == obj
            string_reply(0, opens=[])
            assert query(b'Demo') == b'Newest' and query(b'Persistent') == b'Persistent'
            call(dtor, this=obj)
            assert not live and not file_open
            bump = heap

        # Dynamic image catalog: stamp gate, native vectors and a captured
        # category-6 boundary (no asset I/O or UI callback runs).
        dyn, filters = cache + 0x14C00, cache + 0x15000
        image_file, filter_file = b'fxdynimginfo.ssd', b'filterstr.ssd'
        use_cfg54 = config37 = False
        routed = []

        def boot_cfg():
            cid, = args(1)
            assert cid in (37, 54)
            ret(value=config37 if cid == 37 else use_cfg54)

        def category6():
            # The short inline std::string parameter owns no heap bytes.
            obj = u.reg_read(UC_X86_REG_ESP) + 4
            assert get(obj + 20) == obj + 16
            routed.append(str_at(obj))
            ret(24)

        hook(0x6550AD, boot_cfg)
        hook(0x63D4E2, category6)
        image_category_hook = hooks[-1]
        image_rng = 16376
        hook(0x6B1F18, lambda: ret(value=image_rng))
        hook(0x6AED33, lambda: (forget(args(1)[0]), ret()))

        def cache_reply(fn, obj, updated, raw=None, *, want, opens):
            payload = bytes([updated ^ 0x5A]) + (b'' if raw is None else stream_field(raw, 3))
            u.mem_write(buf, payload + b'\xE1')
            u.mem_write(rx, st.pack('<9I', 0, 0, 2048, buf, 0, 0, len(payload) + 1, 0, 3))
            calls.clear()
            assert call(fn, rx, this=obj)[0] == want
            assert get(rx + 28) == len(payload) and call(0x7228C0, this=rx)[0] & 255 == (0xE1 ^ 0x5A)
            assert [c for c in calls if isinstance(c, tuple) and c[0] == 'boot-open'] == opens
            assert not file_open

        def dyn_rows(category, *, attrs=False):
            first, last, limit = st.unpack('<3I', u.mem_read(dyn + 76 + 92 * category, 12))
            assert first <= last <= limit and (last - first) % 28 == 0
            return [(str_at(row), bytes(u.mem_read(row + 24, 2))) if attrs else str_at(row)
                    for row in range(first, last, 28)]

        assert call(0x4BBADF, this=dyn)[0] == dyn
        boot_files[image_file] = (root / image_file.decode('ascii')).read_bytes()
        image_disk = boot_files[image_file]
        image_stamp = zlib.adler32(image_disk[13:], 0)
        assert call(0x4BBF5B, image_stamp, this=dyn)[0] == 1
        assert [len(dyn_rows(i)) for i in range(8)] == [5, 0, 0, 0, 1, 1, 0, 1] and not routed
        assert get(dyn + 8) == image_stamp
        cache_reply(0x4BBE30, dyn, 0, want=0, opens=[])
        assert len(dyn_rows(0)) == 5 and get(dyn + 8) == image_stamp
        use_cfg54 = True
        img_raw = b'\3\0' + b'\x06' + str32(b'Image/Test') + b'\x13\x17' + b'\x08' + str32(b'Skip') + b'\x20\x21' + b'\x07' + str32(b'Last') + b'\x30\x31'
        cache_reply(0x4BBE30, dyn, 1, img_raw, want=0, opens=[])
        assert not any(dyn_rows(i) for i in range(8)) and not routed and get(dyn + 8) == 0
        assert boot_files[image_file] == image_disk
        cache_reply(0x4BBE30, dyn, 2, img_raw, want=1, opens=[('boot-open', image_file, 'write')])
        assert get(dyn + 8) == 0 and routed == [b'Image/Test']
        assert dyn_rows(6, attrs=True) == [(b'Image/Test', b'\x13\x17')]
        assert dyn_rows(7, attrs=True) == [(b'Last', b'\x30\x31')] and saved_raw(image_file) == img_raw
        assert [len(dyn_rows(i)) for i in range(6)] == [0] * 6
        updated_image = boot_files[image_file]
        assert call(0x4BBF5B, zlib.adler32(updated_image[13:], 0), this=dyn)[0] == 1
        assert dyn_rows(7) == [b'Last'] and routed == [b'Image/Test'] * 2
        assert call(0x4BBF5B, image_stamp, this=dyn)[0] == 0
        assert not any(dyn_rows(i) for i in range(8)) and get(dyn + 8) == 0
        del boot_files[image_file]
        assert call(0x4BBF5B, image_stamp, this=dyn)[0] == 0 and get(dyn + 8) == 0
        call(0x4BBB3D, this=dyn)
        assert not live and not file_open
        bump = heap

        # Extend the image cases through the native resource existence check,
        # package-name transform and the local no-download-configuration gate.
        u.hook_del(image_category_hook)
        hooks.remove(image_category_hook)
        saved_assets = {va: bytes(u.mem_read(va, size)) for va, size in (
            (0x974118, 4), (0x8D19CC, 4), (0x9650AC, 24), (0x965D00, 24),
        )}
        manager, client, sets, set_lo, set_hi, idx, lock_vt = (
            cache + off for off in (0x18700, 0x18800, 0x18900, 0x18920, 0x18940, 0x18A00, 0x18E00)
        )
        lock_enter, lock_exit = stubs + 0xC0, stubs + 0xC4
        u.mem_write(lock_enter, b'\xCC')
        u.mem_write(lock_exit, b'\xCC')
        put(manager + 44, sets)
        put(manager + 48, sets + 8)
        put(manager + 104, lock_vt)
        put(lock_vt + 12, lock_enter)
        put(lock_vt + 16, lock_exit)
        put(sets, set_lo)
        put(sets + 4, set_hi)
        put(0x974118, manager)
        put(0x8D19CC, client)
        for head, first, values in (
            (set_lo, idx, (b'Fallback/Found', b'Miss')),
            (set_hi, idx + 288, (b'Art/Present', b'Art/Something')),
        ):
            put(head, first)
            put(head + 4, first + 144 * len(values))
            for i, value in enumerate(values):
                u.mem_write(first + i * 144, value.ljust(144, b'\0'))

        def short_cstr(ptr):
            value = bytes(u.mem_read(ptr, 48)).split(b'\0', 1)[0]
            assert len(value) < 48 and value.isascii()
            return value

        lookup_log, packages, package_names, prepare_results, locks = [], [], [], [], []

        def asset_compare():  # stand-in for the Windows CRT locale
            left, right = args(2)
            a, b = short_cstr(left), short_cstr(right)
            lookup_log.append((a, b))
            a, b = a.lower(), b.lower()
            ret(value=((a > b) - (a < b)) & 0xFFFFFFFF)

        def lock():
            assert u.reg_read(UC_X86_REG_ECX) == manager + 104 and args(1) == (0xFFFFFFFF,)
            locks.append('enter')
            ret(4, 1)

        def unlock():
            assert u.reg_read(UC_X86_REG_ECX) == manager + 104
            locks.append('exit')
            ret()

        pass_empty_base = False

        def observe_package():
            ptr, mode_arg = args(2)
            assert u.reg_read(UC_X86_REG_ECX) == client and mode_arg == 0
            packages.append(short_cstr(ptr))

        def stop_before_transfer():
            ptr, mode_arg = args(2)
            assert u.reg_read(UC_X86_REG_ECX) == client and mode_arg == 0
            package_names.append(short_cstr(ptr))
            if pass_empty_base:
                # The native entry must return before taking its lock or
                # consulting disk/network when this configuration is empty.
                assert str_at(client + 60) == b''
            else:
                ret(8, 1)

        def require_no_transfer():
            raise AssertionError('category-6 routing fixture entered transfer implementation')

        asset_hooks = len(hooks)
        hook(0x6B5E0D, asset_compare)
        hook(lock_enter, lock)
        hook(lock_exit, unlock)
        hook(0x66581E, observe_package)
        hook(0x665567, stop_before_transfer)
        hook(0x665593, require_no_transfer)  # after native nonempty-base gate
        hook(0x6658E1, lambda: prepare_results.append(u.reg_read(UC_X86_REG_EAX)))
        try:
            assert bytes(u.mem_read(0x7FB09C, 8)) == b'ndadata\\'
            for glob in (0x9650AC, 0x965D00):
                call(0x40274F, 0x7FB09C, 0, this=glob)
            call(0x40274F, 0x7F9797, 0, this=client + 60)  # empty string, no transfer base
            assert call(0x4BBADF, this=dyn)[0] == dyn
            use_cfg54 = False
            cases = (
                (b'art/present', None, None, b'Art/Present'),
                (b'Fallback/Found', None, None, b'Fallback/Found'),
                (b'Art/Miss', b'ndadata\\Miss', b'Miss.pak', None),
                (b'Art/Foo/Bar', b'ndadata\\Foo/Bar', b'Foo/Bar.pak', None),
                (b'Solo', b'ndadata\\Solo', b'Solo.pak', None),
                (b'Art/', b'ndadata\\', None, None),
                (b'Art/LongResourceName', b'ndadata\\LongResourceName', b'LongResourceName.pak', None),
            )
            for path, prefixed, pak_name, match in cases:
                locks.clear()
                lookup_log.clear()
                packages.clear()
                package_names.clear()
                prepare_results.clear()
                pass_empty_base = path == b'Solo'
                document = b'\x01\0\x06' + str32(path) + b'\x07'
                cache_reply(0x4BBE30, dyn, 1, document, want=1, opens=[('boot-open', image_file, 'write')])
                assert locks == ['enter', 'exit'] and lookup_log
                assert {left for left, _ in lookup_log} == {path}
                matched = [rhs for lhs, rhs in lookup_log if lhs.lower() == rhs.lower()]
                assert matched == ([] if match is None else [match])
                if path == b'Fallback/Found':
                    assert lookup_log[0][1] in (b'Art/Present', b'Art/Something')
                assert packages == ([] if prefixed is None else [prefixed])
                assert package_names == ([] if pak_name is None else [pak_name])
                assert prepare_results == ([] if pak_name is None else [0 if pass_empty_base else 1])
                assert dyn_rows(6) == [path] and saved_raw(image_file) == document
            # The last list was saved when the resource did not exist. On a
            # local cache reload, the now-indexed path still yields the same
            # list row but no longer reaches the package-preparation branch.
            for i, value in enumerate((b'Art/LongResourceName', b'Art/Present', b'Art/Something')):
                u.mem_write(idx + 288 + i * 144, value.ljust(144, b'\0'))
            put(set_hi + 4, idx + 720)
            calls.clear()
            lookup_log.clear()
            packages.clear()
            package_names.clear()
            prepare_results.clear()
            locks.clear()
            stamp = zlib.adler32(boot_files[image_file][13:], 0)
            assert call(0x4BBF5B, stamp, this=dyn)[0] == 1
            assert locks == ['enter', 'exit'] and lookup_log[-1] == (path, path)
            assert not packages and not package_names and not prepare_results
            assert calls[0] == ('boot-open', image_file, 'read')
            assert not any(item[0] == 'write' for item in calls if isinstance(item, tuple))
            assert dyn_rows(6) == [path] and get(dyn + 8) == stamp
            call(0x4BBB3D, this=dyn)
            for obj in (0x9650AC, 0x965D00, client + 60):
                call(0x402362, this=obj)
            assert not live and not file_open
            bump = heap
        finally:
            for handle_hook in hooks[asset_hooks:]:
                u.hook_del(handle_hook)
            del hooks[asset_hooks:]
            for va, old in saved_assets.items():
                u.mem_write(va, old)

        # Replay local package registration, never its transfer fallback.
        # File presence and extract/mount results are controlled independently.
        local_saved = {va: bytes(u.mem_read(va, n)) for va, n in (
            (0x9650AC, 24), (0x965D00, 24), (0x974118, 4), (0x8D19CC, 4),
            (0x8D18AC, 4), (0x9680D4, 4), (0x7F4214, 4), (0x7F4278, 4),
            (0x7F41B4, 4), (0x7F42C0, 4), (0x7F42BC, 4), (0x7F4534, 4), (0x7F4280, 4), (0x7F42A8, 4),
        )}
        key, unit, object_table, image_manager, fake_image = (
            cache + off for off in (0x18F00, 0x19000, 0x19100, 0x19200, 0x19300)
        )
        local_file_sizes = {}
        current_file = None
        local_events = []
        extract_result = mount_result = decoder_result = 0
        entered = False

        def local_create():
            nonlocal current_file
            filename, *params = args(7)
            assert current_file is None and tuple(params) == (0x80000000, 1, 0, 3, 0x80, 0)
            path = short_cstr(filename)
            local_events.append(('probe', path))
            if path not in local_file_sizes:
                ret(28, 0xFFFFFFFF)
            else:
                current_file = path
                ret(28, handle)

        def local_size():
            assert current_file is not None and args(2) == (handle, 0)
            ret(8, local_file_sizes[current_file])

        def local_close():
            nonlocal current_file
            assert current_file is not None and args(1) == (handle,)
            current_file = None
            ret(4, 1)

        def local_enter():
            nonlocal entered
            assert args(1) == (client + 36,) and not entered
            entered = True
            local_events.append(('enter',))
            ret(4)

        def local_leave():
            nonlocal entered
            assert args(1) == (client + 36,) and entered and current_file is None
            entered = False
            local_events.append(('leave',))
            ret(4)

        def local_delete():
            assert not entered and current_file is None
            local_events.append(('delete-attempt', short_cstr(args(1)[0])))
            ret(4, 1)  # no actual filesystem mutation

        def local_destroy_lock():
            assert args(1) == (client + 36,) and not entered
            local_events.append(('destroy-lock',))
            ret(4)

        def format_member():
            dst, fmt, src = args(3)
            fmt = short_cstr(fmt)
            assert fmt in (b'%s.idx', b'%s.idd')
            text = fmt % short_cstr(src)
            u.mem_write(dst, text + b'\0')
            ret(value=len(text))

        def local_extract():
            path, remove = args(2)
            assert entered and not remove
            local_events.append(('extract', short_cstr(path)))
            ret(value=extract_result)

        def local_mount():
            path, tag = args(2)
            assert entered and u.reg_read(UC_X86_REG_ECX) == manager and tag == 0x5B201FC
            local_events.append(('mount', short_cstr(path)))
            ret(8, mount_result)

        def local_object_table():
            assert entered and u.reg_read(UC_X86_REG_ECX) == object_table
            local_events.append(('object-table', short_cstr(args(1)[0])))
            ret(4, 1)

        def image_compare():
            lhs, rhs = map(short_cstr, args(2))
            ret(value=((lhs > rhs) - (lhs < rhs)) & 0xFFFFFFFF)

        def image_decode():
            assert not entered and u.reg_read(UC_X86_REG_ECX) == image_manager
            path, arg = args(2)
            assert arg == 0
            local_events.append(('decode', short_cstr(path)))
            ret(8, decoder_result)

        def disallow_transfer():
            raise AssertionError('local fixture crossed into download branch')

        package_hooks = len(hooks)
        for i, (va, fn) in enumerate(((0x7F4214, local_create), (0x7F4278, local_close),
                                     (0x7F41B4, local_size), (0x7F42C0, local_enter),
                                     (0x7F42BC, local_leave), (0x7F4534, format_member),
                                     (0x7F4280, local_delete), (0x7F42A8, local_destroy_lock))):
            stub = stubs + 0x100 + i * 4
            u.mem_write(stub, b'\xCC')
            put(va, stub)
            hook(stub, fn)
        for va, fn in ((0x663F4E, local_extract), (0x6FD940, local_mount), (0x46BF2F, local_object_table),
                       (0x665638, disallow_transfer), (0x6B5E0D, asset_compare), (lock_enter, lock),
                       (lock_exit, unlock), (0x6B2949, image_compare), (0x6F3F60, image_decode)):
            hook(va, fn)

        def local_string(addr, text, *, replace=False):
            u.mem_write(data, text + b'\0')
            if replace:
                call(0x436BE0, data, this=addr)
            else:
                call(0x40274F, data, 0, this=addr)

        def package_request(file_base, expect, *, want=1):
            local_events.clear()
            u.mem_write(data, file_base + b'.pak\0')
            assert call(0x665567, data, 0, this=client)[0] == want
            assert local_events == expect and not entered and current_file is None

        def registration_state(file_base):
            u.mem_write(data, b'ndadata\\' + file_base + b'.pak\0')
            put(key, data)
            found = call(0x664661, key, this=client + 12)[0]
            return None if found == client + 12 else get(found + 40)

        try:
            # Reuse the in-memory index, with a distinct object-table entry.
            put(0x974118, manager)
            put(0x8D19CC, client)
            put(0x8D18AC, object_table)
            put(0x9680D4, image_manager)
            u.mem_write(idx + 720, b'ObjectTable/Ready'.ljust(144, b'\0'))
            put(set_hi + 4, idx + 864)
            for va in (0x9650AC, 0x965D00):
                local_string(va, b'ndadata\\')
            local_string(client + 60, b'')
            call(0x664F3B, this=client + 12)
            package_request(b'Disabled', [], want=0)
            assert registration_state(b'Disabled') is None
            local_string(client + 60, b'Configured', replace=True)

            def path_to(base, ext):
                return b'ndadata\\' + base + ext

            def paths_for(base):
                path, idx_name, idd_name = (path_to(base, ext) for ext in (b'.pak', b'.idx', b'.idd'))
                return path, idx_name, idd_name

            path, idx_name, idd_name = paths_for(b'Ready')
            local_file_sizes.update({path: 77, idx_name: 12, idd_name: 31})
            mount_result = 1
            package_request(b'Ready', [('enter',), ('probe', path), ('probe', idx_name), ('probe', idd_name),
                                      ('mount', path[:-4]), ('object-table', b'ObjectTable/Ready'), ('leave',)])
            assert registration_state(b'Ready') == 1
            package_request(b'Ready', [('enter',), ('leave',)])

            path, idx_name, idd_name = paths_for(b'MountFail')
            local_file_sizes.update({path: 51, idx_name: 12, idd_name: 31})
            mount_result = 0
            package_request(b'MountFail', [('enter',), ('probe', path), ('probe', idx_name), ('probe', idd_name),
                                          ('mount', path[:-4]), ('leave',)])
            assert registration_state(b'MountFail') == 1  # not proof that the mount succeeded

            path, idx_name, idd_name = paths_for(b'ExtractOK')
            local_file_sizes.update({path: 51, idx_name: 12, idd_name: 0})
            extract_result, mount_result = 1, 1
            package_request(b'ExtractOK', [('enter',), ('probe', path), ('probe', idx_name), ('probe', idd_name),
                                           ('extract', path[:-4]), ('mount', path[:-4]), ('leave',)])
            assert registration_state(b'ExtractOK') == 1

            path, idx_name, _ = paths_for(b'ExtractFail')
            local_file_sizes[path] = 51
            extract_result = 0
            package_request(b'ExtractFail', [('enter',), ('probe', path), ('probe', idx_name),
                                             ('extract', path[:-4]), ('leave',)])
            assert registration_state(b'ExtractFail') == 2
            package_request(b'ExtractFail', [('enter',), ('leave',)])
            assert registration_state(b'ExtractFail') == 2

            put(0x974118, 0)
            path, idx_name, idd_name = paths_for(b'NoManager')
            local_file_sizes.update({path: 51, idx_name: 12, idd_name: 31})
            package_request(b'NoManager', [('enter',), ('probe', path), ('probe', idx_name), ('probe', idd_name), ('leave',)])
            assert registration_state(b'NoManager') == 1
            put(0x974118, manager)

            # Readiness and the image-opening result are independent of the
            # package map. Execute the native unit with a decoder boundary.
            local_string(unit + 16, b'')
            local_string(unit + 40, b'')
            for image_path, ready, decode in (
                (b'', False, 0), (b'Art/Unindexed', False, 0),
                (b'Art/Present', True, 0), (b'Art/Present', True, fake_image),
            ):
                local_string(unit + 16, image_path, replace=True)
                local_string(unit + 40, b'Ready' if image_path else b'', replace=True)
                put(unit + 76, 6)  # local retry gate; do not prepare any transfer
                put(unit + 80, 0)
                put(unit + 88, 0)
                decoder_result = decode
                local_events.clear()
                lookup_log.clear()
                assert call(0x4BC70D, this=unit)[0] == decode
                assert local_events == ([('decode', image_path)] if ready else [])
                assert (get(unit + 80), get(unit + 88)) == ((1, decode) if decode else (0, 0))
                assert registration_state(b'Ready') == 1
            local_events.clear()
            call(0x664EA5, this=client)
            assert local_events == [('delete-attempt', path_to(b'ExtractFail', b'.pak')), ('destroy-lock',)]
            assert get(0x8D19CC) == 0
            for va in (0x9650AC, 0x965D00, unit + 16, unit + 40):
                call(0x402362, this=va)
            assert not live and not file_open and current_file is None
            bump = heap
        finally:
            for handle_hook in hooks[package_hooks:]:
                u.hook_del(handle_hook)
            del hooks[package_hooks:]
            for va, old in local_saved.items():
                u.mem_write(va, old)

        # The optional byte is consumed as a local selection weight in one
        # bounded route, rather than leaving both record attributes unnamed.
        assert call(0x4BBADF, this=dyn)[0] == dyn
        use_cfg54 = True
        assert call(0x4BBB89, 0, this=dyn)[0] == 0xFFFFFFFF
        selection_rows = (
            (0, b'A', 0x11, 0), (0, b'B', 0x22, 3), (0, b'C', 0x33, 2),
            (7, b'D', 0x44, 9), (7, b'E', 0x55, 1),
            (4, b'First', 0x44, 1), (4, b'Duplicate', 0x44, 1), (4, b'Fallback', 0xFF, 1),
        )
        raw_selection = st.pack('<H', len(selection_rows)) + b''.join(
            bytes([category]) + str32(path) + bytes([attr, weight])
            for category, path, attr, weight in selection_rows
        )
        cache_reply(0x4BBE30, dyn, 1, raw_selection, want=1, opens=[('boot-open', image_file, 'write')])
        assert dyn_rows(0, attrs=True) == [(b'A', b'\x11\0'), (b'B', b'\x22\3'), (b'C', b'\x33\2')]
        before_selection = dict(live)
        for image_rng, index in ((0, 0), (1, 1), (2, 1), (3, 1), (4, 2), (5, 2), (6, 0), (11, 2)):
            assert call(0x4BBB89, 0, this=dyn)[0] == index and live == before_selection
        assert dyn_rows(0, attrs=True) == [(b'A', b'\x11\1'), (b'B', b'\x22\3'), (b'C', b'\x33\2')]
        assert saved_raw(image_file) == raw_selection  # normalized weight only changes the local row
        for image_rng, index in ((4, 0), (5, 1)):
            assert call(0x4BBB89, 7, this=dyn)[0] == index
        use_cfg54 = False
        for image_rng in (0, 1, 2):
            assert call(0x4BBB89, 0, this=dyn)[0] == image_rng
        for category in (-1, 6, 8):
            assert call(0x4BBB89, category, this=dyn)[0] == 0xFFFFFFFF
        # Selector 11 uses the native byte-key search; capture only at the
        # eventual resource consumer so no image is opened or rendered.
        selected_paths = []
        channel_class = 0x44

        def capture_image_path():
            unit = u.reg_read(UC_X86_REG_ECX)
            selected_paths.append(str_at(unit + 16))
            ret(value=1)

        selection_hooks = len(hooks)
        hook(0x62132B, lambda: ret(value=channel_class))
        hook(0x4BC70D, capture_image_path)
        try:
            assert call(0x4BC8C6, 11, this=dyn + 12 + 4 * 92)[0] == 1
            assert selected_paths == [b'First']
            channel_class = 0x58
            assert call(0x4BC8C6, 11, this=dyn + 12 + 4 * 92)[0] == 1
            assert selected_paths == [b'First', b'Fallback']
            assert call(0x4BC8C6, 11, this=dyn + 12 + 7 * 92)[0] == 0
            assert selected_paths == [b'First', b'Fallback']
        finally:
            for handle_hook in hooks[selection_hooks:]:
                u.hook_del(handle_hook)
            del hooks[selection_hooks:]
        image_rng = 16376
        call(0x4BBB3D, this=dyn)
        assert not live and not file_open
        bump = heap

        def filter_buckets():
            out = []
            for off in (72, 144):
                buckets = []
                for i in range(6):
                    first, last, limit = st.unpack('<3I', u.mem_read(filters + off + 12 * i, 12))
                    assert first <= last <= limit and (last - first) % 4 == 0
                    records = []
                    for p in range(first, last, 4):
                        row = get(p)
                        values = []
                        for obj in (row, row + 72):
                            # Verify each protected string's native accessor.
                            value = call(0x642568, this=obj)[0]
                            values.append(bytes(u.mem_read(value, get(obj + 4))))
                        records.append(tuple(values))
                    buckets.append(records)
                out.append(buckets)
            return out

        # Seed with the real disk file, then test append rather than assuming
        # the reported count is total entries or the new packet replaces them.
        boot_files[filter_file] = (root / filter_file.decode('ascii')).read_bytes()
        filter_disk = boot_files[filter_file]
        assert call(0x64EEAE, this=filters)[0] == filters
        assert get(filters + 68) == zlib.adler32(filter_disk[13:], 0)
        cache_reply(0x64F1EA, filters, 0, want=0, opens=[])
        assert get(filters + 8) == 30
        before = filter_buckets()
        assert sum(map(len, before[1])) == 30 and not any(before[0])
        assert all(not other for bucket in before[1] for _, other in bucket)
        filter_raw = b'\2\0' + b'\0' + str32(b'Apple') + str32(b'First') + b'\7' + str32(b'Zebra') + str32(b'Second')
        cache_reply(0x64F1EA, filters, 2, filter_raw, want=1, opens=[('boot-open', filter_file, 'write')])
        assert get(filters + 8) == 2 and saved_raw(filter_file) == filter_raw
        before[0][ord('z') % 6].append((b'Zebra', b'Second'))
        before[1][ord('a') % 6].append((b'Apple', b'First'))
        assert filter_buckets() == before
        cache_reply(0x64F1EA, filters, 1, filter_raw, want=1, opens=[])
        before[0][ord('z') % 6].append((b'Zebra', b'Second'))
        before[1][ord('a') % 6].append((b'Apple', b'First'))
        assert filter_buckets() == before
        durable = boot_files[filter_file]
        denied_boot.add(filter_file)
        newer = b'\1\0\1' + str32(b'Test') + str32(b'New')
        cache_reply(0x64F1EA, filters, 1, newer, want=1, opens=[('boot-open', filter_file, 'write')])
        assert get(filters + 68) == zlib.adler32(b'\0' + newer, 0) and boot_files[filter_file] == durable
        denied_boot.clear()
        cache_reply(0x64F1EA, filters, 0, want=0, opens=[])
        # CLocalCache copied the already-consumed cursor, so the RX51
        # fallback sees EOF until the file is decoded into a new object.
        assert get(filters + 60) == get(filters + 56) == len(newer)
        before[0][ord('t') % 6].append((b'Test', b'New'))
        assert get(filters + 8) == 1 and filter_buckets() == before
        call(0x64F173, this=filters)
        assert not live
        assert call(0x64EEAE, this=filters)[0] == filters
        cache_reply(0x64F1EA, filters, 0, want=0, opens=[])
        after = filter_buckets()
        assert after[0][ord('z') % 6] == [(b'Zebra', b'Second')]
        assert after[1][ord('a') % 6] == [(b'Apple', b'First')]
        assert sum(len(bucket) for group in after for bucket in group) == 2
        # Exercise the native filter wrappers using only synthetic, ASCII words.
        # The Windows locale and ATL string manager are fixture boundaries.
        saved_match = {va: get(va) for va in (0x9666AC, 0x967B64, 0x7F44E8)}
        strman, strvt = 0x9666AC, stubs + 0x60
        alloc_stub, free_stub, next_stub = (stubs + off for off in (0x80, 0x84, 0x88))
        for va in (alloc_stub, free_stub, next_stub):
            u.mem_write(va, b'\xCC')
        put(strman, strvt)
        put(strvt + 4, free_stub)
        put(strvt + 12, alloc_stub)
        put(0x967B64, 950)
        put(0x7F44E8, next_stub)

        def alloc_match_string():
            assert u.reg_read(UC_X86_REG_ECX) == strman
            obj = reserve(16 + 128 + 1)
            u.mem_write(obj, st.pack('<4I', strman, 0, 128, 1))
            ret(value=obj)

        def free_match_string():
            assert u.reg_read(UC_X86_REG_ECX) == strman
            forget(args(1)[0])
            ret(4)

        def ascii_increment():
            ptr, = args(1)
            char = u.mem_read(ptr, 1)[0]
            assert char < 128
            return ptr + bool(char)

        traces = []

        def compare_ascii():
            left, right, count = args(3)
            a, b = [bytes(u.mem_read(ptr, count)).split(b'\0', 1)[0] for ptr in (left, right)]
            assert a.isascii() and b.isascii()
            traces.append(a)
            a, b = a.lower(), b.lower()
            ret(value=((a > b) - (a < b)) & 0xFFFFFFFF)

        match_hooks = len(hooks)
        hook(alloc_stub, alloc_match_string)
        hook(free_stub, free_match_string)
        hook(0x6B9584, lambda: ret(value=ascii_increment()))
        hook(0x6B61D2, compare_ascii)

        def next_ascii():
            page, ptr, flags = args(3)
            assert (page, flags) == (950, 0)
            char = u.mem_read(ptr, 1)[0]
            assert char < 128
            ret(12, ptr + bool(char))

        hook(next_stub, next_ascii)
        try:
            denied, regular, other = 0x64F410, 0x64F450, 0x64F487
            cases = (
                (regular, b'APPLE', 0), (regular, b'xAppleX', 0), (regular, b'App', 1),
                (regular, b'Zebra', 1), (regular, b'First', 1), (regular, b'Pear', 1),
                (other, b'ZeBrA', 0), (other, b'Apple', 1), (other, b'Second', 1),
                (denied, b'APPLE', 1), (denied, b'Pear', 0), (regular, b'', 1),
            )
            separators = b'*| &()^%$#@!~+-.,?/_={}[]<>:;'
            assert bytes(u.mem_read(0x8C897C, 0x1D)) == separators
            for fn, text, expected in (*cases, *((regular, b'Ap' + bytes([c]) + b'ple', 0) for c in separators)):
                previous_live = dict(live)
                traces.clear()
                u.mem_write(data, text + b'\0')
                call(0x40274F, data, 0, this=stream + 0x80)
                assert call(fn, stream + 0x80)[0] == expected, (hex(fn), text)
                assert str_at(stream + 0x80) == text
                # The native consumer never passes the second string to the
                # comparator. Retain the two groups' actual pattern arguments.
                assert set(traces) == ({b'Zebra' if fn == other else b'Apple'} if text else set())
                call(0x402362, this=stream + 0x80)
                assert live == previous_live


            # Use the RX51-loaded filter and real TX83 constructors/writers.
            # Only slot enumeration, buffer allocation and final send are shims.
            tx83_src, tx83_pw, tx83_buf = (cache + off for off in (0x18800, 0x18840, 0x18900))
            tx83_slot, saved_session = 0x8D1814, get(0x8D1814)
            put(tx83_slot, cache)
            slot_flags = ()
            visits, wire83, filter_returns = [], [], []

            def tx83_slot_state():
                out, i = args(2)
                assert u.reg_read(UC_X86_REG_ECX) == cache and 0 <= i < len(slot_flags)
                visits.append(i)
                bits = slot_flags[i]
                if bits is not None:
                    u.mem_write(out, bytes([bits, 0, 0]))
                ret(8, int(bits is not None))

            def tx83_allocate():
                obj = u.reg_read(UC_X86_REG_ECX)
                assert args(2) == (64, 0)
                u.mem_write(tx83_buf, bytes(64))
                u.mem_write(obj + 4, st.pack('<4I', 0, 64, tx83_buf, 0))
                ret(8, obj)

            def tx83_send():
                obj = u.reg_read(UC_X86_REG_ECX)
                assert get(obj + 12) == tx83_buf
                assert (get(obj + 20), get(obj + 28)) == (83, 2)
                size = get(obj + 24)
                assert 2 <= size <= 64
                wire83.append(bytes(u.mem_read(tx83_buf, size)))
                ret()  # The builder's return value is not a transport ACK.

            def wire_str(value):
                return st.pack('>H', len(value) ^ 0xA569) + blob(value)

            tx83_hooks = len(hooks)
            try:
                hook(0x66249E, lambda: ret(value=len(slot_flags)))
                hook(0x62C4FF, tx83_slot_state)
                hook(0x727340, tx83_allocate)
                hook(0x5FDB1C, ret)
                hook(0x5FDCA3, tx83_send)
                for va in (0x4FDE16, 0x4FDE1F, 0x4FDEF5, 0x4FDEFE):
                    hook(va, lambda: filter_returns.append(u.reg_read(UC_X86_REG_EAX)))
                cases83 = (
                    (b'Apple', b'Zebra', (0, 1)), (b'Zebra', b'Apple', (1, 0)),
                    (b'Ap-ple Zebra', b'', (0, 0)), (b'First Second', b'secret', (1, 1)),
                    (b'abcdefghijklmnopqrstu', b'Zebra', (1, 1)),
                    (b'abcdefghijklmnopqrstuv', b'Zebra', (1, 1)),
                    (b'abcdefghijklmnopqrstuvw', b'Zebra', (1, 1)),
                )
                assert [len(title) for title, _, _ in cases83[-3:]] == [21, 22, 23]
                for fn, has_tail in ((0x4FDDDB, True), (0x4FDEBA, False)):
                    for title, password, results in cases83:
                        for addr, value in ((tx83_src, title), (tx83_pw, password)):
                            u.mem_write(data, value + b'\0')
                            call(0x40274F, data, 0, this=addr)
                        params = (tx83_src, tx83_pw) + ((0x189, 0x2FE) if has_tail else ())
                        baseline = dict(live)
                        for slot_flags, route in (((), ()), ((None, 4), (0, 1)),
                                                  ((None, 4, 6, 2), (0, 1, 2))):
                            visits.clear()
                            wire83.clear()
                            filter_returns.clear()
                            traces.clear()
                            sends = bool(slot_flags and slot_flags[-1] & 2)
                            assert call(fn, *params)[0] == int(sends)
                            assert tuple(visits) == route
                            if sends:
                                first = title if len(title) <= 22 else title[:21]
                                tail = bytes((0x89 ^ 0x5A, 0xFE ^ 0x5A)) if has_tail else b''
                                assert wire83 == [st.pack('>H', 83 ^ 0xA569) + wire_str(first) + wire_str(password) + tail]
                                assert tuple(filter_returns) == results and set(traces) == {b'Apple', b'Zebra'}
                            else:
                                assert not wire83 and not traces and not filter_returns
                            assert str_at(tx83_src) == title and str_at(tx83_pw) == password and live == baseline
                        for addr in (tx83_src, tx83_pw):
                            call(0x402362, this=addr)
            finally:
                for handle_hook in hooks[tx83_hooks:]:
                    u.hook_del(handle_hook)
                del hooks[tx83_hooks:]
                put(tx83_slot, saved_session)


            # RX94 is Prepare room-info (not the TX94 chat-stage schema).
            # Keep the dispatcher, class predicates, readers and session stores.
            room94, stage94 = cache + 0x19000, cache + 0x1A000
            room94_title, room94_pw, protected_mode = room94 + 444, room94 + 1208, room94 + 420
            rx94_saved = {va: get(va) for va in (0x8D1814, 0x8D1928, 0x967B60)}
            put(0x8D1814, room94)
            put(0x8D1928, 0)  # no UI string singleton; intercept the notice sink
            put(protected_mode + 8, room94 + 0x900)
            class94 = 0
            modes94, consumed94, notices94 = [], [], []

            def record_room_class():
                modes94.extend(args(1))
                ret(4)

            def on_room_notice():
                assert u.reg_read(UC_X86_REG_ECX) == stage94
                notices94.append(True)
                ret(4)

            def record_room_cursor():
                assert args(1) == (rx,) and get(rx + 28) == 0
                ret(4)

            rx94_hooks = len(hooks)
            try:
                hook(0x62132B, lambda: ret(value=class94))
                hook(0x4F994B, record_room_class)
                hook(0x66249E, lambda: ret(value=0))  # no local host refresh on RX
                hook(0x4C83F6, on_room_notice)
                hook(0x50558A, lambda: consumed94.append(get(rx + 28)))
                hook(0x4D9538, record_room_cursor)
                for class94, has_tail in ((42, True), (43, False), (71, False), (72, True),
                                          (79, True), (80, False), (81, False), (82, True)):
                    put(0x967B60, 0)
                    call(0x62B5CA, 1, this=room94)
                    put(room94 + 1372, 7)
                    for addr in (room94_title, room94_pw):
                        u.mem_write(data, b'Old\0')
                        call(0x40274F, data, 0, this=addr)
                    # Always append both candidate bytes, plus sentinel. The
                    # short reader must not consume the candidate bytes.
                    packet = st.pack('>H', 94 ^ 0xA569) + wire_str(b'Room') + wire_str(b'Pw')
                    packet += bytes((0x02 ^ 0x5A, 0x0E ^ 0x5A, 0xEE ^ 0x5A))
                    for expected_notice in (True, False):
                        modes94.clear()
                        consumed94.clear()
                        notices94.clear()
                        u.mem_write(buf, packet)
                        u.mem_write(rx + 12, st.pack('<6I', buf, 0, 0, len(packet), 0, 2))
                        baseline = dict(live)
                        # The native string reader needs 64 KiB of stack scratch.
                        call(0x5053AF, rx, this=stage94, stack_top=S + 0x1F000)
                        assert consumed94 == [len(packet) - (1 if has_tail else 3)]
                        assert (str_at(room94_title), str_at(room94_pw)) == (b'Room', b'Pw')
                        assert call(0x62BE40, this=room94)[0] == (2 if has_tail else 1)
                        assert call(0x62A792, this=room94)[0] == (14 if has_tail else 7)
                        assert modes94 == ([14] if has_tail else [])
                        assert notices94 == ([True] if expected_notice else [])
                        assert live == baseline
                    for addr in (room94_title, room94_pw):
                        call(0x402362, this=addr)
            finally:
                for handle_hook in hooks[rx94_hooks:]:
                    u.hook_del(handle_hook)
                del hooks[rx94_hooks:]
                for va, value in rx94_saved.items():
                    put(va, value)

            # One local caller runs its real 24-slot loop; only text controls
            # are substituted. A flagged slot without a control still marks 1.
            dialog, texts, child_a, child_b = (cache + off for off in (0x17400, 0x18200, 0x18600, 0x18610))
            shown = (b'Apple', b'Zebra', b'', b'Pear', b'APPLE', b'First') + (b'',) * 18
            flags_expected = (1, 0, 0, 0, 1, 0) + (0,) * 18
            edit_slots, clears = [], []
            for i, text in enumerate(shown):
                u.mem_write(data, text + b'\0')
                call(0x40274F, data, 0, this=texts + i * 24)
                put(dialog + 2980 + i * 4, 0xCCCCCCCC)
            put(dialog + 816, child_a)
            put(dialog + 816 + 32, child_b)
            dialog_hook = stubs + 0x8C
            dialog_vt = stubs + 0xA0
            u.mem_write(dialog_hook, b'\xCC')
            put(dialog_vt + 12, dialog_hook)
            put(child_a, dialog_vt)
            put(child_b, dialog_vt)

            def dialog_text():
                rel = u.reg_read(UC_X86_REG_ECX) - (dialog + 812)
                i, rem = divmod(rel, 32)
                assert rem == 0 and 0 <= i < len(shown)
                edit_slots.append(i)
                ret(value=texts + i * 24)

            def clear_control():
                child = u.reg_read(UC_X86_REG_ECX)
                src, = args(1)
                assert str_at(src) == b''
                clears.append(child)
                ret(4)

            hook(0x46E5C7, dialog_text)
            hook(dialog_hook, clear_control)
            previous_live = dict(live)
            call(0x4A772A, this=dialog)
            assert edit_slots == list(range(24)) and clears == [child_a]
            assert tuple(get(dialog + 2980 + i * 4) for i in range(24)) == flags_expected
            for i, text in enumerate(shown):
                assert str_at(texts + i * 24) == text
                call(0x402362, this=texts + i * 24)
            assert live == previous_live
        finally:
            for handle_hook in hooks[match_hooks:]:
                u.hook_del(handle_hook)
            del hooks[match_hooks:]
            for va, value in saved_match.items():
                put(va, value)
        call(0x64F173, this=filters)
        assert not live and not file_open


        # Replay the dispatcher with all five native consumers enabled. The
        # boundaries remain deframed deliveries, TX capture and memory-backed SSDs.
        sysobj, questobj = cache + 0x14800, cache + 0x14A00
        facade, socket, app, txbytes = (cache + off for off in (0x15400, 0x15500, 0x15600, 0x16800))
        for va, val in ((0x8D5E64, servers), (0x8D2760, facade), (0x8D1ACC, app)):
            saved[va] = get(va)
            put(va, val)
        put(facade + 40, socket)
        put(socket, 0x818DBC)
        inbox = iter(())
        outgoing = []
        received = []
        current_rx = None

        def boot_allocate():
            obj = u.reg_read(UC_X86_REG_ECX)
            capacity, _ = args(2)
            assert 26 <= capacity <= 0x800
            u.mem_write(obj + 4, st.pack('<4I', 0, capacity, txbytes, 0))
            ret(8, obj)

        def boot_send():
            obj = u.reg_read(UC_X86_REG_ECX)
            assert get(obj + 12) == txbytes and get(obj + 20) == 0 and get(obj + 28) == 2
            outgoing.append(bytes(u.mem_read(txbytes, get(obj + 24))))
            ret(value=1)

        def boot_poll():
            nonlocal current_rx
            obj, timeout, interval = args(3)
            assert (u.reg_read(UC_X86_REG_ECX), timeout, interval) == (facade, 10000, 100)
            if current_rx is not None:
                assert obj == current_rx[0] and get(obj + 28) == 0
            opcode, fields, consumed = next(inbox)
            received.append(opcode)
            packet = st.pack('>H', opcode ^ 0xA569) + fields
            u.mem_write(buf, packet)
            u.mem_write(obj + 12, st.pack('<6I', buf, 0, 0, len(packet), 0, 3))
            current_rx = (obj, consumed + 2)
            assert get(socket + 32) == (3 if opcode in (1, 51) else 0)
            ret(12, 1)

        def boot_check_cursor():
            assert current_rx is not None
            obj, expected = current_rx
            assert get(obj + 28) == expected, (received[-1], get(obj + 28), expected)

        for va in (0x62700B, 0x62704B, 0x627109, 0x627167):
            hook(va, boot_check_cursor)
        # 0x627097 is also reached without RX67 when cfg37 is off.
        hook(0x627097, lambda: boot_check_cursor() if config37 else None)
        hook(0x727340, boot_allocate)
        for va in (0x720C90, 0x5FDB1C):
            hook(va, ret)  # capture buffer belongs to this fixture
        hook(0x5FDCA3, boot_send)
        hook(0x660FCB, boot_poll)

        def wire_byte(v):
            return bytes([v ^ 0x5A])

        def update(raw):
            return wire_byte(1) + stream_field(raw, 3)

        only_row = b'\x01\x09' + str32(b'Aux') + str32(b'One')
        image_initial_raw = b'\1\0\0' + str32(b'Initial') + b'\0'
        variants = ((8, False, True, True), (4, True, False, True),
                    (4, True, True, True), (8, False, True, False))
        for region, cfg37, primary_updates, image_matches in variants:
            put(flags, region)
            put(socket + 32, 0)
            put(app + 3348, 0xCCCCCCCC)
            use_cfg54 = False
            config37 = cfg37
            boot_files[pfile] = boot_image
            boot_files[sfile] = disk_image(secondary)
            initial_image = boot_files[image_file] = disk_image(image_initial_raw)
            boot_files[filter_file] = disk_image(b'\0\0')
            for path in (b'csysstr.ssd', b'csysqstr.ssd'):
                boot_files[path] = disk_image(string_data((b'Name', b'Old')))
            u.mem_write(servers, bytes(0x100))
            assert call(0x660B22, override, this=servers)[0] == 1
            assert call(0x4BBADF, this=dyn)[0] == dyn
            assert call(0x4BBF5B, zlib.adler32(boot_files[image_file][13:], 0), this=dyn)[0] == 1
            assert call(0x657F0F, this=sysobj)[0] == sysobj
            assert call(0x657BE7, this=questobj)[0] == questobj
            assert call(0x64EEAE, this=filters)[0] == filters
            stamps = [zlib.adler32(boot_files[path][13:], 0) for path in (image_file, b'csysstr.ssd')]
            if cfg37:
                stamps.append(zlib.adler32(boot_files[b'csysqstr.ssd'][13:], 0))
            stamps.extend(zlib.adler32(boot_files[path][13:], 0) for path in (pfile, filter_file))
            if region & 4:
                stamps.append(zlib.adler32(boot_files[sfile][13:], 0))
            sys_new = string_data((b'Name', b'System'))
            quest_new = string_data((b'Name', b'Quest'))
            list_fields = update(primary) if primary_updates else wire_byte(0)
            if region & 68:
                list_fields += update(only_row)
            list_body = list_fields + (wire_byte(0xA7) if region & 4 else b'')
            img_update = image_initial_raw if image_matches else b'\1\0\0' + str32(b'Another') + b'\1'
            sequence = [(192, update(img_update), None), (2, update(sys_new), None)]
            if cfg37:
                sequence.append((67, update(quest_new), None))
            sequence += [(1, list_body, len(list_fields) + int(bool(region & 4 and primary_updates))),
                         (51, update(filter_raw), None)]
            inbox = iter((op, body, len(body) if cursor is None else cursor) for op, body, cursor in sequence)
            current_rx = None
            received.clear()
            outgoing.clear()
            calls.clear()
            assert call(0x626F1D)[0] == 2 and not file_open
            assert next(inbox, None) is None and received == [op for op, _, _ in sequence]
            assert outgoing == [b'\xA5\x69' + b''.join(st.pack('>I', x ^ 0x96CA5395) for x in stamps)]
            assert get(app + 3348) == (0xA7 if region & 4 and primary_updates else 0xCCCCCCCC)
            expected_writes = ([image_file] if image_matches else []) + [b'csysstr.ssd']
            if cfg37:
                expected_writes.append(b'csysqstr.ssd')
            expected_writes += ([pfile] if primary_updates else []) + ([sfile] if region & 68 else []) + [filter_file]
            assert [item for item in calls if isinstance(item, tuple) and item[0] == 'boot-open'] == [
                ('boot-open', path, 'write') for path in expected_writes]
            assert get(dyn + 8) == (stamps[0] if image_matches else 0)
            assert dyn_rows(0) == ([b'Initial'] if image_matches else [])
            assert saved_raw(image_file) == image_initial_raw
            if not image_matches:
                assert boot_files[image_file] == initial_image
            assert saved_raw(b'csysstr.ssd') == sys_new and saved_raw(filter_file) == filter_raw
            if cfg37:
                assert saved_raw(b'csysqstr.ssd') == quest_new
            if primary_updates:
                assert endpoints() == [(1, b'192.0.2.34', 4242, 5)] and saved_raw(pfile) == primary
            else:
                assert len(endpoints()) == 16 and boot_files[pfile] == boot_image
            if region & 68:
                assert extra_rows(116) == [(0, 9, b'Aux', b'One')] and not extra_rows(8)
                assert saved_raw(sfile) == only_row
            for obj, fini in ((sysobj, 0x657EC1), (questobj, 0x657B99), (dyn, 0x4BBB3D), (filters, 0x64F173)):
                call(fini, this=obj)
            for offset, finish in ((8, 0x65E86A), (20, 0x65E89D), (32, 0x65E903), (116, 0x65E86A)):
                call(finish, this=servers + offset)
            assert not live
            bump = heap


    finally:
        for handle_hook in hooks:
            u.hook_del(handle_hook)
        for address, value in saved.items():
            put(address, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x325000)
    print('native bootstrap dispatcher plus native consumers passed (4 offline sequences)')
    print('native room-info passed (TX83: 14 bodies and 28 host-gate skips; RX94: 16 dispatch/update cases)')
    print('native filter matching passed (41 ASCII wrapper cases and 1 dialog pass over 24 slots)')
    print('native local package and image readiness passed (8 package, 4 image, and 1 cleanup cases)')
    print('native dynamic-image selection passed (17 draws/gates and 3 class-key cases)')
    print('native dynamic-image resource routing passed (8 category-6 cases, no transfer)')
    print('native bootstrap image/filter caches passed (7 image cases, 6 filter replies)')
    print('native bootstrap string caches passed (14 updates/replays across RX2/RX67)')
    print('native bootstrap server-list passed (11 startup/update cases, memory-only SSD)')
    print('native SmartStream/SSD passed (40 writer/reader fields, 1 empty read, 5 SSD round trips, 4 bundled files, 2 open failures, 3 channel-cache cases)')


verify_smart_stream_and_ssd()


def verify_local_pack_envelope():
    """Extract a valid, synthetic two-member local package, with no disk I/O."""
    mem = 0x10D00000
    src, stub, base = mem, mem + 0x1000, b'ndadata\\Fixture'
    files, handles, live = {}, {}, set()
    events, hooks = [], []
    heap = mem + 0x4000

    def args(n):
        sp = u.reg_read(UC_X86_REG_ESP)
        return st.unpack(f'<{n}I', u.mem_read(sp + 4, 4 * n))

    def done(result=0, pop=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, result)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, st.unpack('<I', u.mem_read(sp, 4))[0])

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def text(addr):
        raw = bytes(u.mem_read(addr, 48)).split(b'\0', 1)[0]
        assert raw.isascii() and len(raw) < 48
        return raw

    def create():
        name, access, share, security, disposition, attrs, template = args(7)
        assert (security, attrs, template) == (0, 0x80, 0)
        path = text(name)
        writing = access == 0x40000000
        assert (access, share, disposition) == ((0x40000000, 0, 2) if writing else (0x80000000, 1, 3))
        events.append(('open', path))
        assert path in tuple(base + ext for ext in (b'.pak', b'.idx', b'.idd'))
        if writing:
            assert path != base + b'.pak'
            files[path] = bytearray()
        elif path not in files:
            done(0xFFFFFFFF, 28)
            return
        fd = 0x41 if not writing else 0x42
        assert fd not in handles
        handles[fd] = (path, 0, writing)
        done(fd, 28)

    def io(writing):
        fd, ptr, count, actual, overlapped = args(5)
        path, pos, write_flag = handles[fd]
        assert writing == write_flag and overlapped == 0 and 0 < count < 0x1000
        if writing:
            assert len(files[path]) == pos
            files[path].extend(u.mem_read(ptr, count))
        else:
            assert pos + count <= len(files[path])
            u.mem_write(ptr, bytes(files[path][pos:pos + count]))
        handles[fd] = (path, pos + count, write_flag)
        u.mem_write(actual, st.pack('<I', count))
        done(1, 20)

    def close():
        fd, = args(1)
        del handles[fd]
        done(1, 4)

    def delete():
        path = text(args(1)[0])
        assert not handles and path == base + b'.pak'
        events.append(('delete', path))
        del files[path]
        done(1, 4)

    def copy_text(append):
        dst, source = args(2)
        out = (text(dst) if append else b'') + text(source)
        u.mem_write(dst, out + b'\0')
        done(dst, 8)

    def compare():
        a, b = map(text, args(2))
        done(((a > b) - (a < b)) & 0xFFFFFFFF, 8)

    def allocate(n):
        nonlocal heap
        addr = heap
        heap += (max(1, n) + 15) & ~15
        assert heap < mem + 0x60000
        u.mem_write(addr, bytes(max(n, 1)))
        live.add(addr)
        done(addr)

    def free():
        ptr, = args(1)
        if ptr:
            live.remove(ptr)
        done()

    imports = ((0x7F4214, create), (0x7F4204, lambda: io(False)), (0x7F41FC, lambda: io(True)),
               (0x7F4278, close), (0x7F4280, delete), (0x7F41EC, lambda: copy_text(False)),
               (0x7F429C, lambda: copy_text(True)), (0x7F4174, compare))
    saved = {addr: bytes(u.mem_read(addr, 4)) for addr, _ in imports}
    u.mem_map(mem, 0x60000)
    u.mem_map(0, 0x1000)
    u.mem_write(0, b'\xff' * 4)
    try:
        for i, (addr, fn) in enumerate(imports):
            entry = stub + i * 4
            u.mem_write(addr, st.pack('<I', entry))
            u.mem_write(entry, b'\xCC')
            hook(entry, fn)
        for addr in (0x6AE9F5, 0x6B6779):
            hook(addr, lambda: allocate(args(1)[0]))
        hook(0x6E1430, lambda: allocate(args(3)[1] * args(3)[2]))
        for addr in (0x6B1C93, 0x6B6627):
            hook(addr, free)
        u.mem_write(src, base + b'\0')
        parts = (b'Synthetic index contents', b'Synthetic archive bytes\0' * 13)
        packed = [zlib.compress(part) for part in parts]
        package = b'PACK0001' + b''.join(st.pack('<II', len(p), len(raw)) + p for p, raw in zip(packed, parts))
        pak, idx, idd = (base + ext for ext in (b'.pak', b'.idx', b'.idd'))
        assert call(0x663F4E, src, 0)[0] == 0
        assert not handles and not live and events == [('open', pak)] and not files
        for remove in (0, 1):
            files.clear()
            events.clear()
            files[pak] = bytearray(package)
            assert call(0x663F4E, src, remove)[0] == 1
            assert not handles and not live and (bytes(files[idx]), bytes(files[idd])) == parts
            assert events == [('open', pak), ('open', idx), ('open', idd)] + ([('delete', pak)] if remove else [])
            assert (pak not in files) == bool(remove)
    finally:
        for handle_hook in hooks:
            u.hook_del(handle_hook)
        for addr, old in saved.items():
            u.mem_write(addr, old)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x60000)
    print('native PACK0001 envelope passed (2 valid extractions and 1 missing-file case)')


verify_local_pack_envelope()

# Prefix/state only, with the client's genuine vtable for slot +44/+48.
u.mem_write(s1,st.pack('<32I',0x818dbc,*([0]*31)))
call(0x724eb0,102,192,231,this=s1); call(0x724ed0,40,40,3,3,this=s1)
u.mem_write(wire,b'\x77'); assert call(0x724f30,wire,this=s1)[0]==1
assert st.unpack('<I',u.mem_read(s1+36,4))[0]==0x12
assert call(0x724f30,wire,this=s1)[0]==1
call(0x724fa0,wire,this=s1); assert bytes(u.mem_read(wire,1))==b'\x11'
u.mem_write(s1+52,st.pack('<II',43,43)); call(0x724fa0,wire,this=s1); assert bytes(u.mem_read(wire,1))==b'\x12'
u.mem_write(wire,b'\x68'); assert call(0x724f30,wire,this=s1)[0]==1
u.mem_write(wire,b'\x77'); assert call(0x724f30,wire,this=s1)[0]==0
print('prefix latch / next rx and tx / reject old prefix passed')
# Reject a changed checksum using known-valid encoded workspaces.
for rx,lenfn,off in [(0x7217c0,0x7219d0,2),(0x722370,0x722560,1)]:
 for mode in (1,2,3):
  data=b'\xa5\x25\x59'; k=40; lw=4 if mode==3 else 2; cw=4 if mode==1 else 1; crcval=crc(data,k,8*cw,0x04c11db7 if mode==1 else 7)
  frame=bytes([0xa5])*off + (3^(0x96ca5395 if mode==3 else 0xa569)).to_bytes(lw,'big') + enc(data,k) + crcval.to_bytes(cw,'big'); u.mem_write(s2,st.pack('<9I',vt,0,4096,p2,0,0,0,0,mode)); u.mem_write(wire,frame[:-1]+bytes([frame[-1]^1]))
  assert call(rx,wire,len(frame),0,0,k,this=s2)[0]==0
print('CRC negative cases',6)
E=b[0x4ce480:0x4cf480]; D=b[0x4cf480:0x4d0480]
for j in range(16):
 assert E[256*j:256*j+2] == D[256*j:256*j+2] == b"\x00\x01"
 for x in range(256):
  assert E[256*j+D[256*j+x]]==x
  assert call(0x725560,j,x)[0]&255==E[256*j+x]
  assert call(0x725580,j,x)[0]&255==D[256*j+x]
for mode0base in (False,True):
 for j in range(16):
  op=0x1234 if mode0base else 0x34; serial=op.to_bytes(2 if mode0base else 1,'big')+b'ABC'
  n=len(serial); head=4 if mode0base else 3
  u.mem_write(s1,st.pack('<8I',vt,0,4096,p1,0,op,n,0)); u.mem_write(s2,st.pack('<9I',vt,0,4096,p2,0,0,0,0,0)); u.mem_write(p1,serial); u.mem_write(wire,bytes([0xa5])*(head+n))
  assert call(0x721230 if mode0base else 0x721e00,wire,head+n,1,j,40,this=s1)[0]==1
  encop=bytes([E[256*j+0x34]]+([E[256*j+0x12]] if mode0base else [])); assert bytes(u.mem_read(wire+head,n))==encop+b'ABC'
  assert call(0x7217c0 if mode0base else 0x722370,wire,head+n,1,j,40,this=s2)[0]==1
  assert bytes(u.mem_read(p2,n))==serial
print('mode0 lookup verified both directions for 16*256 selectors/bytes, and 32 mapped frame round trips')
print('map hashes',hashlib.sha256(E).hexdigest(),hashlib.sha256(D).hexdigest())
# Disk envelope: both the declared lengths and original x86 checksum.
for name, (plain_len, expected_stamp) in {
    'multisvr.ssd': (116, 0xB99817E0),
    'csysstr.ssd': (226599, 0xE734D04F),
    'fxdynimginfo.ssd': (281, 0x084341A5),
    'filterstr.ssd': (410, 0x000E496D),
}.items():
    ssd = (root / name).read_bytes()
    assert ssd[:4] == b'ssi1' and ssd[8] == 0x18 and ssd[13] == 1
    assert st.unpack_from('<I', ssd, 9)[0] == len(ssd) - 13
    plain = zlib.decompress(ssd[18:])
    assert len(plain) == st.unpack_from('<I', ssd, 14)[0] == plain_len
    stored = st.unpack_from('<I', ssd, 4)[0]
    assert stored == zlib.adler32(ssd[8:], 0)
    scratch = 0x10100000
    u.mem_map(scratch, 0x20000)
    u.mem_write(scratch, ssd[8:])
    actual = call(0x6e12d0, 0, scratch, len(ssd)-8)[0]
    stamp = call(0x6e12d0, 0, scratch + 5, len(ssd)-13)[0]
    assert stamp == zlib.adler32(ssd[13:], 0) == expected_stamp
    u.mem_unmap(scratch, 0x20000)
    assert actual == stored, (name, hex(actual), hex(stored))
    print(name, 'inflated bytes', len(plain), 'checksum', hex(stored), 'stream stamp', f'0x{stamp:08x}')
    # Cross-check the no-extension record layouts in the supplied caches.
    if name == 'multisvr.ssd':
        assert plain[0] == 0  # zero groups in this fixture
        hosts = st.unpack_from('<H', plain, 1)[0]
        assert hosts == 16 and len(plain) == 3 + 7 * hosts + 1
        assert plain[-1] == 0
    else:
        records = st.unpack_from('<H', plain)[0]
        lead, strings, tail, expected = {
            'csysstr.ssd': (0, 2, 0, 5335),
            'fxdynimginfo.ssd': (1, 1, 1, 8),
            'filterstr.ssd': (1, 2, 0, 30),
        }[name]
        assert records == expected
        cursor = 2
        for _ in range(records):
            if name == 'filterstr.ssd':
                assert plain[cursor] == 0  # only the zero bucket family is present
            cursor += lead
            for field in range(strings):
                length = st.unpack_from('<I', plain, cursor)[0]
                if name == 'filterstr.ssd' and field == 1:
                    assert length == 0  # this sample cannot establish its semantics
                cursor += 4 + length
                assert cursor <= len(plain)
            cursor += tail
        assert cursor == len(plain)

# The phase dispatch slots belong to specific vtable subobjects.
for vtable, slots in {
    0x80853C: {184: 0x4D9538, 364: 0x4D91E0, 372: 0x4D9BB1},
    0x8086FC: {184: 0x4D9538, 364: 0x4DA8AE, 372: 0x4D9BB1},
    0x80A354: {184: 0x5053AF, 364: 0x4DA8AE, 372: 0x4FBB93,
               376: 0x4FA757, 392: 0x5012DD, 396: 0x4F9108, 408: 0x4F951C},
    0x80AE94: {184: 0x524A9A, 364: 0x4D91E0, 372: 0x518585,
               384: 0x5167EE, 388: 0x523C29},
    0x818EB4: {32: 0x720A40, 40: 0x720A80},
}.items():
    for offset, target in slots.items():
        assert st.unpack('<I', u.mem_read(vtable + offset, 4))[0] == target
print('gameplay phase vtables passed')

# Run result prefix and trailing per-human bytes without invoking game/UI code.
result_doc = S + 0xB000
for degree in (0, 3):
    for human_slots in ((), (0,), (1, 4, 7), tuple(range(8))):
        prefix = bytes([7, 33, 128, 192, 254])
        extras = bytes(101 + slot for slot in human_slots)
        decoded = prefix + extras
        opcode = (151 ^ (0xA569 if degree else 0)).to_bytes(2, 'big')
        body = opcode + bytes(value ^ (0x5A if degree else 0) for value in decoded)
        u.mem_write(p1, body)
        u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(body), 0, degree))
        assert call(0x722920, this=s1)[0] & 0xFFFF == 151
        u.mem_write(result_doc, bytes(0x3B28))
        call(0x442C83, s1, this=result_doc)
        assert st.unpack('<5I', u.mem_read(result_doc + 983 * 4, 20)) == tuple(prefix)
        assert st.unpack('<I', u.mem_read(s1 + 28, 4))[0] == 7
        for slot in human_slots:
            u.mem_write(result_doc + 4 * (988 + 40 * slot), st.pack('<I', 1))
        call(0x442C4E, s1, this=result_doc)
        values = [st.unpack('<I', u.mem_read(result_doc + 4 * (1027 + 40 * slot), 4))[0]
                  for slot in range(8)]
        assert values == [101 + slot if slot in human_slots else 0 for slot in range(8)]
        assert st.unpack('<I', u.mem_read(s1 + 28, 4))[0] == len(body)
print('result prefix and sparse per-human tail passed (8 synthetic cases)')

# Stop at each native handler entry: verify opcode comparisons and cursor
# without running gameplay side effects or depending on initialized globals.
# The return-to-room branch uses a local channel lookup. Give that lookup a
# synthetic 'no channel' state so it does not require any channel table.
manager_global = 0x8D2760
saved_manager = bytes(u.mem_read(manager_global, 4))
u.mem_write(manager_global, st.pack('<I', p2))
u.mem_write(p2 + 20, st.pack('<i', -1))

routes = (
    (0x80A354, 0x5053AF, 103, 0x4DA8AE),
    (0x80A354, 0x5053AF, 104, 0x4FBB93),
    (0x80A354, 0x5053AF, 105, 0x5012DD),
    (0x80A354, 0x5053AF, 107, 0x4FBE7D),
    (0x80A354, 0x5053AF, 108, 0x4FA757),
    (0x80A354, 0x5053AF, 109, 0x4F9108),
    (0x80A354, 0x5053AF, 111, 0x4FA2E6),
    (0x80A354, 0x5053AF, 112, 0x502AE6),
    (0x80A354, 0x5053AF, 113, 0x504DBE),
    (0x80A354, 0x5053AF, 114, 0x50151A),
    (0x80A354, 0x5053AF, 115, 0x5015A8),
    (0x80A354, 0x5053AF, 116, 0x4FCE8B),
    (0x80A354, 0x5053AF, 117, 0x4F9BD3),
    (0x80A354, 0x5053AF, 118, 0x502D04),
    (0x80A354, 0x5053AF, 368, 0x501DF4),
    (0x80AE94, 0x524A9A, 105, 0x517851),
    (0x80AE94, 0x524A9A, 137, 0x51EE2C),
    (0x80AE94, 0x524A9A, 151, 0x523C29),
    (0x80AE94, 0x524A9A, 156, 0x51F7AE),
    (0x80AE94, 0x524A9A, 369, 0x52110A),
)
def on_handler(uc, address, _size, hit):
    hit.append(address)
    uc.emu_stop()

for stage_vt, dispatch, opcode, target in routes:
    hit = []
    u.mem_write(result_doc, st.pack('<I', stage_vt))
    u.mem_write(p1, (opcode ^ 0xA569).to_bytes(2, 'big'))
    u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, 2, 0, 3))
    hook = u.hook_add(UC_HOOK_CODE, on_handler, user_data=hit, begin=target, end=target)
    try:
        call(dispatch, s1, this=result_doc, stop_at=target)
        assert hit == [target], (hex(dispatch), opcode, hex(target))
        assert st.unpack('<I', u.mem_read(s1 + 28, 4))[0] == 2
    finally:
        u.hook_del(hook)
u.mem_write(manager_global, saved_manager)
print(f'native stage opcode dispatch and cursor passed ({len(routes)} routes)')

# Result component table (the active component chooses the schema, not a
# variant selector in the packet). Read pointer values from the supplied PE.
for component, entry in {
    0x80B4AC: 0x5307EC,  # base
    0x80B5BC: 0x5319D4,  # Bula
    0x80BA7C: 0x536717,  # Captain
    0x80BF44: 0x5374EC,  # Event2004
    0x80CE64: 0x5403BE,  # Survival
    0x80DE64: 0x5485CA,  # StageClear
    0x81020C: 0x55E576,  # RabbitCatch
    0x81056C: 0x561993,  # AIBattle
}.items():
    assert st.unpack('<I', u.mem_read(component + 84, 4))[0] == entry


def verify_result_records():
    # Minimal guest state: SEH link, room slots with short names, and the three
    # configuration entries. The record readers and config lookups run natively.
    config = S + 0x10000
    session = S + 0x10400
    roster = S + 0x10800
    users = S + 0x12000
    mode_state = S + 0x14000
    bula_values = [0xA100 + slot for slot in range(8)]
    u.mem_write(mode_state, st.pack('<8I', *bula_values))
    u.mem_write(mode_state + 32, bytes((0, 0, 0, 0, 1, 0, 1, 0)))
    feature_ids = (8, 30, 58)
    config_global, session_global = 0x921760, 0x8D1814
    saved_config = bytes(u.mem_read(config_global, 4))
    saved_session = bytes(u.mem_read(session_global, 4))
    string_global = 0x8D1928
    saved_strings = bytes(u.mem_read(string_global, 4))
    # Keep batch tests independent from the Windows localization runtime.
    # The lookup shim serves the shipped AIName entry; the format shim checks
    # the original arguments and supplies a short inline string to the reader.
    string_manager, ai_entry = S + 0x14200, S + 0x14300
    strings = zlib.decompress((root / 'csysstr.ssd').read_bytes()[18:])
    marker = st.pack('<I', 6) + b'AIName'
    assert strings.count(marker) == 1
    value_pos = strings.index(marker) + len(marker)
    value_len = st.unpack_from('<I', strings, value_pos)[0]
    ai_prefix = strings[value_pos + 4:value_pos + 4 + value_len]
    assert ai_prefix.decode('cp950') == '電腦'
    u.mem_write(ai_entry, ai_prefix + b'\0')
    u.mem_write(ai_entry + 16, st.pack('<II', ai_entry + len(ai_prefix), ai_entry + 16))

    def read32(address):
        return st.unpack('<I', u.mem_read(address, 4))[0]

    def return_from_shim(sp, pop_bytes=0):
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop_bytes)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    lookups, formats = [], []

    def lookup_ai(uc, _address, _size, _data):
        sp = uc.reg_read(UC_X86_REG_ESP)
        assert uc.reg_read(UC_X86_REG_ECX) == string_manager
        assert bytes(uc.mem_read(read32(sp + 4), 7)) == b'AIName\0'
        lookups.append(1)
        uc.reg_write(UC_X86_REG_EAX, ai_entry)
        return_from_shim(sp, 4)

    def format_ai(uc, _address, _size, _data):
        sp = uc.reg_read(UC_X86_REG_ESP)
        dest, fmt, prefix, number = st.unpack('<4I', uc.mem_read(sp + 4, 16))
        assert bytes(uc.mem_read(fmt, 5)) == b'%s%d\0'
        expected_prefix = ai_prefix if read32(string_global) else b''
        assert bytes(uc.mem_read(prefix, len(expected_prefix) + 1)) == expected_prefix + b'\0'
        formats.append(number)
        name = expected_prefix + str(number).encode()
        assert len(name) < 16 and read32(dest + 20) == dest + 16
        uc.mem_write(dest, name + b'\0')
        uc.mem_write(dest + 16, st.pack('<I', dest + len(name)))
        return_from_shim(sp)

    shims = [u.hook_add(UC_HOOK_CODE, callback, begin=addr, end=addr) for addr, callback in (
        (0x657E73, lookup_ai), (0x4448FC, format_ai),
    )]
    u.mem_map(0, 0x1000)  # Unicorn's flat FS: Windows x86 SEH head at FS:[0].
    u.mem_write(0, st.pack('<I', 0xFFFFFFFF))
    u.mem_write(config_global, st.pack('<I', config))
    u.mem_write(session_global, st.pack('<I', session))
    u.mem_write(session + 118 * 4, st.pack('<I', roster))
    for slot in range(8):
        user = users + 0x200 * slot
        name = f'Slot{slot}'.encode() + b'\0'
        u.mem_write(roster + 492 * slot + 16, st.pack('<I', user))
        u.mem_write(user + 8, name)
        u.mem_write(user + 8 + 20, st.pack('<I', user + 8 + 16))

    bounds = ((1000, 0xFFFF), (998, 0x8000), (0, 999))
    cases = 0
    try:
        for flags in range(8):
            nodes = [config + 0x80 + 0x20 * k for k in range(3)]
            u.mem_write(config + 8 * 4, st.pack('<I', nodes[1]))
            for k, node in enumerate(nodes):
                left, right = (nodes[0], nodes[2]) if k == 1 else (0, 0)
                u.mem_write(node + 8, st.pack('<4I', left, right, feature_ids[k], (flags >> k) & 1))
            for degree in (0, 3):
                def scalar(size, value):
                    mask = {1: 0x5A, 2: 0xA569, 4: 0x96CA5395}[size] if degree else 0
                    return (value ^ mask).to_bytes(size, 'big')

                for handler, local_args in (
                    (0x444D0B, ()), (0x444D3A, (mode_state,)), (0x444D64, ()),
                    (0x444DC3, (mode_state + 32,)), (0x444E0C, ()), (0x444DED, ()),
                ):
                    for humans, ais, localized in (
                        ((1, 4, 7), (), False), (tuple(range(8)), (), False),
                        ((0, 4, 7), (2, 5, 6), False), ((0, 4, 7), (2, 5, 6), True),
                    ):
                        lookups.clear()
                        formats.clear()
                        u.mem_write(string_global, st.pack('<I', string_manager if localized else 0))
                        body = bytearray(scalar(2, 151))
                        body += b''.join(scalar(1, x) for x in (1, 0, 0, 0, 0))
                        expected = [{} for _ in range(8)]
                        for slot in range(8):
                            if slot in ais:
                                body += scalar(1, 2)
                                for offset, size, value in ((68, 1, 1 if slot == 5 else 2), (72, 1, 0xA0 + slot),
                                                            (76, 1, 0xB0 + slot), (104, 2, 0xFF00 + slot)):
                                    body += scalar(size, value)
                                    expected[slot][offset] = value
                                continue
                            if slot not in humans:
                                # Unknown kind is downgraded to empty, consuming no more bytes.
                                body += scalar(1, 255 if slot == 3 else 0)
                                continue
                            body += scalar(1, 1) + scalar(4, 0x99887700 + slot)
                            a, b = bounds[slot % len(bounds)]
                            fields = [(68, 1, slot % 5), (72, 1, slot), (76, 1, 20 + slot), (80, 1, 30 + slot),
                                      (84, 4, 0x12345600 + slot), (88, 1, 0xF0 + slot), (92, 4, 0xAABBCC00 + slot),
                                      (96, 2, a), (100, 2, b), (104, 2, 300 + slot), (108, 1, 1)]
                            if flags & 1:
                                fields.append((112, 1, 2))
                            fields += [(116, 2, 0x20), (120, 2, 500 + slot), (124, 4, 0xFEDCBA00 + slot)]
                            if flags & 2:
                                fields.append((128, 1, 60 + slot))
                            if flags & 4:
                                fields += [(132, 2, 1200 + slot), (136, 4, 0x66770000 + slot), (140, 4, 0x11220000 + slot)]
                            if handler == 0x444D64:
                                fields += [(152, 1, 80 + slot), (None, 4, 0xF0E0D000 + slot)]
                            elif handler == 0x444E0C:
                                fields += [(144, 1, 80 + slot), (148, 1, 90 + slot)]
                            for offset, size, value in fields:
                                body += scalar(size, value)
                                if offset is not None:
                                    expected[slot][offset] = min(value, 999) if offset in (96, 100, 132) else value
                        for slot in humans:
                            body += scalar(1, 100 + slot)
                            expected[slot][156] = 100 + slot
                        if handler == 0x444DED:
                            body += scalar(4, 0x11229988)
                        # Mark the next byte to test cursor, including when an extra field is missing.
                        body += scalar(1, 0xEE)
                        u.mem_write(p1, bytes(body))
                        u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(body), 0, degree))
                        u.mem_write(result_doc, bytes(0x3B28))
                        assert call(0x722920, this=s1)[0] & 0xFFFF == 151
                        call(0x442C83, s1, this=result_doc)
                        # The localized mixed roster also exercises two-local-player
                        # numbering and outcome selection (the first local player wins).
                        local_count = 2 if localized else 1
                        local_slots = (humans[0], humans[1] if localized else 0)
                        u.mem_write(result_doc + 8, st.pack('<4I', local_count, 0, *local_slots))
                        call(handler, s1, *local_args, this=result_doc)
                        label = (hex(handler), flags, degree, humans, ais, localized)
                        assert formats == [slot - local_count + 1 for slot in ais], label
                        assert len(lookups) == (len(ais) if localized else 0), label
                        assert st.unpack('<I', u.mem_read(s1 + 28, 4))[0] == len(body) - 1, label
                        assert call(0x7228C0, this=s1)[0] & 0xFF == 0xEE, label
                        for slot, fields in enumerate(expected):
                            record = u.mem_read(result_doc + 988 * 4 + 160 * slot, 160)
                            assert st.unpack_from('<I', record)[0] == (2 if slot in ais else int(slot in humans)), label
                            if slot in humans:
                                assert record[4:10] == f'Slot{slot}\0'.encode(), label
                            if slot in ais:
                                prefix = ai_prefix if localized else b''
                                assert record[4:].split(b'\0', 1)[0] == prefix + str(slot - local_count + 1).encode(), label
                                for offset in (80, 84, 88, 92, 96, 100, 108, 112, 116, 120, 124, 128,
                                               132, 136, 140, 144, 148, 152, 156):
                                    assert st.unpack_from('<I', record, offset)[0] == 0, (label, slot, offset)
                            for offset, value in fields.items():
                                assert st.unpack_from('<I', record, offset)[0] == value, (label, slot, offset)
                        assert read32(result_doc + 1320 * 4) == sum(
                            fields.get(68, 5) < 2 for fields in expected
                        ), label
                        assert read32(result_doc + 1321 * 4) == (0 if localized else 0xFFFFFFFF), label
                        assert read32(result_doc + 1322 * 4) == humans[0] % 5, label
                        if handler == 0x444D3A:
                            assert list(st.unpack('<8I', u.mem_read(result_doc + 1310 * 4, 32))) == bula_values, label
                        if handler == 0x444DC3:
                            assert st.unpack('<I', u.mem_read(result_doc + 1318 * 4, 4))[0] == 4, label
                        if handler == 0x444D64:
                            assert st.unpack('<I', u.mem_read(result_doc + 1308 * 4, 4))[0] == 0xF0E0D000 + humans[-1], label
                        if handler == 0x444DED:
                            assert st.unpack('<I', u.mem_read(result_doc + 1309 * 4, 4))[0] == 0x11229988, label
                        assert st.unpack('<I', u.mem_read(0, 4))[0] == 0xFFFFFFFF, label
                        cases += 1
    finally:
        u.mem_write(config_global, saved_config)
        u.mem_write(session_global, saved_session)
        for hook in shims:
            u.hook_del(hook)
        u.mem_write(string_global, saved_strings)
        u.mem_unmap(0, 0x1000)
    print(f'native result variants and cursor passed ({cases} synthetic cases)')


verify_result_records()


def tcp_rx_fixture_frame(opcode, prefix, counter, body=b''):
    data = st.pack('>H', opcode ^ 0xA569) + bytes(x ^ 0x5A for x in body)
    return (bytes((prefix, 0xA5)) + st.pack('>I', len(data) ^ 0x96CA5395)
            + enc(data, counter) + bytes((crc(data, counter, 8, 7),)))


def preload_tcp_rx_fixture(sock, fifo, contents, counter=40):
    u.mem_write(sock, bytes(0x84))
    for off, val in ((0, 0x818DBC), (28, 1), (32, 3), (68, 4096), (84, fifo), (112, len(contents))):
        u.mem_write(sock + off, st.pack('<I', val))
    call(0x724EB0, 102, 192, 231, this=sock)
    call(0x724ED0, counter, 40, 3, 3, this=sock)
    call(0x724E90, 0x12, this=sock)
    u.mem_write(fifo, contents)


def verify_tcp_queue_lifecycle():
    """Native queue bookkeeping with valid frames and bounded in-memory I/O."""
    mem = 0x10C00000
    sock, fresh, tx_obj, rx_obj, packet_vt, sock_vt, stubs, block_vt, plain, decoded = (
        mem + off for off in (0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800, 0xA00)
    )
    small_tx, small_rx, grown, new_rx, new_tx = (
        mem + off for off in (0x1000, 0x1200, 0x1400, 0x10000, 0x31000)
    )
    hooks, realloc_requests, send_calls, recv_calls, close_calls, allocations = [], [], [], [], [], []
    ready = True
    incoming = b''
    send_count = 0
    moved_fill = 0xD5
    initial_fill = 0xA5

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def args(count):
        return st.unpack(f'<{count}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4 * count))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, callback):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: callback(), begin=addr, end=addr))

    def setup(rx_cap=24):
        u.mem_write(sock, bytes(0x84))
        u.mem_write(small_tx, bytes([initial_fill]) * 0x100)
        for off, value in ((0, sock_vt), (8, 0x71), (28, 1), (32, 3), (68, rx_cap), (80, rx_cap),
                           (84, small_rx), (92, 0x827F10), (100, 16), (104, small_tx)):
            put(sock + off, value)
        call(0x724EB0, 102, 192, 231, this=sock)
        call(0x724ED0, 40, 40, 3, 3, this=sock)
        call(0x724E90, 0x12, this=sock)
        realloc_requests.clear()

    def realloc():
        old, size = args(2)
        assert old == small_tx and get(sock + 100) == 16
        assert size in (32, 64, 128)
        realloc_requests.append(size)
        u.mem_write(grown, bytes([moved_fill]) * size)
        u.mem_write(grown, bytes(u.mem_read(old, 16)))
        ret(value=grown)

    def realloc_declined():
        size, = args(1)
        assert u.reg_read(UC_X86_REG_ECX) == sock + 92
        realloc_requests.append(size)
        ret(4)

    def send():
        src, n = args(2)
        assert u.reg_read(UC_X86_REG_ECX) == sock and src == get(sock + 104)
        assert n == get(sock + 116) and 0 <= send_count <= n
        send_calls.append((n, bytes(u.mem_read(src, send_count))))
        ret(8, send_count)

    def recv():
        dst, n = args(2)
        used = get(sock + 112)
        assert dst == small_rx + used and n == get(sock + 80) - used
        assert len(incoming) <= n
        recv_calls.append((used, n))
        u.mem_write(dst, incoming)
        ret(8, len(incoming))

    def malloc():
        size, = args(1)
        allocations.append(size)
        ret(value={0x1FFFE: new_rx, 0xC000: new_tx}[size])

    def close():
        handle, = args(1)
        close_calls.append(handle)
        ret(4)

    def queue(base, frame_size):
        body_size = frame_size - (5 if base else 4)
        opcode = (82 ^ 0xA569).to_bytes(2, 'big') if base else bytes([13 ^ 0x5A])
        payload = opcode + bytes((7 * i + 1) & 0xFF for i in range(body_size - len(opcode)))
        assert len(payload) == body_size
        u.mem_write(plain, payload)
        u.mem_write(tx_obj, st.pack('<8I', 0, 0, 256, plain, 0, 0, body_size, 2))
        result = call(0x7252F0 if base else 0x7253C0, tx_obj, this=sock)[0]
        return result, payload

    def reference(base, payload, counter, filler=initial_fill):
        prefix = ((0x12 + 231) ^ (192 + counter)) & 0xFF
        return bytes([prefix] + ([filler] if base else [])) + st.pack('>H', len(payload) ^ 0xA569) + (
            enc(payload, counter) + bytes([crc(payload, counter, 8, 7)]))

    old_globals = {addr: get(addr) for addr in (0x97483C, 0x7F463C)}
    u.mem_map(mem, 0x40000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        assert get(0x827F10 + 20) == 0x727200
        assert get(0x818DBC + 44) == 0x724F30 and get(0x818DBC + 48) == 0x724FA0
        u.mem_write(sock_vt, bytes(u.mem_read(0x818DBC, 76)))
        u.mem_write(block_vt, bytes(u.mem_read(0x827F10, 24)))
        put(sock_vt + 24, stubs)
        put(sock_vt + 20, stubs + 4)
        put(block_vt + 20, stubs + 8)
        put(packet_vt + 16, stubs + 16)
        put(0x7F463C, stubs + 12)
        put(0x97483C, 1)  # preinitialized Winsock flag, no WSAStartup
        hook(stubs, send)
        hook(stubs + 4, recv)
        hook(stubs + 8, realloc_declined)
        hook(stubs + 12, close)
        hook(stubs + 16, lambda: ret(4, 1))
        hook(0x7264F0, lambda: ret(4, int(ready)))
        hook(0x6B740A, realloc)
        hook(0x6B6779, malloc)

        for base in (True, False):
            for total, new_cap in ((16, 0), (17, 32), (33, 64), (65, 128), (129, 0)):
                setup()
                result, payload = queue(base, 8)
                assert result == 0
                first = reference(base, payload, 40)
                result, payload = queue(base, total - 8)
                assert realloc_requests == ([new_cap] if new_cap else [])
                assert get(sock + 100) == (new_cap or 16)
                if total == 129:
                    assert result == 14 and get(sock + 116) == 8 and get(sock + 56) == 43
                    assert bytes(u.mem_read(small_tx, 16)) == first + b'\xA5' * 8
                else:
                    assert result == 0 and get(sock + 116) == total and get(sock + 56) == 46
                    # The appended frame starts within the copied old capacity.
                    assert bytes(u.mem_read(get(sock + 104), total)) == first + reference(base, payload, 43)

            setup()
            assert queue(base, 8)[0] == 0
            put(sock + 92, block_vt)
            before = bytes(u.mem_read(small_tx, 16))
            assert queue(base, 9)[0] == 14 and realloc_requests == [32]
            assert (get(sock + 104), get(sock + 116), get(sock + 56)) == (small_tx, 8, 43)
            assert bytes(u.mem_read(small_tx, 16)) == before

        setup()
        raw = b'raw-fixture-data'
        assert len(raw) == 16
        u.mem_write(plain, raw)
        assert call(0x725490, plain, len(raw), this=sock)[0] == 0
        assert call(0x725490, plain, 1, this=sock)[0] == 14 and not realloc_requests
        assert (get(sock + 116), get(sock + 56)) == (16, 40)
        assert bytes(u.mem_read(small_tx, 16)) == raw

        setup()
        call(0x724ED0, 40, 0xFFFFFFFD, 3, 3, this=sock)
        frames = []
        for counter, size, filler in ((0xFFFFFFFD, 8, initial_fill), (0, 9, initial_fill), (3, 8, moved_fill)):
            assert get(sock + 56) == counter
            result, payload = queue(True, size)
            assert result == 0
            frames.append(reference(True, payload, counter, filler))
        pending = b''.join(frames)
        assert get(sock + 56) == 6 and bytes(u.mem_read(grown, len(pending))) == pending
        for sent in (0, 5, 8, 12):
            send_count = sent
            call(0x7254F0, this=sock)
            assert send_calls[-1] == (len(pending), pending[:sent])
            pending = pending[sent:]
            assert get(sock + 116) == len(pending) and get(sock + 56) == 6
            assert not pending or bytes(u.mem_read(grown, len(pending))) == pending
        call(0x7254F0, this=sock)
        assert len(send_calls) == 4

        u.mem_write(rx_obj, st.pack('<9I', packet_vt, 0, 256, decoded, 0, 0, 0, 0, 0))
        first = tcp_rx_fixture_frame(82, 0x77, 40, b'abc')
        second = tcp_rx_fixture_frame(103, 0x68, 43, b'def')
        parts = first + second
        assert len(parts) == 24
        ready = False
        assert call(0x725060, this=sock)[0] == 11 and not recv_calls
        ready = True
        for chunk, used, parse in ((parts[:1], 1, 2), (b'', 1, None), (parts[1:], 24, None)):
            incoming = chunk
            assert call(0x725060, this=sock)[0] == (12 if chunk else 10)
            assert get(sock + 112) == used and get(sock + 52) == 40
            if parse is not None:
                assert call(0x7250D0, rx_obj, this=sock)[0] == parse
                assert get(sock + 52) == 40
        assert recv_calls == [(0, 24), (1, 23), (1, 23)]
        assert call(0x725060, this=sock)[0] == 13 and len(recv_calls) == 3
        assert call(0x7250D0, rx_obj, this=sock)[0] == 0
        assert bytes(u.mem_read(small_rx, len(second))) == second and get(sock + 112) == len(second)
        assert get(sock + 52) == 43
        assert queue(True, 8)[0] == 0
        call(0x726620, this=sock)
        assert close_calls == [0x71] and (get(sock + 8), get(sock + 28)) == (0xFFFFFFFF, 0)
        assert (get(sock + 112), get(sock + 116), get(sock + 52), get(sock + 56)) == (12, 8, 43, 9)
        assert call(0x725060, this=sock)[0] == 1 and queue(True, 8)[0] == 1
        assert call(0x5FB053, 0, 0x72, 0, 0, 0, 0, this=fresh)[0] == fresh
        assert allocations == [0x1FFFE, 0xC000]
        assert (get(fresh + 68), get(fresh + 80), get(fresh + 84)) == (0x1FFFE, 0x1FFFE, new_rx)
        assert (get(fresh + 100), get(fresh + 104)) == (0xC000, new_tx)
        assert tuple(get(fresh + off) for off in (32, 36, 52, 56, 60, 64, 112, 116, 120, 124)) == (
            0, 0, 40, 40, 3, 3, 0, 0, 0, 0xFFFFFFFF)

        for logical_cap, status in ((len(first), 0), (len(first) - 1, 5)):
            setup()
            put(sock + 68, logical_cap)  # physical scratch capacity remains 24
            incoming = first
            assert call(0x725060, this=sock)[0] == 12
            assert call(0x7250D0, rx_obj, this=sock)[0] == status
            if status == 0:
                assert (get(sock + 112), get(sock + 52)) == (0, 43)
            else:
                assert (get(sock + 112), get(sock + 52)) == (len(first), 40)
                assert bytes(u.mem_read(small_rx, len(first))) == first
    finally:
        for handle in hooks:
            u.hook_del(handle)
        for addr, value in old_globals.items():
            put(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x40000)
    print('native TCP queue lifecycle passed (12 framed TX capacity, 2 logical RX caps, raw, wrap/flush and RX/close/rebuild)')


verify_tcp_queue_lifecycle()


def verify_tcp_stage_boundary():
    # Run the native drain and socket decoder against a preloaded RX buffer.
    # The packet allocator uses scratch space; a fixture callback observes the
    # opcode and changes the desired stage, without running any lobby or UI code.
    loop, window, window_vt = S + 0x10000, S + 0x10400, S + 0x10800
    sock, observer = S + 0x11000, S + 0x11400
    main_window_global = 0x8D189C
    old_window = bytes(u.mem_read(main_window_global, 4))

    def read32(address):
        return st.unpack('<I', u.mem_read(address, 4))[0]

    def write32(address, value):
        u.mem_write(address, st.pack('<I', value))

    assert read32(0x81AD40 + 12) == 0x62F371
    assert read32(0x81AD40 + 20) == 0x631BCB
    assert read32(0x81B084 + 160) == 0x6341F4
    assert read32(0x818DBC + 56) == 0x5FB0F5
    assert read32(0x80A354 + 160) == 0x5022C1

    first = tcp_rx_fixture_frame(82, 0x77, 40)
    second = tcp_rx_fixture_frame(103, 0x68, 43)

    def emulated_return(pop_bytes=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop_bytes)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    events = []
    change_on_first = False

    def packet_ctor(uc, _address, _size, _data):
        ecx = uc.reg_read(UC_X86_REG_ECX)
        uc.mem_write(ecx, st.pack('<9I', vt, 0, 4096, p1, 0, 0, 0, 0, 0))
        uc.reg_write(UC_X86_REG_EAX, ecx)
        emulated_return()

    def packet_dtor(_uc, _address, _size, _data):
        emulated_return()

    def observe(uc, _address, _size, _data):
        packet = read32(uc.reg_read(UC_X86_REG_ESP) + 4)
        opcode = int.from_bytes(uc.mem_read(read32(packet + 12), 2), 'big') ^ 0xA569
        events.append((read32(window + 188), opcode))
        if change_on_first and opcode == 82:
            write32(loop + 16, 12)
        emulated_return(4)

    def prepare(contents, *, counter=40):
        events.clear()
        write32(window + 188, 11)
        write32(loop + 16, 11)
        preload_tcp_rx_fixture(sock, wire, contents, counter=counter)

    def remaining():
        return bytes(u.mem_read(wire, read32(sock + 112)))

    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    write32(main_window_global, window)
    write32(window, window_vt)
    write32(window_vt + 160, observer)
    hooks = [u.hook_add(UC_HOOK_CODE, callback, begin=address, end=address) for address, callback in (
        (0x720C60, packet_ctor), (0x720C90, packet_dtor), (observer, observe),
    )]
    try:
        prepare(first + second)
        call(0x630C3B, loop, sock)
        assert events == [(11, 82), (11, 103)] and remaining() == b''
        assert read32(sock + 52) == 46

        change_on_first = True
        prepare(first + second)
        call(0x630C3B, loop, sock)
        assert events == [(11, 82)] and remaining() == second
        assert read32(sock + 52) == 43
        assert call(0x62F371, this=loop)[0] & 0xFF == 1
        call(0x630C3B, loop, sock)  # A pending change blocks subsequent drains as well.
        assert events == [(11, 82)] and remaining() == second
        write32(window + 188, 12)  # Model completion of the actual stage factory.
        assert call(0x62F371, this=loop)[0] & 0xFF == 0
        call(0x630C3B, loop, sock)
        assert events == [(11, 82), (12, 103)] and remaining() == b''
        assert read32(sock + 52) == 46

        change_on_first = False
        prepare(first + second[:-1])
        call(0x630C3B, loop, sock)
        assert events == [(11, 82)] and remaining() == second[:-1]
        assert read32(sock + 52) == 43
        u.mem_write(wire + len(second) - 1, second[-1:])
        write32(sock + 112, len(second))
        call(0x630C3B, loop, sock)
        assert events == [(11, 82), (11, 103)] and remaining() == b''
        assert read32(sock + 52) == 46 and read32(0) == 0xFFFFFFFF
        # Valid consecutive RX frames around a real socket counter wrap.
        start = 0xFFFFFFFE
        first_prefix = ((0x12 + 231) ^ (102 + start)) & 0xFF
        next_prefix = ((0x12 + 231) ^ (102 + 1)) & 0xFF
        wrapped = tcp_rx_fixture_frame(82, first_prefix, start) + tcp_rx_fixture_frame(103, next_prefix, 1)
        prepare(wrapped, counter=start)
        call(0x630C3B, loop, sock)
        assert events == [(11, 82), (11, 103)] and remaining() == b''
        assert read32(sock + 52) == 4
    finally:
        for hook in hooks:
            u.hook_del(hook)
        u.mem_write(main_window_global, old_window)
        u.mem_unmap(0, 0x1000)
    print('native TCP drain passed (coalesced, pending stage, fragmented, RX counter wrap)')


verify_tcp_stage_boundary()


def verify_return_to_square_route():
    # Minimal local channel record consumed by the native 62132B/4C123F lookup.
    # Stop before either return handler so no room state is touched or C→S sent.
    seed_manager, seed_channels, channel_byte = S + 0x10000, S + 0x10400, S + 0x10800
    saved = {addr: bytes(u.mem_read(addr, 4)) for addr in (0x8D2760, 0x8D606C, 0x967B60)}
    u.mem_write(0x8D2760, st.pack('<I', seed_manager))
    u.mem_write(0x8D606C, st.pack('<I', seed_channels))
    index = 2
    u.mem_write(seed_manager + 20, st.pack('<I', index))
    u.mem_write(seed_channels + 49172 + 12 * index, st.pack('<3I', 0, 0, channel_byte))
    try:
        for kind, target in ((119, 0x51F7AE), (120, 0x518501), (121, 0x518501), (122, 0x51F7AE)):
            u.mem_write(0x967B60, bytes(4))
            value, mix = kind ^ 0x2A, 0x2A
            check = ((((value + 42 + mix) & 0xFF) + 4) | 0xD328)
            u.mem_write(channel_byte, st.pack('<4BH', value, mix, 0, 0, check))
            u.mem_write(result_doc, st.pack('<I', 0x80AE94))
            u.mem_write(p1, (156 ^ 0xA569).to_bytes(2, 'big'))
            u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, 2, 0, 3))
            hit = []
            hooks = [u.hook_add(UC_HOOK_CODE, on_handler, user_data=hit, begin=addr, end=addr)
                     for addr in (0x51F7AE, 0x518501)]
            try:
                call(0x524A9A, s1, this=result_doc, stop_at=target)
                assert hit == [target], (kind, hit)
                assert st.unpack('<I', u.mem_read(s1 + 28, 4))[0] == 2
            finally:
                for hook in hooks:
                    u.hook_del(hook)
    finally:
        for addr, value in saved.items():
            u.mem_write(addr, value)
    print('native 156 return dispatch passed (channel types 119–122)')


verify_return_to_square_route()


def verify_udp_transport():
    # Fixture contains one host and a no-op vtable for the lock methods. The
    # original framing, CRC check, queueing and dequeue code all run natively.
    manager, node, host, lock = S + 0x10000, S + 0x10900, S + 0x11000, S + 0x13800
    mt = manager + 8
    queue = host + 204
    ip, port = 0xC0000201, 30000  # RFC 5737; only used as an in-memory lookup key.
    timestamp = 0x10203040

    def write32(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    def read32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    u.mem_write(manager, bytes(2000))
    u.mem_write(node, bytes(32))
    u.mem_write(host, bytes(9200))
    write32(manager, 0x81E538)
    write32(mt + 20, node)  # root for the native host lookup
    write32(mt + 24, node)  # first leaf for dequeue
    write32(mt + 28, node)
    write32(node + 4, mt + 16)
    u.mem_write(node + 16, st.pack('<IH', ip, port))
    write32(node + 28, host)
    u.mem_write(host + 16, st.pack('<IH', ip, port))
    u.mem_write(host + 8, st.pack('<IH', ip, port))  # TX address fields
    write32(mt + 56, lock)
    write32(queue + 4, lock)
    write32(lock + 12, dummy)
    write32(lock + 16, dummy + 0x10)
    u.mem_write(dummy + 0x10, bytes.fromhex('31 c0 c3'))  # lock exit: xor eax,eax; ret
    assert read32(0x81E490 + 28) == 0x6755B5
    assert read32(0x81E538 + 28) == 0x675FE5
    assert read32(0x81E538 + 36) == 0x6760F3
    assert read32(0x81E4E0 + 24) == 0x675A06
    assert read32(0x81E4E0 + 32) == 0x6757EB
    assert read32(0x81E4E0 + 36) == 0x675858

    def segment(payload):
        lead = bytes([len(payload) + 1]) + payload
        return lead + bytes([crc(lead, 0, 8, 7)])

    def enqueue(receiver, datagram):
        u.mem_write(wire, datagram)
        call(receiver, wire, len(datagram), ip, port, timestamp, this=mt)

    first, second = b'\x01\x03sample', b'\x04'
    a, b2 = segment(first), segment(second)
    legacy = a[:-1] + bytes([crc(first, 0, 8, 7)])
    assert legacy[-1] != a[-1]
    max_payload = bytes(range(254))
    count = 0
    for receiver in (0x71F110, 0x6755B5):
        for datagram, want in (
            (a, (first,)), (a + b2, (first, second)), (legacy, ()),
            (a + b2[:-1] + bytes([b2[-1] ^ 1]), (first,)), (a + b2[:-1], (first,)),
            (segment(max_payload), (max_payload,)), (segment(b'') + a, (first,)),
        ):
            assert read32(queue + 8260) == 0
            enqueue(receiver, datagram)
            label = (hex(receiver), count)
            assert read32(queue + 8260) == sum(4 + len(x) for x in want), label
            if want:
                assert read32(queue + 8268) == timestamp, label
            for payload in want:
                assert call(0x71E440, raw, 4096, p1, this=mt)[0] & 0xFFFF == len(payload), label
                assert bytes(u.mem_read(raw, len(payload))) == payload, label
                assert bytes(u.mem_read(p1, 6)) == st.pack('<IH', ip, port), label
            assert read32(queue + 8260) == 0, label
            count += 1
    # Test the original TX framer, substituting only Winsock imports. No
    # socket is created: the shim records bytes and reports a successful send.
    captured_frames = []
    slots = (0x7F4618, 0x7F45DC, 0x7F45E0, 0x7F43B0)
    saved = [read32(addr) for addr in slots]
    shims = [dummy + off for off in (0x30, 0x40, 0x50, 0x60)]
    u.mem_write(shims[0], bytes.fromhex('8b442404 0fc8 c20400'))  # htonl
    u.mem_write(shims[1], bytes.fromhex('0fb7442404 86e0 c20400'))  # htons
    u.mem_write(shims[3], bytes.fromhex('31c0 c20400'))  # InterlockedIncrement

    def capture_frame(uc, _address, _size, _data):
        sp = uc.reg_read(UC_X86_REG_ESP)
        _, src, length, _, sockaddr, addr_len = st.unpack('<6I', uc.mem_read(sp + 4, 24))
        assert addr_len == 16
        assert bytes(uc.mem_read(sockaddr, 8)) == b'\x02\x00' + st.pack('>HI', port, ip)
        captured_frames.append(bytes(uc.mem_read(src, length)))
        uc.reg_write(UC_X86_REG_EAX, length)
        uc.reg_write(UC_X86_REG_ESP, sp + 28)
        uc.reg_write(UC_X86_REG_EIP, read32(sp))

    frame_hook = u.hook_add(UC_HOOK_CODE, capture_frame, begin=shims[2], end=shims[2])
    try:
        for addr, shim in zip(slots, shims):
            write32(addr, shim)
        for payload in (b'\x04', max_payload, b''):
            if payload:
                u.mem_write(raw, payload)
            assert call(0x71E510, raw if payload else 0, len(payload), ip, port, 0, this=mt)[0] == 0
        u.mem_write(raw, bytes(255))
        assert call(0x71E510, raw, 255, ip, port, 0, this=mt)[0] == 2
        assert captured_frames == [bytes.fromhex('020436'), segment(max_payload), bytes.fromhex('0107')]
    finally:
        u.hook_del(frame_hook)
        for addr, original in zip(slots, saved):
            write32(addr, original)
    print(f'native UDP framing, CRC and queue passed ({count} RX, 4 TX fixtures)')

    # The native peer manager uses the same queue, but removes its own header.
    # Stub the fixture's clock and packet allocator; intercept TX before the
    # socket/framing layer, never calling the Windows networking imports.
    peer = manager + 128 + 140 * 3
    clock_slot, guest_clock = 0x7F45CC, dummy + 0x20
    old_clock = read32(clock_slot)
    u.mem_write(guest_clock, b'\xB8' + st.pack('<I', timestamp) + b'\xC3')
    write32(clock_slot, guest_clock)
    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    write32(peer, 0x81E4E0)
    write32(peer + 120, mt)
    direct_ip, relay_ip = 0xC0000202, 0xC0000203
    u.mem_write(peer + 16, st.pack('<IH', direct_ip, port + 1))
    write32(peer + 12, 3)
    write32(manager + 1952, 5)
    write32(peer + 128, 3)

    def emulated_return(pop_bytes=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop_bytes)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    def packet_ctor(uc, _address, _size, _data):
        obj = uc.reg_read(UC_X86_REG_ECX)
        uc.mem_write(obj, st.pack('<9I', vt, 0, 4096, p2, 0, 0, 0, 0, 0))
        uc.reg_write(UC_X86_REG_EAX, obj)
        emulated_return()

    def packet_dtor(_uc, _address, _size, _data):
        emulated_return()

    sent = []

    def capture(uc, _address, _size, _data):
        sp = uc.reg_read(UC_X86_REG_ESP)
        src, length, address, dest_port = st.unpack('<4I', uc.mem_read(sp + 4, 16))
        sent.append((address, dest_port & 0xFFFF, bytes(uc.mem_read(src, length & 0xFFFF))))
        uc.reg_write(UC_X86_REG_EAX, 0)
        emulated_return(20)

    hooks = [u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr) for addr, cb in (
        (0x720C60, packet_ctor), (0x720C90, packet_dtor), (0x71E510, capture),
    )]
    try:
        for payload, length, slot in (
            (b'\x01\x03game', 4, 3), (b'\x00\x03extra', 0, 3),
            (b'\x01\x0Ddrop', 0, None), (b'\x04', 0, None), (b'\x07abc', 0, None),
        ):
            write32(p1 + 8, 255)
            write32(peer + 92, 0)
            write32(manager + 1956, 0)
            enqueue(0x6755B5, segment(payload))
            assert call(0x675FE5, raw, 4096, p1, this=manager)[0] & 0xFFFF == length
            assert read32(p1 + 8) == (255 if slot is None else slot)
            assert read32(peer + 92) == (timestamp if slot is not None else 0)
            assert read32(manager + 1956) == (timestamp if payload == b'\x04' else 0)
            if length:
                assert bytes(u.mem_read(raw, length)) == b'game'
            assert read32(queue + 8260) == 0

        u.mem_write(raw, b'game')
        call(0x676129, raw, 4, this=manager)
        assert sent == [(direct_ip, port + 1, b'\x01\x05game')]
        sent.clear()
        call(0x6757EB, this=peer)
        call(0x675858, this=peer)
        assert sent == [(direct_ip, port + 1, b'\x00\x00\x03'), (direct_ip, port + 1, b'\x00\x01\x03')]
        sent.clear()
        call(0x6756C6, relay_ip, port + 2, 0x11223344, 0x55667788, this=peer)
        write32(peer + 76, 1)
        call(0x676129, raw, 4, this=manager)
        assert sent == [(relay_ip, port + 2, bytes.fromhex('1122334455667788') + b'\x01\x05game'),
                        (direct_ip, port + 1, b'\x01\x05game')]
        assert read32(0) == 0xFFFFFFFF

        # Verify native adapter priority and the difference between "consumed a
        # control" and "produced a gameplay body" without a live UDP socket.
        aux, aux_node, aux_host = 0x11400000, 0x11401000, 0x11402000
        parent_slots = {a: read32(a) for a in (0x91F490, 0x8D8EA8)}
        u.mem_map(aux, 0x6000)
        try:
            for obj, template, size in ((aux, mt, 120), (aux_node, node, 32), (aux_host, host, 9200)):
                u.mem_write(obj, bytes(u.mem_read(template, size)))
            write32(aux+20, aux_node)
            write32(aux+24, aux_node)
            write32(aux+28, aux_node)
            write32(aux_node+4, aux+16)
            write32(aux_node+28, aux_host)
            write32(0x91F490, aux)
            write32(0x8D8EA8, manager)
            u.mem_write(wire, segment(b'\x00\x05'))
            call(0x71F110, wire, 4, ip, port, timestamp, this=aux)
            enqueue(0x6755B5, segment(b'\x04') + segment(b'\x01\x03game'))
            wrapper, origin = S + 0x13C00, S + 0x13D00
            u.mem_write(wrapper, st.pack('<9I', vt, 0, 4096, p2, 0, 0, 0, 0, 0))
            write32(manager + 1956, 0)
            assert call(0x62F5C1, wrapper, p1, origin)[0] == 1 and read32(origin) == 0
            assert read32(wrapper + 24) == 2 and bytes(u.mem_read(p2, 2)) == b'\x00\x05'
            assert call(0x62F5C1, wrapper, p1, origin)[0] == 0 and read32(origin) == 1
            assert read32(manager + 1956) == timestamp and read32(queue + 8260) == 10
            assert call(0x62F5C1, wrapper, p1, origin)[0] == 1 and read32(origin) == 1
            assert bytes(u.mem_read(p2, 4)) == b'game' and read32(p1+8) == 3
            assert call(0x62F5C1, wrapper, p1, origin)[0] == 0 and read32(queue + 8260) == 0
            enqueue(0x6755B5, a + a)
            assert [call(0x71E440, raw, 4096, p1, this=mt)[0] & 0xffff for _ in range(3)] == [len(first), len(first), 0]
        finally:
            for addr, value in parent_slots.items():
                write32(addr, value)
            u.mem_unmap(aux, 0x6000)
    finally:
        for hook in hooks:
            u.hook_del(hook)
        write32(clock_slot, old_clock)
        u.mem_unmap(0, 0x1000)
    print('native UDP peer envelope passed (5 receive cases, direct/relay/control builders, socket priority and control deferral)')


verify_udp_transport()

def verify_udp_gameplay():
    """Exercise the real Game UDP switch; mock only dependencies outside the stated boundary."""
    mem = 0x11300000
    stage, field, main, rx, wire_, peer, actor, av, gate, gv, obj, ov, stub, misc = (
        mem + i for i in (0, 0x5000, 0xB000, 0xB200, 0xB400, 0xC000, 0xD000, 0xDA00,
                          0xDC00, 0xDD00, 0xE000, 0xE200, 0xE400, 0xF000)
    )
    snap, data, cache, txbuf = (mem + i for i in (0xF400, 0xF500, 0xF800, 0x10000))
    token, key, slot, t = 0x91, 0x46, 3, 0x20614280
    activity = peer + 252 + 140 * slot
    last = stage + 10492 + slot
    enabled = present = eligible = True
    local_slot_count = 2
    match_key = True
    callbacks, tx, hooks, allocations = [], [], [], set()

    def get(a):
        return st.unpack('<I', u.mem_read(a, 4))[0]

    def put(a, x):
        u.mem_write(a, st.pack('<I', x & 0xffffffff))

    def byte(a):
        return u.mem_read(a, 1)[0]

    def this():
        return u.reg_read(UC_X86_REG_ECX)

    def args(n):
        return st.unpack(f'<{n}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4*n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value & 0xffffffff)
        u.reg_write(UC_X86_REG_ESP, sp + pop + 4)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def record(label, n, pop, value=0):
        callbacks.append((label, this(), args(n), get(rx + 28)))
        ret(pop, value)

    def feed(op, payload=b'', source=misc):
        callbacks.clear()
        packet = st.pack('>H', op) + payload
        u.mem_write(wire_, packet)
        u.mem_write(rx, st.pack('<9I', 0, 0, 256, wire_, 0, 0, len(packet), 0, 0))
        call(0x63368C, rx, source, this=main, stack_top=mem + 0xA0000)
        assert get(0) == 0xffffffff and not allocations
        return get(rx + 28)

    def allocate_stream(size):
        p = mem + 0x11000 + 0x10000 * len(allocations)
        assert 0 < size <= 0x10000 and p not in allocations
        allocations.add(p)
        return p

    def allocate_packet():
        size, _ = args(2)
        assert 0 < size <= 4096
        u.mem_write(this() + 4, st.pack('<4I', 0, 4096, txbuf, 0))
        ret(8, this())

    def send_packet():
        packet, = args(1)
        assert this() == peer and get(packet + 28) == 0
        tx.append(bytes(u.mem_read(get(packet + 12), get(packet + 24))))
        ret(4)

    def action3():
        a, x, y, ptr, b, c = args(6)
        callbacks.append(('extended', this(), (a, x, y, bytes(u.mem_read(ptr, 16)), b, c), get(rx + 28)))
        ret(24)

    slots = (0x8D18A4, 0x8D1814, 0x9195CC, 0x8D8EA8, 0x7F45CC, 0x9195D0, 0x9197F0)
    saved = {a: get(a) for a in slots}
    u.mem_map(mem, 0xB0000)
    u.mem_map(0, 0x1000)
    try:
        put(0, 0xffffffff)
        assert get(0x81B084 + 164) == 0x63368C and get(0x80AE94 + 228) == 0x51BDDD
        put(main + 180, stage)
        put(stage, 0x80AE94)
        put(stage + 10544, field)
        put(stage + 10476, token)
        put(0x8D18A4, stage)
        put(0x8D1814, misc)
        put(0x9195CC, misc + 0x100)
        put(0x8D8EA8, peer)
        put(0x7F45CC, stub)
        # Minimal actor/board fixtures; no game loop or Windows API is invoked.
        put(actor, av)
        put(actor + 1080, gv)
        put(gv + 28, stub + 4)
        put(av + 12, stub + 12)
        put(obj, ov)
        put(ov + 136, stub + 8)
        put(field + 20260, snap)
        put(field + 20264, data)
        other = field + 8 + 2528 * slot
        put(snap, av)
        put(snap + 136, 1)
        put(snap + 140, 2)
        put(av + 92, stub + 16)
        hook(stub, lambda: ret(value=t))
        hook(stub + 4, lambda: ret(value=-1 if eligible else 0))
        hook(stub + 8, lambda: record('object', 1, 4))
        hook(stub + 12, lambda: record('slot flag', 1, 4))
        hook(stub + 16, lambda: record('snapshot flag', 1, 4))
        hook(0x6550AD, lambda: (callbacks.append(('cfg', args(1)[0])), ret(value=enabled)))
        hook(0x50CF08, lambda: ret(value=local_slot_count))
        hook(0x62A5DF, lambda: (callbacks.append(('key', args(1)[0])), ret(4, key if match_key else 0)))
        hook(0x50D35D, lambda: ret(value=actor if args(1)[0] == slot or local_slot_count == 2 else 0))
        def presence():
            addr = u.reg_read(UC_X86_REG_ECX)
            if stage + 14720 <= addr < stage + 14720 + 96:  # opcode 11 TX array
                ret(value=u.mem_read(addr, 1)[0])
            else:
                ret(value=1 if present else 0)
        hook(0x438F32, presence)
        hook(0x45E343, lambda: ret(value=eligible))
        hook(0x44CE91, lambda: ret(value=0))
        hook(0x44E85E, lambda: record('position', 3, 12))
        hook(0x449232, lambda: record('state', 1, 4))
        hook(0x44940D, lambda: record('finish', 0, 0))
        hook(0x52F253, lambda: ret(4, gate))
        hook(0x44B64D, lambda: record('actor tail', 4, 16))
        hook(0x458F52, lambda: record('second tail', 4, 16))
        hook(0x45EB6B, lambda: record('op2 action', 3, 12))
        hook(0x44EB63, action3)
        hook(0x5FC432, lambda: record('object lookup', 1, 4, obj if present else 0))
        hook(0x52677D, lambda: record('board entry', 7, 28))
        hook(0x608780, lambda: record('table entry', 2, 8))
        hook(0x45DA4F, lambda: record('slot pair', 4, 16))
        hook(0x449465, lambda: record('slot byte', 1, 4))
        hook(0x52669B, lambda: ret(4, snap))
        hook(0x5290A8, lambda: record('remove board entry', 2, 8))
        hook(0x6B6779, lambda: ret(value=allocate_stream(args(1)[0])))
        hook(0x6B6627, lambda: (allocations.discard(args(1)[0]), ret()))
        # Short but complete opcode-only buffer: valid for enumerating the top-level
        # switch, not presented as the body of any recognized event.
        enabled = False
        for opcode in range(0x10000):
            assert feed(opcode) == 2, opcode
            assert callbacks == ([('cfg', 56)] if 7 <= opcode <= 11 else []), opcode
        for mode, startup_gate, armed in ((1, 1, 1), (2, 0, 0)):
            put(stage + 10548, mode)
            put(stage + 10540, startup_gate)
            put(stage + 10624, armed)
            assert feed(8) == 0 and not callbacks
        put(stage + 10548, 2)
        put(stage + 10624, 1)
        assert feed(8) == 2 and callbacks == [('cfg', 56)]
        enabled = True
        # A snapshot with one absent entry and one two-bit row, no other changes.
        assert feed(7, bytes.fromhex('01 ffff 02 01 0003')) == 9
        assert callbacks == [('cfg', 56), ('remove board entry', snap, (1, 2), 5),
                             ('snapshot flag', snap, (0,), 5), ('slot flag', snap, (0,), 5)]
        assert feed(8, bytes.fromhex('8a 4356 04 07')) == 7
        assert callbacks == [('cfg', 56), ('board entry', snap, (160, 319, 4, 7, 0x8a, 0x4356, 0), 7)]

        def smart(inner):
            return b'\x18' + st.pack('<I', len(inner) + 1) + b'\0' + inner

        body = b'\x02' + smart(bytes.fromhex('82 6745 9a 23a1'))
        assert feed(9, body) == len(body) + 2
        assert callbacks == [('cfg', 56), ('table entry', data, (0x82, 0x4567), 15),
                             ('table entry', data, (0x9a, 0xa123), 15)]
        assert feed(10, bytes.fromhex('01 ff 7c 00')) == 6
        assert callbacks == [('cfg', 56), ('slot flag', actor, (1,), 3),
                             ('slot byte', actor, (0x7c,), 5), ('slot flag', actor, (0,), 6)]
        body = b'\x02' + smart(bytes.fromhex('01 03 06 05'))
        assert feed(11, body) == len(body) + 2
        assert callbacks == [('cfg', 56), ('slot pair', other, (3, 1, 0, 0), 13),
                             ('slot pair', field+8+2528*5, (5, 6, 0, 0), 13)]
        put(stage + 10548, 0)

        # Build the genuine TX 0–3 serializers from controlled cache records.
        put(cache + 16, snap)
        put(cache + 28, snap + 0x300)
        put(peer, mem + 0x10500)
        put(mem + 0x10500 + 52, stub + 20)
        hook(stub + 20, send_packet)
        hook(0x62C0BF, lambda: ret(4))
        hook(0x62BEE3, lambda: ret(4, 1))
        hook(0x727340, allocate_packet)
        hook(0x720C90, lambda: ret())
        m = snap + 72 * slot
        q = snap + 0x300 + 24 * slot
        a, x, y = 7, 0x142, 0x257
        ext = bytes(range(16))
        packed = st.pack('<I', slot | x << 4 | y << 14 | a << 24)
        one = bytes([token, slot, key, a]) + st.pack('>HHBBB', x, y, 0x12, 0x23, 0x34)
        two = bytes([token, 0x30 | slot, 0x85]) + st.pack('>HH', x, y)
        want = (bytes([token ^ key]) + packed + b'\x0a', one, two,
                bytes([token ^ key]) + packed + ext + b'\x43\x21\x0b')
        put(0x9195D0, (saved[0x9195D0] & 0xffffff00) | 10)
        for op in range(4):
            callbacks.clear()
            if op == 2:
                u.mem_write(q, st.pack('<6I', 1, slot, 0x85, x, y, 37))
                call(0x512114, slot, this=cache)
                assert get(q) == get(q + 20) == 0
            else:
                u.mem_write(m, st.pack('<12I', 1, a, x, y, 37, op == 1, 0, 0x12, 0x23, 0x34, op == 3, 0)
                            + ext + st.pack('<2I', 0x43, 0x21))
                call(0x511ED3, slot, this=cache)
                assert get(m) == get(m + 16) == 0
            assert tx[-1] == st.pack('>H', op) + want[op], (op, tx[-1].hex())
        assert byte(0x9195D0) == 12
        for op, body in enumerate(want):
            assert feed(op, body) == len(body) + 2
            assert feed(op, body + b'\x00') == 2 and callbacks == []
            assert feed(op, body[:-1]) == 2 and callbacks == []
        assert byte(last) == 11 and get(activity) == t
        assert feed(2, two) == 9 and callbacks == [('op2 action', other, (0xffffff85, x, y), 9)]
        flipped_nibble = two[:1] + bytes([two[1] ^ 0xf0]) + two[2:]
        assert feed(2, flipped_nibble) == 9 and callbacks == [('op2 action', other, (0xffffff85, x, y), 9)]
        assert feed(1, one) == 13 and callbacks[-2:] == [
            ('actor tail', actor, (1, 0x12, 0x23, 0x34), 13), ('second tail', gate, (1, 0x12, 0x23, 0x34), 13)]
        assert byte(last) == 11
        for op in (0, 3):
            for old, seq, accepted in ((20, 20, False), (20, 19, False), (20, 11, False), (20, 10, True),
                                        (20, 21, True), (255, 0, True), (255, 255, False), (0, 255, True)):
                u.mem_write(last, bytes([old]))
                put(activity, 0)
                assert feed(op, want[op][:-1] + bytes([seq])) == len(want[op]) + 2
                assert byte(last) == (seq if accepted else old)
                assert get(activity) == (t if accepted and seq % 5 == 0 else 0)
                expected = ('position', actor, (a, x, y), 8) if op == 0 else (
                    'extended', actor, (a, x, y, ext, 0x43, 0x21), 26)
                assert (expected in callbacks) == accepted
        match_key = False
        assert feed(0, want[0]) == 8 and callbacks == [('key', slot)]
        assert feed(3, want[3]) == 26 and callbacks == [('key', slot)]
        assert feed(1, one) == 5 and callbacks == [('key', slot)]
        assert feed(2, b'\0' + two[1:]) == 3 and callbacks == []
        match_key = True
        eligible = False
        assert feed(1, one) == 10 and callbacks == [('key', slot)]
        assert feed(2, two) == 4 and callbacks == []
        eligible = True
        assert feed(4, bytes([token, 0x12, 0x34, 0xcc])) == 5
        assert callbacks == [('object lookup', misc + 0x100, (0x1234,), 5), ('object', obj, (rx,), 5)]
        # Decode both RTTI-censused object tails through the real +136 entries.
        # Mock only concrete object behavior hanging off the secondary slots.
        state = 20
        assert get(0x80EBC4 + 136) == 0x555497
        put(ov + 136, get(0x80EBC4 + 136))
        for off, dest in ((92, stub+24), (100, stub+28), (104, stub+32), (108, stub+36),
                          (148, stub+40), (152, stub+44), (160, stub+48)):
            put(ov + off, dest)
        hook(stub+24, lambda: record('sync state', 1, 4))
        hook(stub+28, lambda: record('sync position', 2, 8))
        for off in (32, 36, 40):
            hook(stub+off, lambda: ret())
        hook(stub+44, lambda: ret(value=1))
        hook(stub+48, lambda: ret(value=state))
        payload = bytes.fromhex('91 1234 07 fffe 0102')
        assert feed(4, payload) == 6
        assert callbacks[-1] == ('sync state', obj, (7,), 6)
        state = 19
        assert feed(4, payload) == 10
        assert callbacks[-2:] == [('sync position', obj, (0xfffffffe, 258), 10), ('sync state', obj, (7,), 10)]
        assert get(obj+120) == 0xfffffffe and get(obj+124) == 258 and get(obj+152) == 0
        assert get(0x818F94 + 136) == 0x5FDDD6
        put(ov + 136, get(0x818F94 + 136))
        state = 20
        assert feed(4, payload) == 10 and callbacks[-2][0] == 'sync position'
        # Small-delta branch: vslot144 is a direction-state test (-1 = any,
        # 0..3 = facing state ranges 5-8/9-12/13-16); an axis mismatch raises
        # the +38 flag, exact alignment leaves it clear.
        put(ov + 144, stub + 68)
        dirs = {0xffffffff: 1, 0: 1, 1: 0, 2: 0, 3: 0}
        hook(stub + 68, lambda: ret(value=dirs.get(u.reg_read(UC_X86_REG_EDX), 0)))
        state = 7
        put(obj + 152, 0)
        assert feed(4, bytes.fromhex('91 1234 07 0001 0001')) == 10
        assert callbacks == [('object lookup', misc + 0x100, (0x1234,), 5)]
        assert get(obj + 152) == 1
        put(obj + 152, 0)
        assert feed(4, bytes.fromhex('91 1234 07 0001 0000')) == 10
        assert callbacks == [('object lookup', misc + 0x100, (0x1234,), 5)]
        assert get(obj + 152) == 0
        put(obj + 152, 0)
        state = 6
        assert feed(4, bytes.fromhex('91 1234 07 0001 0001')) == 10
        assert callbacks == [('object lookup', misc + 0x100, (0x1234,), 5),
                             ('sync state', obj, (7,), 10)]
        assert get(obj + 152) == 1
        state = 20
        # The +140 census entry is the TX mirror of the same record: the state
        # byte first, then two 16-bit words through the serializer slots.
        assert get(0x80EBC4 + 140) == get(0x80F4BC + 140) == get(0x818F94 + 140) == 0x5FDD99
        writes, sv = [], misc + 0x200
        put(sv, stub + 56)
        put(stub + 88, stub + 72)
        put(stub + 92, stub + 76)
        hook(stub + 72, lambda: (writes.append(('b', args(1)[0] & 0xff)), ret(4)))
        hook(stub + 76, lambda: (writes.append(('h', args(1)[0] & 0xffff)), ret(4)))
        put(ov + 104, stub + 80)
        put(ov + 108, stub + 84)
        hook(stub + 80, lambda: ret(value=0x1234))
        hook(stub + 84, lambda: ret(value=0xabcd))
        call(0x5FDD99, sv, this=obj)
        assert writes == [('b', 20), ('h', 0x1234), ('h', 0xabcd)]
        # opcode 11 pair order: build with the real TX serializer and loop the
        # body back through the dispatcher. The first byte of each pair is the
        # value (stored at +132); the second is the 2528-stride object slot.
        sent_udp = []

        def capture_udp():
            target, = args(1)
            sent_udp.append((target, bytes(u.mem_read(get(this() + 12), get(this() + 24)))))
            ret(4)
        hook(0x5FDD05, capture_udp)
        # CRT heap stand-in: the smart-stream buffer and codepage tables grow
        # through the Windows heap import, which has no offline resolver;
        # bump-allocate with copy/zeroing like the real realloc/calloc.
        grown, heap_cursor = {}, 0

        def realloc_grow():
            nonlocal heap_cursor
            ptr, size = args(2)
            fresh = mem + 0x60000 + heap_cursor
            heap_cursor += (size + 15) & ~15
            assert heap_cursor < 0x10000
            if ptr:
                u.mem_write(fresh, bytes(u.mem_read(ptr, grown.pop(ptr))))
            grown[fresh] = size
            ret(value=fresh)
        hook(0x6B740A, realloc_grow)
        zero_base, zero_state = 0x12000000, [0, 0]  # cursor, mapped

        def crt_calloc():
            count, size = args(2)
            total = count * size
            assert total <= 0x200000
            off = zero_state[0]
            zero_state[0] += (total + 15) & ~15
            assert zero_state[0] <= 0x4000000
            while zero_state[1] < zero_state[0]:
                u.mem_map(zero_base + zero_state[1], 0x100000)
                zero_state[1] += 0x100000
            fresh = zero_base + off
            u.mem_write(fresh, bytes(total))
            ret(value=fresh)
        hook(0x6B73CB, crt_calloc)
        for i in range(8):
            u.mem_write(stage + 14720 + 12 * i, bytes([i + 1 if i < 5 else 9]))
        call(0x51B323, peer, this=stage)
        assert len(sent_udp) == 1 and sent_udp[0][0] == peer
        body = sent_udp[0][1]
        assert body[:3] == b'\x00\x0b\x05'  # u16be 11, count 5 (values >7 skipped)
        callbacks.clear()
        assert feed(11, body[2:]) == len(body)
        assert [c[0] for c in callbacks] == ['cfg'] + ['slot pair'] * 5
        assert [(c[1], c[2]) for c in callbacks[1:]] == \
            [(field + 8 + 2528 * k, (k, k - 1, 0, 0)) for k in range(1, 6)]
        present = False
        assert feed(4, bytes([token, 0x12, 0x34, 0xcc])) == 5
        assert callbacks == [('object lookup', misc + 0x100, (0x1234,), 5)]
        put(main + 180, 0)
        assert feed(0, want[0]) == 0 and not callbacks
        # Separate server-peer sender: it uses raw u16 1 and does not prepend
        # the 2-byte client-peer envelope or either relay key.
        tick = t
        sent_to_server = []
        remote = 0xC0000209  # inert RFC 5737 test key
        set_server = peer + 1808
        put(peer, 0x8191C0)
        put(peer + 60, 31000)
        put(set_server, 0x81E50C)
        put(set_server+16, remote)
        put(set_server+20, 32001)
        put(set_server+120, peer+8)
        put(0x9197F0, tick - 999)
        put(0x7F45CC, stub+52)
        hook(stub+52, lambda: ret(value=tick))
        hook(0x62BECD, lambda: ret(4, 2))
        hook(0x662268, lambda: ret(4, 0x10203040))
        hook(0x62BE5E, lambda: ret(value=0x4567))
        hook(0x62A5A9, lambda: ret(value=0x50607080))
        hook(0x62BF54, lambda: ret(4, 0xCD))
        hook(0x66249E, lambda: ret(value=1))
        hook(0x527F65, lambda: ret(value=0xB0C0D0E0))
        local_slot_count = 1  # slot 2 has no active actor in this fixture

        def addresses():
            ptr, = args(1)
            u.mem_write(ptr, st.pack('<2I', 0xC0000208, 0))
            ret(4)

        def raw_server():
            ptr, size, ip, port, index = args(5)
            assert this() == peer+8 and size & 0xffff == 36 and index == 0
            sent_to_server.append((ip, port & 0xffff, bytes(u.mem_read(ptr, 36))))
            ret(20)

        hook(0x676107, addresses)
        hook(0x71E510, raw_server)
        assert get(0x8191C0+40) == 0x67610F and get(0x81E50C+24) == 0x6758C6
        assert get(0x80AE94+392) == 0x517A8F
        call(0x517A8F, this=stage)
        assert not sent_to_server
        tick += 1
        call(0x517A8F, this=stage)
        raw = st.pack('>HIHIIHIHI', 1, 0x10203040, 0x4567, 0x50607080, 0xC0000208, 31000,
                      0, 0, 0xB0C0D0E0) + bytes.fromhex('cd000000 ffffffff')
        assert sent_to_server == [(remote, 32001, raw)] and get(set_server+100) == tick
        tick += 1000
        u.mem_write(stage+10500+4*2, b'\1')
        call(0x517A8F, this=stage)
        assert len(sent_to_server) == 1
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, value in saved.items():
            put(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0xB0000)
    print('native UDP Game passed (65536 opcode routes, TX/RX 0–3, seq boundaries, '
          'object prefix and cfg56 probes, opcode 11 pair order)')


verify_udp_gameplay()

def verify_udp_auxiliary_probe():
    """Selected cfg25 control uses the auxiliary socket; do not contact an endpoint."""
    mem = 0x11500000
    control, facade, stage, aux, manager, rx, body, clock = (mem + n for n in range(0, 0x800, 0x100))
    stage = mem + 0x1000
    ip, port, now, cfg = 0xC0000208, 32000, 10000, True
    trace, hooks = [], []

    def get(a):
        return st.unpack('<I', u.mem_read(a, 4))[0]

    def put(a, x):
        u.mem_write(a, st.pack('<I', x))

    def args(n):
        return st.unpack(f'<{n}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4*n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(a, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=a, end=a))

    def query():
        assert args(1) == (25,)
        ret(value=cfg)

    def destination(label, expected_obj, n):
        argv = args(n)
        assert u.reg_read(UC_X86_REG_ECX) == expected_obj
        trace.append((label, argv[0], argv[1] & 0xffff))
        ret(4*n)

    def send():
        buf, length, dest_ip, dest_port, index = args(5)
        assert u.reg_read(UC_X86_REG_ECX) == aux and length & 0xffff == 2 and index == 0
        trace.append(('send', dest_ip, dest_port & 0xffff, bytes(u.mem_read(buf, length & 0xffff))))
        ret(20)

    saved = {a: get(a) for a in (0x91F490, 0x8D8EC0, 0x8D2760, 0x8D8EA8, 0x7F45CC, 0x8D2768)}
    u.mem_map(mem, 0x4000)
    try:
        for a, value in ((0x91F490, aux), (0x8D8EC0, control), (0x8D2760, facade), (0x8D8EA8, manager),
                         (0x7F45CC, clock), (0x8D2768, 0)):
            put(a, value)
        put(facade + 24, ip)
        put(facade + 28, port)
        hook(clock, lambda: ret(value=now))
        hook(0x6550AD, query)
        hook(0x675F79, lambda: destination('peer endpoint', manager, 2))
        hook(0x71EF60, lambda: destination('add', aux, 2))
        hook(0x71E510, send)
        hook(0x71E6C0, lambda: destination('remove', aux, 3))
        expected = [('add', ip, port+1), ('send', ip, port+1, b'\0\x05'), ('remove', ip, port+1)]
        call(0x5CAF16, 1, this=control)
        assert trace == [('peer endpoint', ip, port+1), *expected]
        assert (get(control+8), get(control+12), get(control+16), get(control+20)) == (2, 10000, 10000, 1)
        put(0x8D8EA8, 0)  # use real periodic CStage path without the independent peer timer
        trace.clear()
        for now, count in ((11000, 1), (11001, 2), (12001, 2), (12002, 3), (14000, 3), (15000, 3)):
            call(0x4DB353, this=stage)
            assert get(control+20) == count and len(trace) == 3*(count-1) and get(control+8) == 2
        assert trace == expected * 2
        now = 15001
        call(0x4DB353, this=stage)
        assert get(control+8) == 3
        u.mem_write(body, b'\0\x05')
        assert get(0x8089D4+228) == 0x4DB7C8
        for cfg, expected_count in ((False, 0), (True, 1), (True, 2), (True, 3)):
            u.mem_write(rx, st.pack('<9I', 0, 0, 2, body, 0, 0, 2, 0, 0))
            call(0x4DB7C8, rx, 0, this=stage)
            assert get(control+24) == expected_count and get(rx+28) == 2
            assert get(control+8) == (0 if expected_count == 3 else 3)
        call(0x5CAF16, 2, this=control)
        assert get(control+8) == 1
        call(0x5CAF16, 0, this=control)
        assert get(control+8) == 0
        # The two login-stage replacements use a different aux opcode, from
        # the currently configured TCP host and port+1. No socket is opened.
        hook(0x71E860, lambda: trace.append(('close aux', u.reg_read(UC_X86_REG_ECX))) or ret())
        hook(0x48946F, lambda: trace.append(('dialog continuation', u.reg_read(UC_X86_REG_ECX))) or ret())
        source = mem + 0x900
        for table, flag, dialog in ((0x815D14, 0x196c, 0x163c), (0x8161B4, 0x1ac0, 0x1790)):
            assert get(0x815D14 + 228) == 0x5CD778 and get(0x8161B4 + 228) == 0x5D230F
            receive = get(table + 228)
            put(stage + flag, 1)
            for opcode, address, pnum, accepted in ((5, ip, port+1, False), (2, ip^1, port+1, False),
                                                    (2, ip, port, False), (2, ip, port+1, True)):
                trace.clear()
                put(source, address)
                put(source+4, pnum)
                u.mem_write(body, st.pack('>H', opcode))
                u.mem_write(rx, st.pack('<9I', 0, 0, 2, body, 0, 0, 2, 0, 0))
                call(receive, rx, source, this=stage)
                assert trace == ([('close aux', aux), ('dialog continuation', stage + dialog)] if accepted else [])
                assert get(rx+28) == 2
    finally:
        for h in hooks:
            u.hook_del(h)
        for a, value in saved.items():
            put(a, value)
        u.mem_unmap(mem, 0x4000)
    print('native UDP cfg25 auxiliary probe passed (raw 0005, retry boundaries, cfg-gated receive count)')


verify_udp_auxiliary_probe()


def verify_round_clock_and_cache():
    session, loop, match_clock, stage_clock, events = (
        S + 0x10000, S + 0x10400, S + 0x10800, S + 0x10900, S + 0x10A00,
    )
    clock_slot, loop_slot, next_tick = 0x7F45CC, 0x8D1AC0, 0x9218D8
    session_slot = 0x8D1814
    guest_clock, now_cell = dummy + 0x70, dummy + 0x80
    heap = 0x10200000
    heap_size = 0x100000

    def read32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def write32(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    def now(value):
        write32(now_cell, value & 0xFFFFFFFF)

    def return_cdecl(sp, value):
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    bump = heap

    def allocate(uc, addr, _size, _data):
        nonlocal bump
        sp = uc.reg_read(UC_X86_REG_ESP)
        if addr == 0x6B740A:  # only realloc(NULL, size) is expected
            assert read32(sp + 4) == 0
            size = read32(sp + 8)
        elif addr == 0x6E1430:  # zlib allocator: opaque, count, size
            size = read32(sp + 8) * read32(sp + 12)
        else:
            size = read32(sp + 4)
        ptr = bump
        bump += (max(1, size) + 15) & ~15
        assert bump <= heap + 0xE0000  # keep fixture item table outside the heap
        return_cdecl(sp, ptr)

    def free(uc, _addr, _size, _data):
        sp = uc.reg_read(UC_X86_REG_ESP)
        ptr = read32(sp + 4)
        assert ptr == 0 or heap <= ptr < bump
        return_cdecl(sp, 0)

    saves = []

    def save_event_cache(uc, _addr, _size, _data):
        # No file is created. Observe that the original handler calls the save
        # entry only on a new stamp, after copying/parsing the event stream.
        sp = uc.reg_read(UC_X86_REG_ESP)
        assert bytes(uc.mem_read(read32(sp + 4), 9)) == b'esfn.ssd\0'
        saves.append(read32(events + 136))
        return_cdecl(sp, 1)

    saved = {addr: read32(addr) for addr in (clock_slot, loop_slot, next_tick, session_slot)}
    u.mem_map(heap, heap_size)
    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    u.mem_write(guest_clock, b'\xA1' + st.pack('<I', now_cell) + b'\xC3')
    write32(clock_slot, guest_clock)
    write32(loop_slot, loop)
    hooks = [u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr) for addr, cb in (
        (0x6B6779, allocate), (0x6B740A, allocate), (0x6B6627, free),
        (0x6E1430, allocate), (0x723DD0, save_event_cache),
    )]
    try:
        u.mem_write(session, bytes(0x500))
        write32(session_slot, session)
        seed = 0xA135CADB
        call(0x62A67A, seed, this=session)
        assert read32(session + 564) == call(0x62A687, this=session)[0] == seed
        # Stop map-item initialization immediately after copying the seed;
        # the probability table below has fixture values, not a real map.
        items = heap + 0xE0000
        stop = u.hook_add(UC_HOOK_CODE, lambda uc, *_: uc.emu_stop(), begin=0x6096BC, end=0x6096BC)
        try:
            call(0x60967B, 0, 0, this=items, stop_at=0x6096BC)
        finally:
            u.hook_del(stop)
            write32(0, 0xFFFFFFFF)  # init was stopped inside its SEH frame
        assert read32(items + 8) == seed
        state = seed
        for index, item in enumerate((9, 12)):
            state = (214013 * state + 2531011) & 0xFFFFFFFF
            u.mem_write(items + 3084 + ((state >> 16) & 0x7FFF), bytes([item]))
            call(0x608AA5, p2, p2 + 4, this=items)
            assert (read32(items + 8), read32(p2), read32(p2 + 4)) == (state, item, index)
        assert read32(session + 564) == seed
        u.mem_write(loop, bytes(0x180))
        for tick, rtt_sample, want in ((10000, 31, 31), (11000, 61, 46), (12000, 95, 62), (13000, 101, 85)):
            now(tick)
            assert call(0x62EF15, tick - rtt_sample, this=loop)[0] == want
            assert read32(loop + 52) == want

        # Same local time/RTT, different wire arguments; cross wrap on the
        # monotonic 32-bit clock. The elapsed clock is unaffected by +20.
        tick = 0xFFFFFFF0
        for obj, arg in ((match_clock, 0x13572468), (stage_clock, 0xFEDCBA98)):
            u.mem_write(obj, bytes(72))
            now(tick)
            write32(next_tick, 123)
            call(0x50C54F, arg, this=obj)
            assert read32(obj + 16) == tick - 42
            assert read32(obj + 20) == call(0x50C5C1, this=obj)[0] == arg
            assert read32(next_tick) == 0
            assert call(0x50C473, this=obj)[0] == 42
        now(tick + 100)
        assert all(call(0x50C473, this=obj)[0] == 142 for obj in (match_clock, stage_clock))
        assert call(0x62A687, this=session)[0] == seed

        # Both streams decompress to the same event list (two zero counts).
        # The checksum is over the encoded block, so the cache sees a change.
        u.mem_write(events, bytes(0x100))
        decoded = bytes(2)
        raw_stream = b'\x00' + decoded
        compressed_stream = b'\x01' + st.pack('<I', len(decoded)) + zlib.compress(decoded)
        stamps = []
        for stream in (raw_stream, compressed_stream):
            u.mem_write(raw, stream)
            stamps.append(call(0x6E12D0, 0, raw, len(stream))[0])
            assert stamps[-1] == zlib.adler32(stream, 0)
        prior_stamp = 0xFFFFFFFF
        assert len(set(stamps + [prior_stamp, seed])) == 4
        write32(events + 136, prior_stamp)
        previous_buffer, previous_stamp = 0, prior_stamp
        for stream, want, count in (
            (raw_stream, stamps[0], 1), (raw_stream, stamps[0], 1),
            (compressed_stream, stamps[1], 2), (compressed_stream, stamps[1], 2),
        ):
            envelope = b'\x18' + st.pack('<I', len(stream)) + stream
            u.mem_write(p1, envelope + b'\xEE')
            u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(envelope) + 1, 0, 0))
            assert call(0x650C37, s1, this=events)[0] == 1
            assert read32(s1 + 28) == len(envelope) and call(0x7228C0, this=s1)[0] & 255 == 0xEE
            assert read32(events + 136) == want and len(saves) == count
            buffer = read32(events + 40)
            assert (buffer == previous_buffer) == (want == previous_stamp)
            assert bytes(u.mem_read(buffer, 2)) == decoded
            previous_buffer, previous_stamp = buffer, want
            assert read32(events + 44) == 2
            assert read32(session + 564) == seed
            assert read32(match_clock + 20) == 0x13572468
        assert saves == stamps
        assert read32(0) == 0xFFFFFFFF
    finally:
        for hook in hooks:
            u.hook_del(hook)
        for addr, val in saved.items():
            write32(addr, val)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(heap, heap_size)
    print('native round context, RTT/game clock and event cache passed (4 cache fixtures; no disk I/O)')


verify_round_clock_and_cache()


def verify_result_state_and_display():
    # Run the native default decoder and the human-slot update loop of 151,
    # stopping before the end-of-round effects. Stub only non-fixture services.
    stage, session, roster = S + 0x10000, S + 0x14000, S + 0x14400
    local_players, ladder, config, users = S + 0x15400, S + 0x15500, S + 0x15600, S + 0x15800
    backing, renderer = S + 0x16000, S + 0x16400
    stores = {0x8D1814: session, 0x8D1810: local_players, 0x91D134: ladder,
              0x921760: config, 0x967B60: 0, 0x967B5C: 0}

    def read32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def write32(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    def args(n):
        sp = u.reg_read(UC_X86_REG_ESP)
        return st.unpack(f'<{n}I', u.mem_read(sp + 4, n * 4))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    def prepared_scalar(obj, i, value):
        write32(obj + 8, backing + i * 16)
        call(0x438C73, value, this=obj)

    def record_at(slot):
        return result_doc + 3952 + 160 * slot

    rank_updates, digits, glyphs, display_values = [], [], [], []

    def rank_cache(_uc, _address, _size, _data):
        ptr, value = args(2)
        rank_updates.append((bytes(u.mem_read(ptr, 7)), value))
        ret(8)

    def draw_digits(_uc, _address, _size, _data):
        digits.append(args(10)[5])
        ret(40)

    def draw_glyph(_uc, _address, _size, _data):
        glyphs.append(args(5)[3])
        ret(20)

    def draw_value(_uc, _address, _size, _data):
        display_values.append(args(7)[3])
        ret(28)

    old = {addr: read32(addr) for addr in stores}
    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    u.mem_write(stage, bytes(0x6500))
    u.mem_write(result_doc, bytes(0x3B28))
    for addr, value in stores.items():
        write32(addr, value)
    hooks = [u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr) for addr, cb in (
        (0x6B1F18, lambda *_: ret(value=0x37)),  # repeatable CRT rand for protected scalars
        (0x517A42, lambda *_: ret()), (0x7255F0, lambda *_: ret()), (0x4C4974, rank_cache),
        (0x6F3070, lambda *_: ret(16)), (0x6F3380, draw_digits), (0x443362, draw_glyph),
        (0x444165, draw_value),
    )]
    try:
        write32(stage + 15948, result_doc)
        write32(session + 472, roster)
        write32(result_doc + 8, 1)  # one local player, room slot 3
        write32(result_doc + 16, 3)
        prepared_scalar(local_players + 8, 0, 1)
        prepared_scalar(session + 368, 1, 3)
        prepared_scalar(ladder + 8, 2, 271)
        prepared_scalar(ladder + 20, 3, 711)
        write32(ladder + 32 + 8, backing + 4 * 16)
        write32(ladder + 44 + 8, backing + 5 * 16)
        call(0x676A06, 0, 0, this=ladder)
        call(0x676A06, 1, 4, this=ladder)
        user_by_slot = {}
        # Remote and local result rows update their own CUser. Only the local
        # row updates its CLadderInfo; the second local entry stays unchanged.
        rows = {0: (0x8F0072C9, 4, 375, 0xFFFFFF85), 3: (0x012345A6, 104, 410, 0x00012345)}
        body = bytearray((0, 0, 1, 1, 0))
        for slot in range(8):
            if slot not in rows:
                body.append(0)
                continue
            wp, grade, level, value124 = rows[slot]
            user = users + len(user_by_slot) * 0x200
            user_by_slot[slot] = user
            write32(roster + 492 * slot + 16, user)
            u.mem_write(user + 8, f'User{slot}\0'.encode())
            write32(user + 28, user + 24)
            for i, offset in enumerate((48, 60, 84, 168)):
                prepared_scalar(user + offset, 8 + 4 * (len(user_by_slot) - 1) + i, 0xFEDC)
            body.extend(st.pack('>BI4BIBI3HB2HI', 1, 0, 0, 1, 2, 3, wp, grade, 0x45678,
                                0, 0, level, 0, 0, 0, value124))
        body.extend((20, 21))  # human-only tail
        u.mem_write(p1, bytes(body) + b'\xEE')
        u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(body) + 1, 0, 0))
        stop = u.hook_add(UC_HOOK_CODE, lambda uc, *_: uc.emu_stop(), begin=0x523E72, end=0x523E72)
        try:
            call(0x523C29, s1, this=stage, stop_at=0x523E72)
        finally:
            u.hook_del(stop)
            write32(0, 0xFFFFFFFF)
        assert read32(s1 + 28) == len(body)
        for slot, row in rows.items():
            assert tuple(call(0x438F32, this=user_by_slot[slot] + off)[0] for off in (60, 48, 84, 168)) == row
        assert call(0x676A11, 0)[0] == rows[3][0]
        assert call(0x676A11, 1)[0] == 711
        assert call(0x676900, 0, this=ladder)[0] & 255 == 104
        assert call(0x6769F0, 0)[0] & 0xFFFF == 0  # special code filtered by regular-grade getter
        assert call(0x6769F0, 1)[0] & 0xFFFF == 4
        assert rank_updates == [(b'User0\0\0', 375), (b'User3\0\0', 410)]

        # Use the same rows in the original result column renderer. Replace
        # only the last graphics routines, recording the requested values.
        write32(renderer + 124, result_doc)
        for slot in rows:
            call(0x45D0AC, 0, slot, 6, this=renderer)
        write32(record_at(3) + 124, 0)
        call(0x45D0AC, 0, 3, 6, this=renderer)
        assert digits == [123, 0x12345, 0] and glyphs == [14]
        for region, grade, want_value, want_glyph in (
            (0, 7, 0x45678, None), (1, 6, rows[3][0], None),
            (1, 7, None, 15), (1, 10, None, 15), (1, 11, rows[3][0], None),
        ):
            write32(config, region)
            u.mem_write(record_at(3) + 88, bytes([grade]))
            display_values.clear()
            glyphs.clear()
            call(0x45D0AC, 0, 3, 4, this=renderer)
            assert display_values == ([] if want_value is None else [want_value])
            assert glyphs == ([] if want_glyph is None else [want_glyph])
        assert read32(0) == 0xFFFFFFFF
    finally:
        for hook in hooks:
            u.hook_del(hook)
        for addr, value in old.items():
            write32(addr, value)
        u.mem_unmap(0, 0x1000)
    print('native result 151 human updates, ladder cache and result display passed')


verify_result_state_and_display()


def verify_room_slot_order():
    # Native room dispatch and state updates, with UI/allocation boundaries
    # stubbed. Run synthetic roster arrival, slot removal, and display-index cases.
    from itertools import permutations

    mem = 0x10300000
    stage, session, roster = mem, mem + 0x3000, mem + 0x3800
    config, locals_, user, cells = mem + 0x5000, mem + 0x5100, mem + 0x5500, mem + 0x5800
    slot, key = 3, 0xA1471201
    slot_record = roster + 492 * slot
    map_mgr, context = mem + 0x8000, mem + 0x8500
    stop_at_105_write = True
    globals_ = {0x8D18A8: map_mgr, 0x8D1ACC: context, 0x8D1814: session, 0x8D1810: locals_, 0x921760: config, 0x967B60: 0, 0x967B5C: 0}

    def read32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def write32(addr, val):
        u.mem_write(addr, st.pack('<I', val & 0xFFFFFFFF))

    def invoke(addr, *values, this=0):
        sp = mem + 0x30000  # UserBody string reader uses a 64-KiB stack scratch.
        u.mem_write(sp, st.pack(f'<{len(values) + 1}I', end, *[x & 0xFFFFFFFF for x in values]))
        u.reg_write(UC_X86_REG_ESP, sp)
        u.reg_write(UC_X86_REG_ECX, this)
        u.emu_start(addr, end, count=1000000)
        return u.reg_read(UC_X86_REG_EAX)

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    def char_factory(uc, *_):
        assert uc.reg_read(UC_X86_REG_ECX) == user
        write32(user + 24, user + 8)  # empty inline string
        write32(user + 28, user + 24)
        for i, off in enumerate((36, 48, 60, 72, 84, 96, 108, 120, 156, 180, 216, 228, 240, 252)):
            write32(user + off + 8, cells + 0x500 + 16 * i)
        ret(value=user)

    first_bits, state_bits = b'\x03\x19\x1E', b'\x05\x3A\x07'
    player = st.pack('>BIBBBB', slot, key, 0, 0xB2, 0x11, 0x99) + first_bits
    player += b'\x00\x05Local' + st.pack('>BBIH4IBI3H', 2, 8, 300, 402, 0x133, 4, 5, 6, 0, 7, 8, 9, 10)
    player += st.pack('>IB', 0xABCD1234, 255)  # postUserValue, postUserFlag
    player += st.pack('>HBBBBIB', 0x9911, 0, 0, 0x12, 0x34, 0x55667788, 0)  # accessory block, all three lists empty
    wire_pairs = ((0, 1), (3, 6), (4, 7), (2, 4), (255, 0), (1, 5), (100, 3), (0, 255))
    pairs = tuple((a if a < 4 else 0xFFFFFFFF, b if 1 <= b <= 6 else 0xFFFFFFFF) for a, b in wire_pairs)
    packets = {103: player, 105: bytes([slot]) + state_bits + b'\x22',
               135: bytes(x for pair in wire_pairs for x in pair)}

    def load(opcode, body):
        packet = st.pack('>H', opcode) + body
        u.mem_write(p1, packet + b'\xEE')
        u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(packet) + 1, 0, 0))
        return len(packet)

    old = {addr: read32(addr) for addr in globals_}
    u.mem_map(mem, 0x40000)
    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    for addr, value in globals_.items():
        write32(addr, value)
    def stop_105(uc, *_):
        if stop_at_105_write:
            uc.emu_stop()  # just after both native 105 writes in the roster cases

    hooks = [u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr) for addr, cb in (
        (0x6B1F18, lambda *_: ret(value=0x37)),
        (0x7255F0, lambda *_: ret(value=user)), (0x4C446C, char_factory),
        (0x6214E5, lambda *_: ret()), (0x4C4073, lambda *_: ret(4, value=4)),
        # Use the original shared SlotStage callback in place of Prepare's
        # wrapper (which calls that callback and then touches UI objects).
        (0x500FC8, lambda uc, *_: uc.reg_write(UC_X86_REG_EIP, 0x4DA22C)),
        (0x4DA715, lambda *_: ret(8)), (0x4BAC4D, lambda *_: ret(4)), (0x4DA87F, lambda *_: ret(4)),
        (0x501363, stop_105),
    )]
    # 104 uses a virtual CUser deletion and UI calls. Record those boundaries
    # without invoking a real window, destructor, or reset of the whole Client.
    events, channel = [], -1
    delete_cb, user_vtable = mem + 0x5300, mem + 0x5310

    def trace_call(name, this=None, pop=0, arg=False):
        def trace(uc, *_):
            if this is not None:
                assert uc.reg_read(UC_X86_REG_ECX) == this, name
            sp = uc.reg_read(UC_X86_REG_ESP)
            events.append((name, read32(sp + 4)) if arg else name)
            if name == 'reset' and read32(sp) == 0x4FBC30:
                uc.emu_stop()  # Prepare local-removal branch reached via its native wrapper
            else:
                ret(pop)
        return trace

    write32(user_vtable, delete_cb)
    u.mem_write(delete_cb, b'\xC2\x04\x00')
    hooks.extend(u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr) for addr, cb in (
        (delete_cb, trace_call('delete', user, 4, arg=True)),
        (0x62132B, lambda *_: ret(value=channel)),
        (0x6F4FD0, lambda *_: ret()),  # graphics-dependent color packing
        (0x731CAA, trace_call('chat', stage + 0x1DF8, 24)),
        (0x62D16E, trace_call('reset', session)),
        (0x62F96A, trace_call('stage', pop=4, arg=True)),
        (0x62F476, trace_call('stage-tail')),
        (0x4BAC29, trace_call('slot-ui')),
    ))
    try:
        assert read32(0x80A354 + 184) == 0x5053AF
        assert read32(0x80A354 + 364) == 0x4DA8AE
        assert read32(0x80A354 + 384) == 0x500FC8
        assert read32(0x80A354 + 392) == 0x5012DD
        write32(stage, 0x80A354)
        write32(stage + 10196, 8)  # 103 occupied slot cap
        write32(stage + 10216, 8)  # 105 display cap is this + 2
        write32(session + 468, 8)
        write32(session + 472, roster)
        write32(locals_ + 380, key)
        for i, (field, initial) in enumerate(((locals_ + 8, 1), (session + 368, -1))):
            write32(field + 8, cells + 0x700 + i * 16)
            invoke(0x438C73, initial, this=field)

        def read_scalar(off, record=slot_record):
            return invoke(0x438F32, this=record + off)

        for order in permutations((103, 105, 135)):
            write32(0x967B60, 0)
            u.mem_write(user, bytes(0x124))
            invoke(0x438C73, -1, this=session + 368)
            for i in range(8):
                record = roster + 492 * i
                write32(record + 12, 0)
                write32(record + 16, 0)
                write32(record + 8, cells + i * 16)
                for j, off in enumerate((20, 32, 44, 56, 68, 116)):
                    write32(record + off + 8, cells + 0x80 + (i * 6 + j) * 16)
                    invoke(0x438C73, -1 if off in (56, 68) else 0, this=record + off)
            invoke(0x62B3E1, slot, 0, this=session)
            seen = []
            for opcode in order:
                limit = load(opcode, packets[opcode])
                # Avoid protected-scalar pool rotation; it is independent of the protocol.
                write32(0x967B60, 0)
                invoke(0x5053AF, s1, this=stage)
                assert u.reg_read(UC_X86_REG_EIP) == (0x501363 if opcode == 105 else end)
                if opcode == 105:
                    write32(0, 0xFFFFFFFF)
                assert read32(s1 + 28) == limit and invoke(0x7228C0, this=s1) & 0xFF == 0xEE
                seen.append(opcode)
                joined = 103 in seen
                assert read32(slot_record + 12) == (key if joined else 0), seen
                assert read32(slot_record + 16) == (user if joined else 0), seen
                assert invoke(0x62BECD, 0, this=session) == (slot if joined else 0xFFFFFFFF), seen
                for i, expect in enumerate(pairs if 135 in seen else [(0xFFFFFFFF, 0xFFFFFFFF)] * 8):
                    assert tuple(read_scalar(off, roster + 492 * i) for off in (56, 68)) == expect, seen
                last_bits = next((n for n in reversed(seen) if n != 135), None)
                want_bits, want_attr = {None: (bytes(3), 0), 103: (first_bits, 0x11), 105: (state_bits, 0x22)}[last_bits]
                invoke(0x62BB8D, slot, raw, this=session)
                assert bytes(u.mem_read(raw, 3)) == want_bits and read_scalar(20) == want_attr, seen
                assert invoke(0x62C6C5, this=session) == int(joined and bool(want_bits[0] & 2)), seen
                assert read32(0) == 0xFFFFFFFF, seen
            assert read_scalar(116) == 0xB2 and bytes(u.mem_read(user + 8, 6)) == b'Local\0'

        # In Game the same opcode has just four body bytes. Deliberately
        # leave an extra sentinel byte and use a distinct value for each bit byte.
        game_bits = b'\x06\x27\x12'
        load(105, bytes([slot]) + game_bits + b'\xE6')
        before = read_scalar(20)
        write32(stage, 0x80AE94)
        invoke(0x524A9A, s1, this=stage)
        assert read32(s1 + 28) == 6 and invoke(0x7228C0, this=s1) & 0xFF == 0xE6
        invoke(0x62BB8D, slot, raw, this=session)
        assert bytes(u.mem_read(raw, 3)) == game_bits and read_scalar(20) == before

        # 136 writes a distinct room field, even with an out-of-roster value;
        # the local host predicate still follows 105's bit and 103's mapping.
        write32(stage, 0x80A354)
        for value in (0, 0xFF):
            limit = load(136, bytes([value]))
            invoke(0x5053AF, s1, this=stage)
            assert read32(s1 + 28) == limit and invoke(0x62A5C4, this=session) == value
            assert invoke(0x62C6C5, this=session) == 1
            assert invoke(0x62BECD, 0, this=session) == slot
            assert read32(slot_record + 12) == key

        # 135's two protected values feed the native CoupleRing frame selector.
        fanfare = mem + 0x7000
        for i, (group, style) in enumerate(pairs):
            write32(fanfare + 3524, i)
            index = invoke(0x4BAB58, this=fanfare)
            expected = -1 if group == 0xFFFFFFFF else group + 4 * (-1 if style == 0xFFFFFFFF else style) - 4
            assert index == expected & 0xFFFFFFFF

        # Keep packet handlers and protected state native; replace final UI
        # work. Observe the cursor before Prepare rewinds into Session/Chat.
        stop_at_105_write = False
        ui_hooks = [u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr) for addr, cb in (
            (0x50558A, lambda uc, *_: uc.emu_stop()),
            (0x501A64, trace_call('buttons', stage, 4, arg=True)),
            (0x4B9C79, lambda *_: ret(4)), (0x4B9984, lambda *_: ret(4)),
            (0x4DA494, lambda *_: ret(8)), (0x4F9E65, lambda *_: ret(8)),
            (0x4FA857, lambda *_: ret()), (0x4FA384, lambda *_: ret()),
            (0x624399, lambda *_: ret()), (0x50A09E, lambda *_: ret()),
            (0x4F9B5D, trace_call('map-ui', stage, 4, arg=True)),
        )]
        hooks.extend(ui_hooks)
        assert read32(0x80A354 + 412) == 0x501A64
        write32(stage + 38020, 1)  # avoid first-display initialization in 105
        for field, backing in ((session + 432, 0x740), (context + 280, 0x750),
                               (map_mgr + 36, 0x760), (map_mgr + 60, 0x770)):
            write32(field + 8, cells + backing)
        invoke(0x438C73, 32, this=map_mgr + 36)

        def recv_update(opcode, payload, pending, after, callbacks):
            events.clear()
            write32(0x967B60, 0)
            write32(stage + 10220, pending)
            limit = load(opcode, payload)
            invoke(0x5053AF, s1, this=stage)
            assert u.reg_read(UC_X86_REG_EIP) == 0x50558A
            assert read32(s1 + 28) == limit and read32(0) == 0xFFFFFFFF
            assert read32(stage + 10220) == after and events == callbacks, (opcode, pending, events)

        def slot_bits(i):
            invoke(0x62BB8D, i, raw, this=session)
            return bytes(u.mem_read(raw, 3))

        # 111 is the map update. Its two unrelated-width fields are kept
        # separately; only pending 1 clears, and an out-of-range index clamps.
        for before, map_index, after in ((1, 9, 0), (4, 32, 4)):
            recv_update(111, st.pack('>HI', 0xAB35, map_index), before, after,
                        [('map-ui', map_index), ('buttons', int(after == 0))])
            assert invoke(0x62BE74, this=session) & 0xFFFF == 0xAB35
            assert read_scalar(280, context) == 0xAB35
            assert invoke(0x5094DA, this=map_mgr) == (map_index if map_index < 32 else 0)

        other = slot + 1
        for i in (slot, other):
            invoke(0x62B3E1, i, 0xF3C202, this=session)
        recv_update(109, bytes([other << 4 | 3]), 2, 0, [('buttons', 1)])
        assert slot_bits(other) == b'\x03\xC2\xF3' and slot_bits(slot)[0] == 2
        invoke(0x62B3E1, slot, 0xF3C200, this=session)
        recv_update(109, bytes([other << 4 | 2]), 2, 2, [('buttons', 0)])
        assert slot_bits(other) == b'\x02\xC2\xF3'
        invoke(0x62B3E1, slot, 0xF3C202, this=session)
        invoke(0x62B3E1, other, 0xF3C203, this=session)
        # 107 uses the slot's local flag at +32; 108 uses local mappings.
        recv_update(107, bytes([other << 4 | 5, 0x36, 0xFF]), 6, 6, [('buttons', 0)])
        assert slot_bits(other) == b'\x03\xC2\xE5' and read_scalar(20, roster + 492 * other) == 0x36
        recv_update(107, bytes([slot << 4 | 7, 0x44, other << 4 | 8]), 6, 0, [('buttons', 1)])
        assert slot_bits(slot) == b'\x02\xC2\xE7' and read_scalar(20) == 0x44
        assert read_scalar(20, roster + 492 * other) == 8
        recv_update(108, bytes([other, 0x29, 0xDD]), 5, 5, [('buttons', 0)])
        assert slot_bits(other) == b'\x03\xE9\xE5'
        recv_update(108, bytes([slot, 0x35, 0xEE]), 5, 0, [('buttons', 1)])
        assert slot_bits(slot) == b'\x02\xF5\xE7'

        # 105 on another slot doesn't release Ready. On a mapped slot,
        # unchanged bit0 clears even another pending; bit0 changes only clear 2 for a host.
        recv_update(105, bytes([other, 0x07, 0xE9, 0xE5, 0x33]), 4, 4, [])
        recv_update(105, bytes([slot, 0x07, 0xF5, 0xE7, 0x33]), 4, 4, [('buttons', 0)])
        recv_update(105, bytes([slot, 0x07, 0xF5, 0xE7, 0x33]), 4, 0, [('buttons', 1)])
        recv_update(105, bytes([slot, 0x06, 0xF5, 0xE7, 0x33]), 2, 0, [('buttons', 1)])
        recv_update(105, bytes([slot, 0x06, 0xF5, 0xE7, 0x33]), 9, 0, [('buttons', 1)])
        recv_update(105, bytes([slot, 0x1E, 0xF5, 0xE7, 0x33]), 4, 0, [('buttons', 1), ('buttons', 0)])
        recv_update(114, b'\x00', 3, 0, [('buttons', 0)])
        recv_update(114, b'\x00', 4, 4, [('buttons', 0)])
        recv_update(114, b'\x08', 3, 0, [])
        recv_update(114, b'\xFF', 3, 0, [])
        recv_update(280, b'\x01', 5, 5, [])
        recv_update(280, b'\x00', 5, 0, [])
        for h in ui_hooks:
            u.hook_del(h)
            hooks.remove(h)

        write32(session + 332 + 8, cells + 0x730)
        invoke(0x62B770, slot, this=session)  # channel 80/81 comparison threshold
        assert read32(0x80853C + 372) == 0x4D9BB1
        assert read32(0x80A354 + 372) == 0x4FBB93

        def remove(opcode_slot, packet_key, mode, kicked, expect, *, prepare=False, matched=False):
            nonlocal channel
            channel = mode
            events.clear()
            write32(0x967B60, 0)
            write32(user, user_vtable)
            write32(slot_record + 12, key)
            write32(slot_record + 16, user)
            write32(stage, 0x80A354 if prepare else 0x80853C)
            write32(stage + 10204, 0)  # slot UI callback is a no-op stub
            invoke(0x438C73, slot, this=session + 368)
            for off, value in ((20, 0x22), (32, 1), (44, 0x17), (116, 0xB2)):
                invoke(0x438C73, value, this=slot_record + off)
            invoke(0x62B3E1, slot, int.from_bytes(game_bits, 'little'), this=session)
            limit = load(104, st.pack('>BIB', opcode_slot, packet_key, kicked))
            invoke(0x5053AF if prepare else 0x4D9538, s1, this=stage)
            assert events == expect, (opcode_slot, mode, events)
            if prepare:
                assert u.reg_read(UC_X86_REG_EIP) == 0x62D16E and read32(s1 + 28) == 3
            else:
                assert u.reg_read(UC_X86_REG_EIP) == end and read32(s1 + 28) == limit
                assert invoke(0x7228C0, this=s1) & 0xFF == 0xEE
            assert read32(slot_record + 12) == (0 if matched else key)
            assert read32(slot_record + 16) == (0 if matched else user)
            assert invoke(0x62BECD, 0, this=session) == (0xFFFFFFFF if matched else slot)
            invoke(0x62BB8D, slot, raw, this=session)
            assert bytes(u.mem_read(raw, 3)) == (bytes([game_bits[0] & ~2]) + game_bits[1:] if matched else game_bits)
            assert tuple(read_scalar(off) for off in (20, 32, 44, 56, 68, 116)) == (
                (0x22, 0, 0, *pairs[slot], 0) if matched else (0x22, 1, 0x17, *pairs[slot], 0xB2)
            )

        remove(slot, key, -1, 0, ['chat', ('delete', 1)], matched=True)
        remove(slot | 0x80, key, -1, 1, [])
        remove(8, key, -1, 0, [])  # stage slot cap
        # Same low byte isn't a match. Normal mode requests session reset/11;
        # in channels 80/81 the threshold gates that recovery path.
        wrong_key = key ^ 0x01000000
        remove(slot, wrong_key, -1, 1, ['chat', 'reset', ('stage', 11), 'stage-tail'])
        for mode in (80, 81):
            remove(slot, wrong_key, mode, 0, ['chat'])  # slot == threshold
            invoke(0x62B770, slot + 1, this=session)
            remove(slot, wrong_key, mode, 0, ['chat', 'reset', ('stage', 11), 'stage-tail'])
            invoke(0x62B770, slot, this=session)
        remove(slot, key, -1, 1, ['chat', ('delete', 1), 'slot-ui', 'reset'], prepare=True, matched=True)

    finally:
        for hook in hooks:
            u.hook_del(hook)
        for addr, value in old.items():
            write32(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x40000)
    print('native room slot updates passed (6 arrival permutations, Game 105, Session 136)')
    print('native Prepare pending-state updates passed (20 first-pass cases)')
    print('native slot removal and CoupleRing selector passed (9 removal cases, 8 icon indices)')


verify_room_slot_order()


def verify_room_exit_and_vote():
    # Execute Prepare's native parsers and the local 78/92 builders. Replace
    # only platform/UI dependencies, session reset, and the outbound queue.
    mem = 0x10400000
    stage, session, roster, wnd, txbuf = (mem + n for n in (0, 0xA000, 0xA800, 0xB800, 0xC000))
    key = 0xA1471201
    hooks, events = [], []
    dialog_button = 0

    def read32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def write32(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, fn, begin=addr, end=addr))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    def trace(name, pop=0, arg=False):
        def f(*_):
            sp = u.reg_read(UC_X86_REG_ESP)
            events.append((name, read32(sp + 4)) if arg else name)
            ret(pop)
        return f

    def tx_allocate(uc, *_):
        obj = uc.reg_read(UC_X86_REG_ECX)
        u.mem_write(obj + 4, st.pack('<4I', 0, 64, txbuf, 0))
        ret(8, obj)

    def tx_capture(uc, *_):
        obj = uc.reg_read(UC_X86_REG_ECX)
        opcode, size, degree = st.unpack('<3I', u.mem_read(obj + 20, 12))
        assert read32(obj + 12) == txbuf and degree == 2 and 2 <= size <= 7
        events.append(('send', opcode, bytes(u.mem_read(txbuf, size))))
        ret(value=1)

    def sent(opcode, k=None, bit=None):
        data = st.pack('>H', opcode ^ 0xA569)
        return ('send', opcode, data if k is None else data + st.pack('>IB', k ^ 0x96CA5395, bit ^ 0x5A))

    def incoming(opcode, body, consumed, expected):
        events.clear()
        packet = st.pack('>H', opcode) + body + b'\xEE'
        u.mem_write(p1, packet)
        u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(packet), 0, 0))
        # Native packet strings use a 64 KiB stack scratch.
        sp = mem + 0x30000
        u.mem_write(sp, st.pack('<2I', end, s1))
        u.reg_write(UC_X86_REG_ESP, sp)
        u.reg_write(UC_X86_REG_ECX, stage)
        u.emu_start(0x5053AF, end, count=1000000)
        assert u.reg_read(UC_X86_REG_EIP) == 0x50558A  # before fallback resets cursor
        assert read32(s1 + 28) == 2 + consumed
        assert events == expected, (opcode, body, events)

    globals_ = {0x8D1814: session, 0x8D1928: 0, 0x8D189C: wnd, 0x9219D8: 1}
    saved = {addr: read32(addr) for addr in globals_}
    u.mem_map(mem, 0x40000)
    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    for addr, value in globals_.items():
        write32(addr, value)
    try:
        write32(stage, 0x80A354)
        write32(stage + 39724, 11)
        write32(session + 468, 8)
        write32(session + 472, roster)
        write32(roster + 12, key)
        write32(roster + 16, mem + 0xD000)
        write32(wnd + 84, wnd + 84)  # no prompt currently in the UI list
        hook(0x50558A, lambda uc, *_: uc.emu_stop())  # end of Prepare first pass
        hook(0x62D16E, trace('reset'))
        hook(0x62F96A, trace('stage', 4, arg=True))
        hook(0x727340, tx_allocate)  # mock CMemBlock, retain native ctor and scalar writers
        hook(0x5FDB1C, lambda *_: ret())  # CSendPacket destructor
        hook(0x5FDCA3, tx_capture)
        hook(0x4D31B7, trace('prompt'))
        hook(0x47B6E7, lambda *_: ret(value=dialog_button))
        hook(0x4D31E5, lambda *_: ret())
        hook(0x489817, lambda *_: ret())  # localized formatter
        hook(0x4821FD, lambda *_: ret())
        hook(0x4768E6, lambda *_: ret())
        hook(0x4C83F6, trace('notice', 4))
        hook(0x6F4FD0, lambda *_: ret())
        hook(0x47B181, trace('dialog'))  # cdecl

        call(0x62F476)
        assert events == ['reset', sent(78)]
        label = b'\x00\x04Test'
        for dialog_button in (0, 1):
            incoming(112, st.pack('>I', key) + label, 10, ['prompt', sent(92, key, dialog_button)])
        unknown = key ^ 0x01000000  # same low byte, different key
        incoming(112, st.pack('>I', unknown) + label, 10, [sent(92, unknown, 0)])
        write32(roster + 16, 0)
        incoming(112, st.pack('>I', key) + label, 10, [sent(92, key, 0)])

        for subtype in (0, 1, 2, 3, 4, 5, 7, 255):
            tail = label if subtype in (2, 3, 5) else b''
            expected = [] if subtype in (4, 255) else ['notice']
            incoming(113, bytes([subtype]) + tail, 1 + len(tail), expected)
        for subtype in (0, 1, 2, 3, 4, 5, 255):
            tail = b'\x00\x3C' if subtype < 2 else b''
            expected = ['notice'] if subtype < 2 else (
                ['reset', 'dialog', ('stage', 11), 'reset', sent(78)] if subtype <= 4 else []
            )
            incoming(118, bytes([subtype]) + tail, 1 + len(tail), expected)
        for reason in (0, 1, 2, 255):
            expected = ['reset'] + (['dialog'] if reason <= 2 else [])
            incoming(119, bytes([reason]), 1, expected + [('stage', 11), 'reset', sent(78)])
        write32(stage + 39724, 20)
        incoming(118, b'\x04', 1, ['reset', 'dialog', ('stage', 20), 'reset', sent(78)])
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, value in saved.items():
            write32(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x40000)
    print('native Prepare exit/vote handlers passed (24 RX cases, 78/92 TX bodies)')


verify_room_exit_and_vote()


def verify_practice_slot_packets():
    # Keep native dispatch, protected slot fields, AI records, and throttle.
    # Stub UI, packet allocation, uptime, and the final transport callback.
    mem = 0x10500000
    stage, session, roster, ai, locals_, cells = (mem + n for n in (0, 0xD000, 0xD800, 0xE800, 0xEA00, 0xF000))
    manager, child, child_vt = (mem + n for n in (0xF800, 0xF900, 0xFA00))
    time_stub, tx_stub, txbuf = (mem + n for n in (0xFB00, 0xFB10, 0xFC00))
    practice = 0x809C5C
    slot = 3
    hooks, events = [], []
    now = 0

    def read32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def write32(addr, val):
        u.mem_write(addr, st.pack('<I', val & 0xFFFFFFFF))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, read32(sp))

    def hook(addr, cb):
        hooks.append(u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr))

    def buttons(uc, *_):
        assert uc.reg_read(UC_X86_REG_ECX) == stage
        events.append(('buttons', read32(uc.reg_read(UC_X86_REG_ESP) + 4)))
        ret(4)

    def allocate(uc, *_):
        u.mem_write(uc.reg_read(UC_X86_REG_ECX) + 4, st.pack('<4I', 0, 64, txbuf, 0))
        ret(8, uc.reg_read(UC_X86_REG_ECX))

    def forward(uc, *_):
        assert uc.reg_read(UC_X86_REG_ECX) == child
        pkt = read32(uc.reg_read(UC_X86_REG_ESP) + 4)
        assert read32(pkt + 12) == txbuf and read32(pkt + 28) == 2
        events.append(('forward', bytes(u.mem_read(txbuf, read32(pkt + 24)))))
        ret(4, value=0)  # wrapper ignores the child's return value

    def ai_record(i):
        return st.unpack('<IIi', u.mem_read(ai + 12 * i, 12))

    def set_bits(i, bits):
        call(0x62B3E1, i, int.from_bytes(bits, 'little'), this=session)

    def get_bits(i):
        call(0x62BB8D, i, raw, this=session)
        return bytes(u.mem_read(raw, 3))

    def rx(opcode, payload, consumed, pending, after, callbacks):
        events.clear()
        write32(stage + 10220, pending)
        packet = st.pack('>H', opcode) + payload + b'\xEE'
        u.mem_write(p1, packet)
        u.mem_write(s1, st.pack('<9I', vt, 0, 4096, p1, 0, 0, len(packet), 0, 0))
        write32(0x967B60, 0)
        call(0x4F79F4, s1, this=stage)
        assert u.reg_read(UC_X86_REG_EIP) == end and read32(s1 + 28) == 2 + consumed
        assert read32(s1 + 24) == 3 + len(payload) and read32(0) == 0xFFFFFFFF
        assert read32(stage + 10220) == after and events == callbacks, (opcode, pending, events)

    globals_ = {0x8D1814: session, 0x8D1810: locals_, 0x8D2760: manager,
                0x967B60: 0, 0x967B5C: 0, 0x7F45CC: time_stub, 0x965C7C: 0}
    saved = {addr: read32(addr) for addr in globals_}
    u.mem_map(mem, 0x10000)
    u.mem_map(0, 0x1000)
    write32(0, 0xFFFFFFFF)
    for addr, val in globals_.items():
        write32(addr, val)
    try:
        assert read32(0x8099D4 + 52) == 0x4F2C80  # NormalLobbyStrategy success
        for off, addr in ((184, 0x4F79F4), (376, 0x4F73BC), (392, 0x4F749F),
                          (396, 0x4F76FB), (412, 0x4F82BF)):
            assert read32(practice + off) == addr
        hook(0x6B1F18, lambda *_: ret(value=0x37))
        write32(stage, practice)
        write32(stage + 10196, 8)
        write32(session + 468, 8)
        write32(session + 472, roster)
        write32(session + 476, ai)
        for i in range(8):
            write32(roster + 492 * i + 8, cells + 16 * i)
            for j, off in enumerate((20, 32, 44, 56, 68, 116)):
                field = roster + 492 * i + off
                write32(field + 8, cells + 0x200 + (i * 6 + j) * 16)
                call(0x438C73, 0, this=field)
            set_bits(i, b'\x00\xC2\xE5')
        write32(locals_ + 16, cells + 0x100)
        write32(session + 376, cells + 0x110)
        call(0x438C73, 1, this=locals_ + 8)
        call(0x438C73, 0, this=session + 368)  # slot 0 is local; target 3 is not
        u.mem_write(time_stub, b'\xC3')
        u.mem_write(tx_stub, b'\xC2\x04\x00')
        write32(child, child_vt)
        write32(child_vt + 80, tx_stub)
        write32(manager + 40, child)
        hook(time_stub, lambda *_: ret(value=now))
        hook(tx_stub, forward)
        hook(0x727340, allocate)
        hook(0x5FDB1C, lambda *_: ret())
        hook(0x4F82BF, buttons)
        for addr, pop in ((0x4B9C79, 4), (0x4B9984, 4), (0x4DA494, 8), (0x733724, 4),
                          (0x61DAD5, 12), (0x61D91D, 4), (0x61DB3C, 4),
                          (0x61D9A5, 4), (0x4B9679, 4)):
            hook(addr, lambda *_, pop=pop: ret(pop))

        # A practice 105 has an AI flag, not general Prepare's slotAttrB.
        rx(105, bytes([slot, 0, 0xC2, 0xE5, 2, 0xAB, 0x35]), 7, 8, 8, [])
        assert ai_record(slot) == (1, 0, 0xAB35) and get_bits(slot) == b'\x00\xC2\xE5'
        rx(105, bytes([slot, 0, 0xC2, 0xE5, 0]), 5, 8, 8, [])
        assert ai_record(slot) == (0, 0, -1)
        rx(105, bytes([8]), 1, 8, 8, [])  # slot cap is checked before the tail

        # Practice clears pending 5 even when a non-local slot is changed.
        rx(108, bytes([slot, 0x29, 0xCC]), 3, 5, 0, [('buttons', 1)])
        assert get_bits(slot) == b'\x00\xE9\xE5'
        rx(109, bytes([slot << 4, 0x01, 0x23]), 3, 8, 8, [('buttons', 0)])
        assert ai_record(slot) == (1, 0, 0x123) and get_bits(slot)[0] == 0
        rx(109, bytes([slot << 4 | 2]), 1, 8, 8, [('buttons', 0)])
        assert ai_record(slot) == (0, 0, -1) and get_bits(slot)[0] == 0
        rx(109, bytes([slot << 4 | 1]), 1, 8, 8, [('buttons', 0)])
        assert get_bits(slot)[0] == 1
        rx(110, bytes([slot, 0, 2]), 3, 8, 8, [])
        assert ai_record(slot) == (0, 0, -1)  # 110 doesn't create an AI slot
        rx(109, bytes([slot << 4, 0, 1]), 3, 8, 8, [('buttons', 0)])
        rx(110, bytes([slot, 0, 4]), 3, 8, 0, [('buttons', 1)])
        assert ai_record(slot) == (1, 0, 4)
        rx(110, bytes([slot, 0, 5]), 3, 5, 5, [('buttons', 0)])
        assert ai_record(slot) == (1, 0, 5)

        # Neither 109 nor the changed-bit branch of 105 clears pending 2
        # without the host bit on a mapped local slot.
        rx(109, bytes([slot << 4 | 1]), 1, 2, 2, [('buttons', 0)])
        set_bits(0, b'\x02\xC2\xE5')
        rx(109, bytes([slot << 4 | 1]), 1, 2, 0, [('buttons', 1)])
        rx(105, bytes([slot, 0, 0xE9, 0xE5, 0]), 5, 2, 0, [('buttons', 1)])
        hook(0x4F9E65, lambda *_: ret(8))
        rx(105, b'\x00\x02\xC2\xE5\x00', 5, 8, 0, [('buttons', 1)])

        def press(button, level, pending, elapsed, expected, after, *, has_child=True):
            nonlocal now
            events.clear()
            now = 1000
            write32(0x965C7C, now - elapsed)
            write32(manager + 40, child if has_child else 0)
            call(0x62A409, slot, level, 0, this=session)
            write32(stage + 10220, pending)
            call(0x4F7991, button + slot, this=stage)
            assert u.reg_read(UC_X86_REG_EIP) == end and read32(stage + 10220) == after
            assert events == expected and ai_record(slot) == (1, 0, level)
            assert read32(0x965C7C) == (now if after == 8 else now - elapsed)

        up = ('forward', st.pack('>HBB', 96 ^ 0xA569, slot ^ 0x5A, 1 ^ 0x5A))
        down = ('forward', st.pack('>HBB', 96 ^ 0xA569, slot ^ 0x5A, 0 ^ 0x5A))
        press(3600, 30, 0, 199, [], 0)
        press(3600, 30, 0, 200, [up, ('buttons', 0)], 8)
        press(3700, 2, 0, 201, [down, ('buttons', 0)], 8)
        press(3700, 1, 0, 200, [], 0)
        press(3600, 31, 0, 200, [], 0)
        press(3600, 3, 5, 200, [], 5)
        press(3600, 3, 0, 200, [('buttons', 0)], 8, has_child=False)
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, val in saved.items():
            write32(addr, val)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x10000)
    print('native Practice slots and level controls passed (15 RX cases, 7 button/throttle cases)')


verify_practice_slot_packets()


def decode_bundled_index(encoded, seed, count):
    raw = bytearray(len(encoded))
    aligned = len(encoded) & ~3
    for i, (word,) in enumerate(st.iter_unpack('<I', encoded[:aligned])):
        seed ^= word
        st.pack_into('<I', raw, i * 4, seed)
    raw[aligned:] = bytes(x ^ y for x, y in zip(encoded[aligned:], st.pack('<I', seed)))
    assert st.unpack_from('<III', raw) == (0, 15, count)
    pos, entries = 12, []
    for _ in range(count):
        n, = st.unpack_from('<I', raw, pos)
        pos += 4
        key = bytes(raw[pos:pos + n])
        assert 0 < n < 128 and len(key) == n and b'\0' not in key
        pos += n
        entries.append((key, *st.unpack_from('<4I', raw, pos)))
        pos += 16
    assert pos == len(raw)
    return raw, entries


def read_bundled_init():
    # Decode the actual indexes independently and compare every byte against
    # the pinned PE helper. Stream the zip member to the XML offset without
    # extracting the full archive to disk.
    mem = 0x10700000
    block = 0x40000
    packs = (('Fx', 0x719CAB30, 5115), ('CharTE', 0x05B201FC, 3695),
             ('EmoTE', 0x05B201FC, 3541))
    hits = []
    u.mem_map(mem, block * 2)
    try:
        for pack, seed, expected_count in packs:
            src = (root / f'{pack}.idx').read_bytes()
            assert len(src) <= block
            result, rows = decode_bundled_index(src, seed, expected_count)
            u.mem_write(mem, src)
            call(0x6FBE50, mem, mem + block, len(src), seed)
            assert bytes(u.mem_read(mem + block, len(src))) == result
            entries = [tuple(fields) for _, *fields in rows]
            hits.extend((pack, *fields) for name, *fields in rows if name.lower() == b'xml/init')
            if pack == 'Fx':
                fx_entries = entries
            else:
                size = (root / f'{pack}.idd').stat().st_size
                assert all(offset + length <= size for offset, length, _, _ in entries)
    finally:
        u.mem_unmap(mem, block * 2)
    assert len(hits) == 1
    pack, pos, length, field_3, field_4 = hits[0]
    assert (pack, pos, length, field_3, field_4) == ('Fx', 113797617, 117, 0, 0)
    with zipfile.ZipFile(root / 'Fx.idd.zip') as archive:
        size = archive.getinfo('Fx.idd').file_size
        assert all(offset + count <= size for offset, count, _, _ in fx_entries)
        assert pos + length == size
        with archive.open('Fx.idd') as stream:
            assert stream.seek(pos) == pos
            record = stream.read(length)
            assert len(record) == length and stream.read(1) == b''
    assert st.unpack_from('<I', record)[0] == len(record) - 4
    xml_bytes = record[4:]
    doc = ET.fromstring(xml_bytes)
    assert doc.tag == 'init'
    assert [(child.tag, child.attrib) for child in doc] == [
        ('nation', {'name': 'taiwan'}),
        ('info', {'name': 'couple', 'attr0': '1'}),
        ('info', {'name': 'quest', 'attr0': '1'}),
    ]
    print('bundled TW XML/init passed (3 native IDX decodes, 12351 resource records, 113 XML bytes)')
    return xml_bytes


def verify_bundled_pack_mount():
    """Mount the three shipped indexes and read selected real IDD ranges offline."""
    mem, extent = 0x10D00000, 0x1000000
    manager, name, row_out, reader, dst, stubs = (mem + n for n in (0, 0x200, 0x400, 0x600, 0x1000, 0x4000))
    heap = mem + 0x8000
    pack_specs = ((b'Fx', 0x719CAB30, 5115), (b'CharTE', 0x05B201FC, 3695), (b'EmoTE', 0x05B201FC, 3541))
    view_bases = {pack: 0x30000000 + n * 0x08000000 for n, (pack, _, _) in enumerate(pack_specs)}
    shared = b'icon/set_defaulticon'
    wanted = {b'Fx': [b'XML/init', shared], b'CharTE': [b'avatardeco/a02_10_0001_0layeradjust'],
              b'EmoTE': [b'character/c00-emotiona000layeradjust', shared]}
    expected, files, sampled = {}, {}, {}
    pages = {pack: set() for pack, _, _ in pack_specs}
    active_views, handles, live, hooks, events = set(), {}, {}, [], []
    hit_count = miss_count = 0
    lock_depth = 0
    next_handle = 0x90

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def args(n):
        return st.unpack(f'<{n}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4 * n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def text(ptr):
        val = bytes(u.mem_read(ptr, 128)).split(b'\0', 1)[0]
        assert len(val) < 128 and val.isascii()
        return val

    def alloc(pool=False):
        nonlocal heap
        size_arg, = args(1)
        size = get(size_arg) if pool else size_arg
        ptr = heap
        heap = (heap + max(size, 1) + 15) & ~15
        assert heap < mem + extent
        live[ptr] = size
        u.mem_write(ptr, bytes(max(size, 1)))
        ret(value=ptr)

    def free():
        ptr, = args(1)
        if ptr:
            del live[ptr]
        ret()

    def acquire_handle(path, kind):
        nonlocal next_handle
        next_handle += 1
        handles[next_handle] = (path, kind)
        return next_handle

    def create():
        ptr, access, share, sec, intent, flags, template = args(7)
        path = text(ptr)
        assert (access, share, sec, intent, template) == (0x80000000, 1, 0, 3, 0)
        assert flags == (0x10000000 if path.endswith(b'.idd') else 0)
        events.append(('open', path))
        assert path in files
        ret(28, acquire_handle(path, 'file'))

    def mapping():
        fd, sec, protection, high, low, title = args(6)
        path, kind = handles[fd]
        assert kind == 'file' and path.endswith(b'.idd')
        assert (sec, protection, high, low, title) == (0, 2, 0, 0, 0)
        ret(24, acquire_handle(path, 'mapping'))

    def view():
        fd, access, high, low, n = args(5)
        path, kind = handles[fd]
        assert kind == 'mapping' and (access, high, low, n) == (4, 0, 0, 0)
        address = view_bases[path[:-4]]
        assert address not in active_views
        active_views.add(address)
        for page in pages[path[:-4]]:
            u.mem_protect(page, 0x1000, UC_PROT_READ)
        events.append(('map', path))
        ret(20, address)

    def unview():
        address, = args(1)
        active_views.remove(address)
        pack = next(pack for pack, base in view_bases.items() if base == address)
        for page in pages[pack]:
            u.mem_protect(page, 0x1000, UC_PROT_NONE)
        events.append(('unmap', address))
        ret(4, 1)

    def size():
        fd, high = args(2)
        path, kind = handles[fd]
        assert kind == 'file' and high == 0 and path.endswith(b'.idx')
        ret(8, len(files[path]))

    def read():
        fd, ptr, count, actual, overlapped = args(5)
        path, kind = handles[fd]
        assert kind == 'file' and path.endswith(b'.idx') and not overlapped
        assert count == len(files[path])
        u.mem_write(ptr, files[path])
        put(actual, count)
        events.append(('read', path))
        ret(20, 1)

    def compare(insensitive, pop=0):
        a, b = map(text, args(2))
        if insensitive:
            a, b = a.lower(), b.lower()
        ret(pop, ((a > b) - (a < b)) & 0xFFFFFFFF)

    def format_path():
        out, limit, fmt, ap = args(4)
        fmt = text(fmt)
        assert limit == 256 and fmt in (b'%s.idx', b'%s.idd')
        path = fmt % text(get(ap))
        u.mem_write(out, path + b'\0')
        ret(value=len(path))

    def copy_name():
        out, ptr = args(2)
        u.mem_write(out, text(ptr) + b'\0')
        ret(8, out)

    def manage_lock(delta):
        nonlocal lock_depth
        assert args(1) == (manager + 116,)
        lock_depth += delta
        assert lock_depth >= 0
        ret(4)

    def preload(pack, host_stream, archive_size):
        by_name = {entry[0].lower(): entry[1:] for entry in expected[pack]}
        assert len(by_name) == len(expected[pack]) and list(by_name) == sorted(by_name)
        assert all(key.isascii() for key in by_name)
        assert all(off + n <= archive_size for off, n, _, _ in by_name.values())
        for key in wanted[pack]:
            offset, size, _, _ = by_name[key.lower()]
            assert 1 < size < 0x30000
            host_stream.seek(offset)
            payload = host_stream.read(size)
            assert len(payload) == size
            address = view_bases[pack] + offset
            for page in range(address & ~0xFFF, address + size, 0x1000):
                if page not in pages[pack]:
                    u.mem_map(page, 0x1000)
                    pages[pack].add(page)
            u.mem_write(address, payload)
            sampled[pack, key.lower()] = (address, payload)

    def probe(key, pack=None):
        nonlocal hit_count, miss_count
        u.mem_write(name, key + b'\0')
        assert call(0x6FC6F0, name, this=manager)[0] == int(pack is not None)
        u.mem_write(row_out, b'\xCC' * 144)
        assert call(0x6FC2B0, name, row_out, 0, this=manager)[0] == int(pack is not None)
        if pack is None:
            miss_count += 1
            assert bytes(u.mem_read(row_out, 144)) == b'\xCC' * 144
            assert call(0x6FC4E0, name, this=reader)[0] == 0 and not get(reader + 156)
            return
        hit_count += 1
        address, payload = sampled[pack, key.lower()]
        assert get(row_out + 128) == address
        assert call(0x6FC4E0, name, this=reader)[0] == 1
        assert (get(reader + 136), get(reader + 140), get(reader + 152), get(reader + 156)) == (address, len(payload), 0, 1)
        assert call(0x6FBA10, dst, 1, this=reader)[0] == 1
        assert call(0x6FBA10, dst + 1, len(payload) - 1, this=reader)[0] == len(payload) - 1
        assert bytes(u.mem_read(dst, len(payload))) == payload
        assert call(0x6FBA10, dst, 1, this=reader)[0] == 0 and get(reader + 152) == len(payload)
        assert call(0x6FB9B0, this=reader)[0] == 1 and not get(reader + 156)

    def close():
        fd, = args(1)
        path, kind = handles.pop(fd)
        events.append(('close', path, kind))
        ret(4, 1)

    def critical_noop():
        assert args(1) == (manager + 116,)
        ret(4)

    def mount(pack, seed, count):
        events.clear()
        u.mem_write(name, pack + b'\0')
        assert call(0x6FD940, name, seed, this=manager, budget=40000000)[0] == 1
        idx, idd = pack + b'.idx', pack + b'.idd'
        assert events == [('open', idd), ('map', idd), ('open', idx), ('read', idx), ('close', idx, 'file')]
        group = get(get(manager + 48) - 4)
        first, last, capacity = st.unpack('<3I', u.mem_read(group, 12))
        assert last - first == count * 144 and capacity >= last
        table = bytes(u.mem_read(first, count * 144))
        for got, (key, offset, length, a, b) in zip(st.iter_unpack('<128s4I', table), expected[pack]):
            assert (got[0].split(b'\0', 1)[0], *got[1:]) == (key, view_bases[pack] + offset, length, a, b)
        assert lock_depth == 0

    def start_manager():
        u.mem_write(manager, bytes(0x200))
        assert call(0x6FD870, this=manager)[0] == manager
        put(0x974118, manager)

    def stop_manager():
        call(0x6FD000, this=manager)
        assert not lock_depth and not live and not handles and not active_views

    win = ((0x7F4214, create), (0x7F415C, mapping), (0x7F4158, view), (0x7F4154, unview),
           (0x7F41B4, size), (0x7F4204, read), (0x7F4278, close),
           (0x7F4174, lambda: compare(True, 8)), (0x7F42D0, lambda: ret(4, len(text(args(1)[0])))),
           (0x7F41EC, copy_name), (0x7F42AC, critical_noop), (0x7F42A8, critical_noop),
           (0x7F42C0, lambda: manage_lock(1)), (0x7F42BC, lambda: manage_lock(-1)))
    saved = {addr: get(addr) for addr in (0x974118, *(addr for addr, _ in win))}
    u.mem_map(mem, extent)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for i, (addr, fn) in enumerate(win):
            entry = stubs + i * 4
            put(addr, entry)
            u.mem_write(entry, b'\xCC')
            hook(entry, fn)
        for addr in (0x6AE9F5, 0x6B6779, 0x67CD40):
            hook(addr, alloc if addr != 0x67CD40 else lambda: alloc(True))
        for addr in (0x6B1C93, 0x6B6627, 0x6AED33, 0x67CC80):
            hook(addr, free)
        hook(0x6B5E0D, lambda: compare(True))
        hook(0x6B2949, lambda: compare(False))
        hook(0x6B6AC3, format_path)
        start_manager()
        for pack, seed, count in pack_specs:
            path = pack.decode('ascii')
            files[pack + b'.idx'] = (root / f'{path}.idx').read_bytes()
            files[pack + b'.idd'] = None  # view serves sparse, authentic IDD samples
            _, expected[pack] = decode_bundled_index(files[pack + b'.idx'], seed, count)
            if pack == b'Fx':
                with zipfile.ZipFile(root / 'Fx.idd.zip') as z, z.open('Fx.idd') as f:
                    preload(pack, f, z.getinfo('Fx.idd').file_size)
            else:
                with (root / f'{path}.idd').open('rb') as f:
                    preload(pack, f, (root / f'{path}.idd').stat().st_size)
            mount(pack, seed, count)
            for key in wanted[pack]:
                probe(key, pack)
        fx, char, emo = ({row[0].lower() for row in expected[pack]} for pack, _, _ in pack_specs)
        assert fx & emo == {shared} and not char & (fx | emo)
        assert sampled[b'Fx', shared][1] != sampled[b'EmoTE', shared][1]
        probe(b'ICON/SET_DEFAULTICON', b'EmoTE')
        probe(wanted[b'CharTE'][0], b'CharTE')
        probe(b'not-present/test')
        events.clear()
        u.mem_write(name, b'EmoTE\0')
        assert call(0x6FD1F0, name, 0, this=manager)[0] == 1
        assert events == [('unmap', view_bases[b'EmoTE']), ('close', b'EmoTE.idd', 'mapping'), ('close', b'EmoTE.idd', 'file')]
        probe(shared, b'Fx')
        probe(wanted[b'EmoTE'][0])
        stop_manager()

        start_manager()
        for pack, seed, count in reversed(pack_specs):
            mount(pack, seed, count)
        probe(b'ICON/SET_DEFAULTICON', b'Fx')
        stop_manager()
    finally:
        for handle_hook in hooks:
            u.hook_del(handle_hook)
        for addr, old in saved.items():
            put(addr, old)
        for pack_pages in pages.values():
            for page in pack_pages:
                u.mem_unmap(page, 0x1000)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, extent)
    assert (hit_count, miss_count) == (9, 2)
    print(f'native bundled pack mount passed (3 archives, 12351 entries in both orders, {hit_count} record reads and {miss_count} misses)')


verify_bundled_pack_mount()


def verify_bundled_tw_config(xml_bytes):
    # Feed the recovered member to the native XML/config path. Guest heap
    # and the ASCII subset of the Windows locale are provided by the fixture.
    config = 0x10600000
    xml_buf, doc = config + 0x100, config + 0x200
    prev = bytes(u.mem_read(0x921760, 4))
    enabled = {0, 1, 2, 6, 8, 9, 10, 12, 13, 15, 16, 17, 23, 24, 26, 27, 28, 29, 30,
               35, 36, 38, 41, 42, 46, 47, 48, 51, 52, 55, 59, 61, 62, 64, 66}
    next_free = config + 0x1000

    def as_u32(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def cstr(addr):
        return bytes(u.mem_read(addr, 64)).split(b'\0', 1)[0]

    def ret(value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value & 0xFFFFFFFF)
        u.reg_write(UC_X86_REG_ESP, sp + 4)
        u.reg_write(UC_X86_REG_EIP, as_u32(sp))

    def allocate(uc, addr, *_):
        nonlocal next_free
        arg = as_u32(uc.reg_read(UC_X86_REG_ESP) + 4)
        size = as_u32(arg) if addr == 0x401589 else arg
        assert 0 < size <= 0x1000 and next_free + size + 16 < config + 0x10000, (hex(addr), size)
        ret(next_free)
        next_free += (size + 15) & ~15

    def icmp(uc, *_):
        sp = uc.reg_read(UC_X86_REG_ESP)
        a, b = (cstr(as_u32(sp + off)).lower() for off in (4, 8))
        assert a.isascii() and b.isascii()
        ret((a > b) - (a < b))

    def invoke(addr, *args, this=0):
        return call(addr, *args, this=this)[0]

    u.mem_map(config, 0x10000)
    u.mem_map(0, 0x1000)
    u.mem_write(0, b'\xff' * 4)
    hooks = [u.hook_add(UC_HOOK_CODE, hook, begin=addr, end=addr) for addr, hook in (
        (0x401589, allocate), (0x6AFCC0, allocate), (0x6B6627, lambda *_: ret()),
        (0x6B5E0D, icmp),
    )]
    try:
        invoke(0x655B05, this=config)
        assert as_u32(0x921760) == config
        assert invoke(0x6550AD, 8) == invoke(0x655057, 8) == 0
        u.mem_write(xml_buf, xml_bytes + b'\0')
        invoke(0x7491B2, this=doc)
        invoke(0x74B00F, xml_buf, 0, 0, this=doc)
        assert u.mem_read(doc + 44, 1) == b'\0'
        invoke(0x655B40, doc, this=config)
        assert as_u32(config) == 8
        assert invoke(0x62EE5B) == 34
        # CNewConfig keeps XML info items in a different, name-keyed map.
        name_arg, out = config + 0x300, config + 0x320
        for name, expected in ((b'couple', b'1'), (b'quest', b'1'), (b'unknown', b'')):
            u.mem_write(name_arg, bytes(24))
            u.mem_write(xml_buf, name + b'\0')
            invoke(0x40274F, xml_buf, 0, this=name_arg)
            invoke(0x655326, out, name_arg, this=config)
            data = out if as_u32(out + 20) == out + 16 else as_u32(out)
            assert cstr(data) == expected, name
            invoke(0x402362, this=out)
            invoke(0x402362, this=name_arg)
        actual = frozenset(i for i in range(67) if invoke(0x6550AD, i) == 1)
        assert actual == enabled
        assert all(invoke(0x6550AD, i) == 0 for i in set(range(67)) - actual)
        assert [invoke(0x655057, mask) for mask in (1, 2, 4, 8, 12, 64, 68)] == [0, 0, 0, 1, 1, 0, 0]
        assert bytes(u.mem_read(0, 4)) == b'\xff' * 4
    finally:
        for hook in hooks:
            u.hook_del(hook)
        u.mem_write(0x921760, prev)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(config, 0x10000)
    print('native bundled TW config passed (version 34, 35 defaults, named info map, region masks)')


    return actual


bundled_tw_cfg = verify_bundled_tw_config(read_bundled_init())


def verify_typed_user_info():
    """Normal S->C 73 bodies, native registry lookup, creator, and decoder."""
    mem = 0x10E00000
    creator, typed, rx, frame, cfg, root_node, right_node = (
        mem + n for n in (0, 0x100, 0x400, 0x1000, 0x2000, 0x2100, 0x2200)
    )
    creator_slot, config_slot = 0x8D8EC8 + 4 * 73, 0x921760

    def get(address):
        return st.unpack('<I', u.mem_read(address, 4))[0]

    def put(address, value):
        u.mem_write(address, st.pack('<I', value))

    def frame_field(data, degree, label):
        if label == 'str':
            return st.pack('>H', len(data) ^ (0xA569 if degree else 0)) + (blob(data) if degree else data)
        return blob(data) if degree else data

    def fields(found, kind, extra_words, region, cfg8, cfg30):
        # (destination byte offset, width in bytes, or 'str') in wire order.
        # These offsets describe the decoded object, not the encoded packet.
        yield 36, 4
        if not found:
            return
        yield 28, 4
        if kind == 1:
            yield 32, 1
        yield from ((68, 'str'), (140, 1), (436, 'str'), (412, 'str'), (408, 1))
        if region & 4:
            yield 312, 'str'
        yield from ((144, 4), (148, 4), (152, 4), (164, 4), (168, 4), (172, 4), (345, 1),
                    (348, 4), (352, 'str'), (376, 2), (380, 'str'), (404, 4), (184, 4), (188, 1),
                    *((off, 4) for off in range(192, 217, 4)))
        if cfg8:
            for i in range(10):
                yield 220 + 4 * i, 4
                yield 260 + i, 1
                yield 272 + 4 * i, 4
        yield from ((156, 4), (160, 4), (460, 'str'), (484, 2), (44, 'str'), (92, 'str'), (116, 'str'),
                    (176, 4), (180, 4), (336, 4), (340, 4), (344, 1), (488, 4))
        if extra_words:
            yield from ((off, 4) for off in range(492, 505, 4))
        yield from ((40, 4), (508, 4), (512, 1), (516, 'str'), (540, 4), (544, 'str'), (568, 'str'))
        if cfg30:
            yield from ((596, 4), (600, 4))

    allocated = []

    def allocator(uc, address, _size, _data):
        sp = uc.reg_read(UC_X86_REG_ESP)
        arg = get(sp + 4)
        if address == 0x7255F0:
            assert arg == 0x25C and not allocated
            allocated.append(typed)
            uc.reg_write(UC_X86_REG_EAX, typed)
        else:
            assert arg == typed and allocated.pop() == typed
            uc.reg_write(UC_X86_REG_EAX, 0)
        uc.reg_write(UC_X86_REG_EIP, get(sp))
        uc.reg_write(UC_X86_REG_ESP, sp + 4)

    dispatcher, handler, node, main_window, stage, vtable, raw_stub = (
        mem + n for n in (0x2400, 0x2600, 0x2800, 0x2A00, 0x2C00, 0x3000, 0x3200)
    )
    registry_slot, general_slot = 0x8D8EC4, 0x9222A8 + 4 * 73
    mypage, userpage, strings = 0x8D89E8, 0x8D89EC, 0x8D1928
    saved = {addr: get(addr) for addr in (creator_slot, config_slot, registry_slot, general_slot,
                                         mypage, userpage, strings)}
    hooks = []
    count = 0
    u.mem_map(mem, 0x40000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr in (0x7255F0, 0x725610):
            hooks.append(u.hook_add(UC_HOOK_CODE, allocator, begin=addr, end=addr))
        put(creator, 0x8088A8)  # real creator vtable; no global startup
        assert get(get(creator) + 12) == 0x4DC14E and get(0x7F9808 + 12) == 0x4374A5
        put(creator_slot, creator)
        assert get(config_slot) == saved[config_slot]
        put(config_slot, cfg)
        put(cfg + 32, root_node)
        u.mem_write(root_node, st.pack('<6I', 0, cfg + 28, 0, right_node, 8, 0))
        u.mem_write(right_node, st.pack('<6I', 0, root_node, 0, 0, 30, 0))

        def invoke(address, *args, **kwargs):
            return call(address, *args, stack_top=mem + 0x3F000, **kwargs)[0]

        def prepare(degree, found, kind, tail, region, cfg8, cfg30):
            u.mem_write(typed, b'\xD6' * 0x25C)
            expected = {}
            payload = bytearray(st.pack('>H', 73 ^ (0xA569 if degree else 0)))
            for off, label in fields(found, kind, tail, region, cfg8, cfg30):
                if label == 'str':
                    value = f'S{off}'.encode()
                else:
                    bits = {36: found, 28: kind, 488: tail}.get(off, 0xC19742A3 ^ off)
                    value = (bits & ((1 << (label * 8)) - 1)).to_bytes(label, 'little')
                expected[off] = (label, value)
                payload.extend(frame_field(value, degree, label))
            limit = len(payload)
            payload.append(0xAD ^ (0x5A if degree else 0))
            u.mem_write(frame, bytes(payload))
            u.mem_write(rx, st.pack('<9I', 0, 0, 0x1000, frame, 0, 0, len(payload), 0, degree))
            return expected, limit

        # Include the bundled TW flag combination as well as controlled values
        # for the four independent conditionals in the nonzero result path.
        for degree in (0, 3):
            for region in (8, 4):
                for cfg8 in (False, True):
                    for cfg30 in (False, True):
                        put(cfg, region)
                        put(root_node + 20, int(cfg8))
                        put(right_node + 20, int(cfg30))
                        assert invoke(0x655101, 4) == bool(region & 4)
                        assert invoke(0x6550AD, 8) == cfg8 and invoke(0x6550AD, 30) == cfg30
                        choices = [(1, kind, tail) for kind in (0, 1, 2) for tail in (0, 9)]
                        if region == 8 and cfg8 == (8 in bundled_tw_cfg) and cfg30 == (30 in bundled_tw_cfg):
                            choices.append((0, 0, 0))
                        for found, kind, tail in choices:
                            expected, limit = prepare(degree, found, kind, tail, region, cfg8, cfg30)
                            assert invoke(0x633CD2, rx) == typed
                            assert get(typed) == 0x7F9808 and get(typed + 12) == 73
                            assert get(typed + 20) == 0 and get(typed + 24) == 2
                            assert get(rx + 28) == limit and invoke(0x7228C0, this=rx) & 0xFF == 0xAD
                            for off, (label, data) in expected.items():
                                if label == 'str':
                                    ptr = typed + off
                                    assert get(ptr + 20) == ptr + 16 and get(ptr + 16) == ptr + len(data)
                                assert bytes(u.mem_read(typed + off, len(data))) == data
                            if not found:
                                assert get(typed + 28) == 0xD6D6D6D6
                            else:
                                for off, used in ((32, kind == 1), (220, cfg8), (492, tail != 0), (596, cfg30)):
                                    if not used:
                                        assert bytes(u.mem_read(typed + off, 1)) == b'\xD6'
                                if not region & 4:
                                    assert bytes(u.mem_read(typed + 312, 1)) == b'\0'
                            assert invoke(get(0x7F9808), 1, this=typed) == typed and not allocated
                            count += 1
        assert count == 98

        # Check the full receive routing with real registry add/remove, but no
        # window creation: existing dialog cases return, warnings use stubs.
        events = []
        live_node = False

        def observe(uc, address, _size, _data):
            nonlocal live_node
            sp = uc.reg_read(UC_X86_REG_ESP)
            arg = get(sp + 4)
            value = 0
            if address == 0x401589:
                assert not live_node and get(arg) in (24, 28)
                live_node = True
                value = node
            elif address == 0x4015A6:
                assert live_node and arg == node
                live_node = False
            elif address == 0x4DDDCB:
                assert arg == typed and uc.reg_read(UC_X86_REG_ECX) == handler
                events.append(('typed', get(rx + 28)))
                return  # observation only: run the real handler
            elif address == 0x6F4FD0:
                assert (arg, get(sp + 8), get(sp + 12)) == (0, 0x4C, 0xA1)
                value = 0x55
            elif address == 0x47B181:
                assert get(sp) in (0x4DDEA5, 0x4DE305) and get(sp + 16) == 0x55
                events.append('warning')
            elif address == raw_stub:
                assert arg == rx and get(rx + 28) == 0 and uc.reg_read(UC_X86_REG_ECX) == stage
                events.append('raw')
                uc.reg_write(UC_X86_REG_ESP, sp + 8)
                uc.reg_write(UC_X86_REG_EIP, get(sp))
                uc.reg_write(UC_X86_REG_EAX, 1)
                return
            else:
                raise AssertionError(hex(address))
            uc.reg_write(UC_X86_REG_EAX, value)
            uc.reg_write(UC_X86_REG_EIP, get(sp))
            uc.reg_write(UC_X86_REG_ESP, sp + 4)

        for addr in (0x401589, 0x4015A6, 0x4DDDCB, 0x6F4FD0, 0x47B181, raw_stub):
            hooks.append(u.hook_add(UC_HOOK_CODE, observe, begin=addr, end=addr))
        u.mem_write(raw_stub, b'\xCC')
        put(main_window + 180, stage)
        put(stage, vtable)
        put(vtable + 184, raw_stub)
        put(general_slot, 0)
        put(mypage, 1)
        put(userpage, 1)
        put(strings, 0)
        put(cfg, 8)
        tw8, tw30 = (i in bundled_tw_cfg for i in (8, 30))
        put(root_node + 20, int(tw8))
        put(right_node + 20, int(tw30))
        assert invoke(0x6287D2, this=dispatcher) == dispatcher and get(registry_slot) == dispatcher
        assert invoke(0x4E0CBB, this=handler) == handler and live_node
        assert get(creator_slot) == handler + 8
        assert get(0x8089C0 + 12) == 0x4DDDCB
        put(handler, 0x8089C0)  # CStage's handler-subobject vtable
        for found, kind, warns in ((0, 0, True), (1, 0, False), (1, 1, False), (1, 2, True)):
            _, limit = prepare(3, found, kind, 0, 8, tw8, tw30)
            events.clear()
            assert invoke(0x6341F4, rx, this=main_window) == 1
            assert events == [('typed', limit)] + (['warning'] if warns else [])
            assert not allocated and get(rx + 28) == 0
        assert invoke(0x4DD184, handler, 73, 0x4DB0BC, this=dispatcher) == 0
        assert not live_node
        prepare(0, 0, 0, 0, 8, tw8, tw30)
        events.clear()
        assert invoke(0x6341F4, rx, this=main_window) == 1 and not events  # known type, no handler
        assert not allocated and get(rx + 28) == 0
        put(creator_slot, 0)
        assert invoke(0x6341F4, rx, this=main_window) == 1 and events == ['raw']
        invoke(0x4DEC80, this=handler)  # handler destructor, not the deserializer
        assert live_node is False
        assert get(rx + 28) == 0 and get(0) == 0xFFFFFFFF
    finally:
        for handle in hooks:
            u.hook_del(handle)
        for addr, val in saved.items():
            put(addr, val)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x40000)
    print('native S->C 73 PUserInfoResult passed (98 decoder cases, 6 dispatch cases; no UI or network)')


verify_typed_user_info()


def verify_game_timebomb_dispatch():
    """Build-specific registry, local state, and timer checks for a game item."""
    mem = 0x10F00000
    dispatcher, component, typed, node, rx, data, tx, host, wheel, text = (
        mem + offset for offset in (0, 0x400, 0x600, 0x800, 0xA00, 0xC00, 0x1000, 0x2000, 0x1100, 0x1200)
    )
    states = tuple(mem + 0x1400 + 0x100 * i for i in range(4))
    tables = (0x80D8A8, 0x80D820, 0x80D900, 0x80D7CC)
    dispatch_slot, creator_slot, host_slot = 0x8D8EC4, 0x8D8EC8 + 4 * 186, 0x8D18A4
    game_config_slot = 0x919550
    addresses = (dispatch_slot, creator_slot, host_slot, game_config_slot)
    candidate_a, candidate_b = mem + 0x1800, mem + 0x1900
    player_eligible = False
    packet_live = node_live = False
    callbacks, sent, events, hooks = [], [], [], []
    elapsed, send_result = 90000, 1

    def get(address):
        return st.unpack('<I', u.mem_read(address, 4))[0]

    def put(address, value):
        u.mem_write(address, st.pack('<I', value & 0xFFFFFFFF))

    def invoke(address, *args, **kwargs):
        return call(address, *args, stack_top=mem + 0x1F000, **kwargs)[0]

    def intercept(uc, address, _size, _data):
        nonlocal packet_live, node_live
        sp, this = uc.reg_read(UC_X86_REG_ESP), uc.reg_read(UC_X86_REG_ECX)
        arg = get(sp + 4)
        value, pop = 0, 0
        if address == 0x401589:
            assert not node_live and get(arg) in (24, 28)
            node_live, value = True, node
        elif address == 0x4015A6:
            assert node_live and arg == node
            node_live = False
        elif address == 0x7255F0:
            assert arg == 36 and not packet_live
            packet_live, value = True, typed
        elif address == 0x725610:
            assert arg == typed and packet_live
            packet_live = False
        elif address == 0x542657:
            assert this == component + 12 and arg == typed
            assert get(typed) == 0x7F98E4 and get(typed + 12) == 186
            assert get(typed + 20) == 0 and get(typed + 24) == 2
            callbacks.append((get(typed + 28), get(typed + 32), get(rx + 28)))
            return  # observe only; then continue the real callback
        elif address == 0x50C7C2:
            assert this == host + 0x3000
            value = elapsed
        elif address == 0x4C34FF:
            assert (arg, get(sp + 8), get(sp + 12)) == (159, 1, 0)
            events.append(arg)
            pop = 12
        elif address == 0x542802:
            assert arg in (0xFFFFFFFF, 3, 5)
            value = {3: candidate_a, 5: candidate_b}.get(arg, 0) if player_eligible else 0
        elif address == 0x62BEE3:
            assert player_eligible and arg == 3
            value, pop = 1, 4
        elif address == 0x5426BF:
            assert player_eligible and arg in (candidate_a, candidate_b)
            value = 1
        elif address == 0x5430FC:
            assert player_eligible and this == candidate_a and arg == candidate_b
            pop = 4  # synthetic pair fails the local condition
        elif address == 0x727340:
            assert 3 <= arg <= 0x1000
            u.mem_write(this + 4, st.pack('<4I', 0, arg, tx, 0))
            value, pop = this, 8
        elif address == 0x5FDCA3:
            opcode, size, degree = st.unpack('<3I', u.mem_read(this + 20, 12))
            assert (opcode, get(this + 12), degree) == (147, tx, 2)
            sent.append(bytes(u.mem_read(tx, size)))
            value = send_result
        elif address != 0x5FDB1C:
            raise AssertionError(hex(address))
        uc.reg_write(UC_X86_REG_EAX, value)
        uc.reg_write(UC_X86_REG_EIP, get(sp))
        uc.reg_write(UC_X86_REG_ESP, sp + 4 + pop)

    saved = {addr: get(addr) for addr in addresses}
    u.mem_map(mem, 0x20000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr in (0x401589, 0x4015A6, 0x7255F0, 0x725610, 0x542657, 0x50C7C2,
                     0x4C34FF, 0x727340, 0x5FDCA3, 0x5FDB1C):
            hooks.append(u.hook_add(UC_HOOK_CODE, intercept, begin=addr, end=addr))
        assert get(0x7F98E4 + 12) == 0x43852F and get(0x80D3B0 + 12) == 0x542657
        assert invoke(0x6287D2, this=dispatcher) == dispatcher and get(dispatch_slot) == dispatcher
        assert invoke(0x542A80, this=component + 12) == component + 12
        assert node_live and get(creator_slot) == component + 20
        put(component + 12, 0x80D3B0)   # native component's handler subobject vtable
        put(host_slot, host)
        put(host + 10544, host + 0x3000)
        for i, state in enumerate(states):
            put(state, tables[i])
            put(state + 8, component)
            put(component + 40 + 4 * i, state)

        def feed(degree, selector, token=None, *, expect_callback=True):
            callbacks.clear()
            assert (token is not None) == (selector in (2, 3))
            header = st.pack('>H', 186 ^ (0xA569 if degree else 0))
            raw = st.pack('<I', selector) + (b'' if token is None else st.pack('<I', token))
            encoded = blob(raw) if degree else raw
            length = len(header) + len(encoded)
            u.mem_write(data, header + encoded + bytes([0xB6 ^ (0x5A if degree else 0)]))
            u.mem_write(rx, st.pack('<9I', 0, 0, 64, data, 0, 0, length + 1, 0, degree))
            assert invoke(0x634190, rx, this=dispatcher) == 1
            assert not packet_live and get(rx + 28) == length
            assert invoke(0x7228C0, this=rx) & 255 == 0xB6
            assert callbacks == ([(selector, 0xFFFFFFFF if token is None else token, length)]
                                 if expect_callback else [])
            if expect_callback:
                assert get(component + 80) == selector

        # No active state: the real callback records the selector but does not forward it.
        for degree in range(4):
            for selector, token in ((0, None), (1, None), (2, 5), (3, 0xFFFFFFFF)):
                feed(degree, selector, token)
                assert get(component + 36) == 0 and not events and not sent

        put(component + 36, states[0])
        feed(3, 1)
        assert get(component + 36) == states[1] and get(states[1] + 12) == elapsed
        feed(3, 2, 5)
        assert get(component + 36) == states[2] and get(component + 28) == get(states[2] + 12) == 5
        # Start at Determined to isolate its native 3 path from the animation loop.
        put(component + 36, states[3])
        put(component + 32, wheel)
        put(states[3] + 12, 1)
        put(states[3] + 16, 0xFFFFFFFF)
        feed(3, 3, 0xFFFFFFFF)
        assert get(component + 36) == states[3] and get(wheel + 8) == 0xFFFFFFFF
        assert get(states[3] + 12) == 0 and events == [159] and not sent
        put(component + 32, 0)

        # Original TX builders with substituted allocation and send boundaries.
        op147 = st.pack('>H', 147 ^ 0xA569)
        for index, handler, threshold in ((0, 0x544AA7, 20000), (1, 0x5448E6, 3000)):
            state = states[index]
            put(state + 12, elapsed + threshold)
            put(state + 16, 0)
            sent.clear()
            invoke(handler, this=state)
            assert not sent and get(state + 16) == 0
            put(state + 12, elapsed + threshold + 1)
            invoke(handler, this=state)
            invoke(handler, this=state)  # one-shot latch prevents a second send
            assert sent == [op147 + bytes([(index + 1) ^ 0x5A])] and get(state + 16) == 1
            # The x86 compare is unsigned after subtracting modulo 2**32.
            # With send returning zero the same local latch still suppresses a retry.
            previous = elapsed
            sent.clear()
            put(state + 12, 0x10)
            put(state + 16, 0)
            elapsed, send_result = (0x10 - threshold - 1) & 0xFFFFFFFF, 0
            invoke(handler, this=state)
            invoke(handler, this=state)
            assert sent == [op147 + bytes([(index + 1) ^ 0x5A])] and get(state + 16) == 1
            elapsed, send_result = previous, 1
        sent.clear()
        invoke(0x542671, 5)
        assert sent == [op147 + bytes([3 ^ 0x5A, 5 ^ 0x5A])]

        for addr in (0x542802, 0x62BEE3, 0x5426BF, 0x5430FC):
            hooks.append(u.hook_add(UC_HOOK_CODE, intercept, begin=addr, end=addr))
        sent.clear()
        invoke(0x5445A2, 5, this=states[3])  # unavailable target, not the -1 sentinel
        assert get(states[3] + 16) == 0xFFFFFFFF and sent == [op147 + bytes([4 ^ 0x5A])]
        sent.clear()
        player_eligible = True
        put(states[3] + 12, 1)
        put(states[3] + 16, 3)
        put(states[3] + 20, 5)
        assert invoke(0x544688, this=states[3]) == 0
        assert sent == [op147 + bytes([5 ^ 0x5A]) + st.pack('>I', 5 ^ 0x96CA5395)]
        player_eligible = False
        label = b'RouteCheck'
        u.mem_write(text, label + b'\0')
        invoke(0x40274F, text, 0, this=text + 0x40)
        sent.clear()
        invoke(0x542714, text + 0x40)
        assert sent == [op147 + bytes([6 ^ 0x5A]) + st.pack('>H', len(label) ^ 0xA569) + blob(label)]
        invoke(0x402362, this=text + 0x40)

        # Incoming 147 reaches a different game-stage consumer. Supply its
        # degree-3 common prefix and a subtype-3 byte; with an empty local
        # player table the prefix is consumed and the action byte is not.
        put(game_config_slot, host + 0x100)
        put(host + 0x118, 0)
        raw_bytes = bytes([0x35 ^ 0x5A]) + st.pack('>HH', 0x4210 ^ 0xA569, 0x8124 ^ 0xA569)
        u.mem_write(data, raw_bytes + bytes([7 ^ 0x5A]))
        u.mem_write(rx, st.pack('<9I', 0, 0, 64, data, 0, 0, 6, 0, 3))
        invoke(0x51F086, rx, this=host)
        assert get(rx + 28) == 5 and invoke(0x7228C0, this=rx) & 255 == 7

        # Remove the callback, retaining the registered creator for this test.
        assert invoke(0x4DD184, component + 12, 186, 0x542762, this=dispatcher) == 0 and not node_live
        feed(0, 1, expect_callback=False)
        assert get(component + 80) == 3 and get(0) == 0xFFFFFFFF
        invoke(0x54295A, this=component + 12)  # teardown, not a TX builder
    finally:
        for handle in hooks:
            u.hook_del(handle)
        for addr, value in saved.items():
            put(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x20000)
    print('native game item passed (20 typed RX186, 14 TX147 and 1 RX147 invocation; no game UI or network)')


verify_game_timebomb_dispatch()


def verify_tcp_handshake_transition():
    # Memory-only socket fixture: execute the actual Connect reader, the
    # handshake parser, Base RX and the outbound queue (not socket flush).
    mem = 0x10800000
    sock, facade, rx, tx, wire_in, wire_out, body_in, body_out, outputs, text = (
        mem + off for off in (0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800, 0x840)
    )

    recv_vtable, allocate_stub = mem + 0x900, mem + 0x980
    settings, flags, ext_text, ext_state = (mem + x for x in (0xA00, 0xD00, 0xE00, 0xF00))
    ext_globals = {0x8D1790: settings, 0x921760: flags, 0x8D19CC: ext_text, 0x8D2A28: ext_state}
    extension_events, ext_hooks, original_globals = [], [], {}
    threshold_enabled = False

    def invoke(addr, *args, this=0):
        return call(addr, *args, this=this, stack_top=mem + 0x1F000)[0]

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, val):
        u.mem_write(addr, st.pack('<I', val & 0xFFFFFFFF))

    def prefix(seed, counter, offset):
        return ((seed + 231) ^ (offset + counter)) & 0xFF

    def setup():
        u.mem_write(sock, bytes(0x84))
        for off, value in ((0, 0x818DBC), (28, 1), (68, 0x100), (84, wire_in),
                           (100, 0x100), (104, wire_out)):
            put(sock + off, value)
        put(facade + 40, sock)
        invoke(0x724EB0, 102, 192, 231, this=sock)
        invoke(0x724ED0, 40, 40, 3, 3, this=sock)
        u.mem_write(rx, st.pack('<9I', recv_vtable, 0, 0x100, body_in, 0, 0, 0, 0, 0))
        u.mem_write(outputs, b'\xCC' * 12)
        u.mem_write(text, st.pack('<6I', 0, 0, 0, 0, text, text + 16))

    def load_rx(frame):
        u.mem_write(wire_in, frame)
        put(sock + 112, len(frame))

    def base_rx_frame(opcode, encoded_fields, seed, counter):
        data = st.pack('>H', opcode ^ 0xA569) + encoded_fields
        return (bytes([prefix(seed, counter, 102), 0x7B])
                + st.pack('>I', len(data) ^ 0x96CA5395) + enc(data, counter)
                + bytes([crc(data, counter, 8, 7)]))

    def handshake(row, status, negotiated_seed, tail=b'\0'):
        raw_text = b'TW'
        body = st.pack('>BhhIH', E[256 * row], 0x1234, status, negotiated_seed, len(raw_text)) + raw_text + tail
        return bytes([prefix(row, 40, 102)]) + st.pack('>H', len(body)) + body

    def ext_callback(label, pop):
        sp = u.reg_read(UC_X86_REG_ESP)
        target = u.reg_read(UC_X86_REG_ECX)
        if label == 'cfg':
            assert get(sp + 4) == 4
            u.reg_write(UC_X86_REG_EAX, int(threshold_enabled))
        elif label == 'text':
            assert target == ext_text
            extension_events.append(('text', bytes(u.mem_read(sp + 4, 4))))
        else:
            assert target == ext_state
            extension_events.append(('asset-state', get(sp + 4)))
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    # Connect string reader uses a separate 64 KiB stack scratch.
    u.mem_map(mem, 0x20000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    put(recv_vtable + 16, allocate_stub)
    u.mem_write(allocate_stub, b'\xB8\x01\x00\x00\x00\xC2\x04\x00')
    try:
        # This only tests the prefix setter for all byte values. It never
        # passes a selector outside the 16 verified lookup rows to the parser.
        for byte in range(256):
            setup()
            load_rx(bytes([byte]))
            assert invoke(0x7251E0, rx, this=sock) == 2
            derived = ((byte ^ (102 + 40)) - 231) & 255
            assert (get(sock + 36), get(sock + 52), get(sock + 120), get(sock + 112)) == (derived, 40, 1, 1)
            assert prefix(derived, 40, 102) == byte

        for row, status in [(row, 34) for row in range(16)] + [(6, -1), (7, -2)]:
            setup()
            negotiated_seed = 0x123456A7 if row % 2 == 0 else 0xFEDCBAA7
            first = handshake(row, status, negotiated_seed)
            following = base_rx_frame(192, b'\x5A', negotiated_seed, 43)
            # Load a fragmented prefix, then the full stream. Decode exactly
            # one Connect frame, leaving later bytes for the degree 3 reader.
            load_rx(first[:1])
            assert invoke(0x7251E0, rx, this=sock) == 2 and get(sock + 36) == row
            load_rx(first + following)
            assert invoke(0x7251E0, rx, this=sock) == 0
            assert (get(sock + 36), get(sock + 52), get(sock + 56), get(sock + 112)) == (row, 43, 40, len(following))
            assert bytes(u.mem_read(wire_in, len(following))) == following
            result = invoke(0x66163D, rx, outputs, outputs + 2, text, outputs + 4, this=facade)
            assert st.unpack('<hhI', u.mem_read(outputs, 8)) == (0x1234, status, 0xCCCCCCCC)
            assert bytes(u.mem_read(text, 3)) == b'TW\0'
            if status < 0:
                assert result == status & 0xFFFFFFFF
                assert (get(sock + 32), get(sock + 36), get(rx + 28)) == (0, row, len(first) - 4)
                continue
            assert result == 1
            assert (get(sock + 32), get(sock + 36), get(sock + 52), get(sock + 56), get(rx + 28)) == (3, negotiated_seed, 43, 40, len(first) - 3)
            assert invoke(0x7250D0, rx, this=sock) == 0
            assert (get(sock + 52), get(sock + 56), get(sock + 112)) == (46, 40, 0)
            assert invoke(0x722920, this=rx) & 0xFFFF == 192
            assert invoke(0x7228C0, this=rx) & 0xFF == 0

            tx_data = st.pack('>H', 0 ^ 0xA569)
            u.mem_write(body_out, tx_data)
            u.mem_write(tx, st.pack('<8I', vt, 0, 0x100, body_out, 0, 0, len(tx_data), 2))
            for filler, counter in ((0x1B, 40), (0xD2, 43)):
                pos = get(sock + 116)
                u.mem_write(wire_out + pos, bytes([filler]) * 7)
                assert invoke(0x7252F0, tx, this=sock) == 0
                expected = (bytes([prefix(negotiated_seed, counter, 192), filler]) + st.pack('>H', 2 ^ 0xA569)
                            + enc(tx_data, counter) + bytes([crc(tx_data, counter, 8, 7)]))
                assert bytes(u.mem_read(wire_out + pos, 7)) == expected
                assert (get(sock + 56), get(sock + 116)) == (counter + 3, pos + 7)
        # Run parser gates independently; downstream asset/UI work is traced.
        original_globals = {addr: get(addr) for addr in ext_globals}
        for addr, val in ext_globals.items():
            put(addr, val)
        for addr, label, pop in ((0x6550AD, 'cfg', 0), (0x665749, 'text', 24), (0x4BBF5B, 'state', 4)):
            ext_hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_, label=label, pop=pop: ext_callback(label, pop),
                                        begin=addr, end=addr))
        for region, threshold_enabled, patch in ((8, False, 0), (8, True, 7), (4, False, 7), (4, True, 0)):
            setup()
            put(flags, region)
            for off in (372, 376, 380, 514):
                put(settings + off, 0xCCCCCCCC)
            extension = bytes((1, 9)) + st.pack('>H', 3) + b'Ext' + st.pack('>I', 0xA1B2C3D4)
            if region == 4:
                extension += bytes((0xA2, 0xB3, 0xC4))
            extension += bytes((patch,))
            if threshold_enabled:
                extension += st.pack('>H', 0xB105)
            extension_events.clear()
            first = handshake(3, 34, 0xBBCDEA78, extension)
            following = base_rx_frame(192, b'\x5A', 0xBBCDEA78, 43)
            load_rx(first + following)
            assert invoke(0x7251E0, rx, this=sock) == 0
            assert invoke(0x66163D, rx, outputs, outputs + 2, text, outputs + 4, this=facade) == 1
            assert get(rx + 28) == len(first) - 3
            assert get(outputs + 4) == (patch != 0)
            assert extension_events == [('text', b'Ext\0'), ('asset-state', 0xA1B2C3D4)]
            assert [get(settings + off) for off in (372, 376, 380)] == (
                [0xA2, 0xB3, 0xC4] if region == 4 else [0xCCCCCCCC] * 3)
            threshold_value = st.unpack('<H', u.mem_read(settings + 514, 2))[0]
            assert threshold_value == (0xB105 if threshold_enabled else 0xCCCC)
            assert (get(sock + 32), get(sock + 36)) == (3, 0xBBCDEA78)
            assert invoke(0x7250D0, rx, this=sock) == 0 and get(sock + 52) == 46
            assert invoke(0x722920, this=rx) & 0xFFFF == 192
    finally:
        for handle in ext_hooks:
            u.hook_del(handle)
        for addr, val in original_globals.items():
            put(addr, val)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x20000)
    print('native Connect extension passed (4 region/cfg cases; asset consumers stubbed)')
    print('native Connect transition passed (256 prefix-only values, 16 valid rows, 2 signed statuses, Base RX/TX)')


verify_tcp_handshake_transition()


def verify_bootstrap_sequence():
    # Exercise the native first-pass bootstrap state machine. Supply deframed
    # packets at the polling boundary; cache handlers are traced, not run.
    mem = 0x10800000
    dyn, strings, aux, servers, filters, facade, socket, settings, flags, tx, rx = (
        mem + i * 0x1000 for i in range(11)
    )
    globals_ = {
        0x8D2A28: dyn, 0x8D1928: strings, 0x8D89F4: aux, 0x8D5E64: servers,
        0x921774: filters, 0x8D2760: facade, 0x8D1ACC: settings, 0x921760: flags,
    }
    stamp_fields = ((dyn, 8), (strings, 88), (aux, 88), (servers, 108), (filters, 68), (servers, 112))
    stamps = (0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0xEDCBA987, 0x76543210, 0xAB90CD12)
    consumers = {
        192: (0x4BBE30, dyn), 2: (0x65814A, strings), 67: (0x657DDC, aux),
        1: (0x660D5A, servers), 51: (0x64F1EA, filters),
    }
    hooks, events = [], []
    polls = iter(())
    cfg37 = servers_updated = False
    send_result = 1

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def args(count):
        return st.unpack(f'<{count}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4 * count))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_EIP, get(sp))
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def allocate():
        obj = u.reg_read(UC_X86_REG_ECX)
        capacity, _ = args(2)
        assert 26 <= capacity <= 0x1000
        u.mem_write(obj + 4, st.pack('<4I', 0, capacity, tx, 0))
        ret(8, obj)

    def query_cfg():
        assert args(1) == (37,)
        ret(value=cfg37)  # cdecl

    def send():
        obj = u.reg_read(UC_X86_REG_ECX)
        opcode, size, degree = st.unpack('<3I', u.mem_read(obj + 20, 12))
        assert (opcode, degree, get(obj + 12)) == (0, 2, tx)
        assert 18 <= size <= 26
        events.append(('send', bytes(u.mem_read(tx, size))))
        ret(value=send_result)

    def poll():
        obj, timeout, interval = args(3)
        assert u.reg_read(UC_X86_REG_ECX) == facade
        assert (timeout, interval) == (10000, 100)
        opcode = next(polls)
        events.append(('poll', opcode, get(socket + 32)))
        if opcode is not None:
            # Stubbed server-list handler leaves a synthetic trailing byte.
            body = st.pack('>HB', opcode ^ 0xA569, 0xA7 ^ 0x5A)
            u.mem_write(rx, body)
            u.mem_write(obj + 12, st.pack('<6I', rx, 0, 0, len(body), 0, 3))
        ret(12, opcode is not None)

    def consume(opcode, target):
        obj, = args(1)
        assert u.reg_read(UC_X86_REG_ECX) == target
        assert (get(obj + 28), get(obj + 12), get(obj + 32)) == (2, rx, 3)
        events.append(('consumer', opcode))
        # Return 0 from the other consumers to check that it does not gate
        # bootstrap success; opcode 1's return separately gates its tail.
        ret(4, servers_updated if opcode == 1 else 0)

    def close():
        assert u.reg_read(UC_X86_REG_ECX) == facade
        events.append(('close',))
        ret()

    saved = {addr: get(addr) for addr in globals_}
    u.mem_map(mem, 0xB000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr, value in globals_.items():
            put(addr, value)
        for (obj, offset), stamp in zip(stamp_fields, stamps):
            put(obj + offset, stamp)
        put(facade + 40, socket)
        put(socket, 0x818DBC)
        hook(0x727340, allocate)
        for address in (0x720C90, 0x5FDB1C):  # fixture-owned memory
            hook(address, ret)
        hook(0x6550AD, query_cfg)
        hook(0x5FDCA3, send)
        hook(0x660FCB, poll)
        hook(0x6613C0, close)
        for opcode, (address, target) in consumers.items():
            hook(address, lambda op=opcode, dst=target: consume(op, dst))

        def run(sequence, valid_prefix, complete, region):
            nonlocal polls
            events.clear()
            polls = iter(sequence)
            put(flags, region)
            put(settings + 3348, 0xCCCCCCCC)
            # Deliberately not degree 3, so we can observe the real setter
            # even though production bootstrap follows a Connect handshake.
            put(socket + 32, 0)
            result = call(0x626F1D)[0]
            assert result == (2 if complete else 0)
            indices = [0, 1] + ([2] if cfg37 else []) + [3, 4] + ([5] if region & 4 else [])
            fields = [stamps[i] for i in indices]
            body = b'\xA5\x69' + b''.join(st.pack('>I', val ^ 0x96CA5395) for val in fields)
            expected = [('send', body)]
            before_list = 2 + int(cfg37)
            for i, op in enumerate(sequence):
                expected.append(('poll', op, 3 if i >= before_list else 0))
                if i < valid_prefix:
                    expected.append(('consumer', op))
            if not complete:
                expected.append(('close',))
            assert events == expected, (region, cfg37, sequence, events)
            assert next(polls, ...) is ...
            assert get(settings + 3348) == (
                0xA7 if region & 4 and servers_updated and 1 in sequence[:valid_prefix]
                else 0xCCCCCCCC
            )

        for cfg37 in (False, True):
            seq = [192, 2] + ([67] if cfg37 else []) + [1, 51]
            for region in (8, 4):
                for servers_updated in (False, True):
                    run(seq, len(seq), True, region)
            servers_updated = True
            for i in range(len(seq)):
                for wrong in (None, 51 if seq[i] != 51 else 192):
                    run(seq[:i] + [wrong], i, False, 4 if cfg37 else 8)
        # The bootstrap caller does not branch on the send helper result.
        cfg37, servers_updated, send_result = False, False, 0
        run([192, 2, 1, 51], 4, True, 8)
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, value in saved.items():
            put(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0xB000)
    print('native bootstrap sequence passed (8 complete, 18 missing/wrong opcode, 1 send-result boundary)')


verify_bootstrap_sequence()


def verify_login_reply_dispatch():
    """Exercise Login opcode 4's first pass, without a UI or a connection."""
    mem = 0x10800000
    stage, controls, control_stub, app, strings, flags, session, tx, rx = (
        mem + off for off in (0, 0x2000, 0x2400, 0x2500, 0x2600, 0x2700, 0x2800, 0x3000, 0x4000)
    )
    local, settings, cells = (mem + offset for offset in (0x5000, 0x6000, 0x7000))
    globals_ = {0x8D1AC0: app, 0x8D1928: strings, 0x921760: flags, 0x8D1814: session,
                0x8D1790: settings, 0x8D1810: local, 0x967B60: 0, 0x967B5C: 0}
    hooks, events = [], []
    confirmed = cfg5 = cfg32 = False

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    def ecx():
        return u.reg_read(UC_X86_REG_ECX)

    def args(n):
        sp = u.reg_read(UC_X86_REG_ESP)
        return st.unpack(f'<{n}I', u.mem_read(sp + 4, 4 * n))

    def ret(pop=0, val=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EAX, val)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        handle = u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr)
        hooks.append(handle)
        return handle

    def ui_string_ctor():
        # Opaque handle to the key text in PE .rdata. No translation is run.
        src, _ = args(2)
        put(ecx(), src)
        put(ecx() + 20, 0)
        ret(8, ecx())

    def lookup_key():
        src, = args(1)
        assert ecx() == strings
        key = bytes(u.mem_read(get(src), 64)).split(b'\0', 1)[0].decode('ascii')
        events.append(('key', key))
        ret(4, src)

    def init_output():
        put(ecx(), 0)
        put(ecx() + 20, ecx() + 16)
        ret(4, ecx())

    def format_until():
        _, _, first, second = args(4)
        events.append(('format', first, second))
        ret()

    def query_cfg():
        cfg_id, = args(1)
        assert cfg_id in (5, 32)
        ret(val=cfg5 if cfg_id == 5 else cfg32)

    def track_control():
        assert ecx() == stage + 6032 and args(1) == (1,)
        events.append('control')
        ret(4)

    def track_close():
        assert ecx() == app
        events.append('close')
        ret()

    def dialog():
        events.append('dialog')
        ret()

    def confirm():
        events.append('confirm')
        ret(val=confirmed)

    def allocate():
        capacity, _ = args(2)
        assert 2 <= capacity <= 0x1000
        u.mem_write(ecx() + 4, st.pack('<4I', 0, capacity, tx, 0))
        ret(8, ecx())

    def send():
        opcode, length, degree = st.unpack('<3I', u.mem_read(ecx() + 20, 12))
        assert get(ecx() + 12) == tx and length == 2
        events.append(('send', opcode, degree, bytes(u.mem_read(tx, length))))
        ret(val=1)

    def success_entry():
        pkt, = args(1)
        assert ecx() == stage and pkt == s1
        events.append('success-entry')
        ret(4)

    def fallback():
        assert ecx() == stage and args(1) == (s1,) and get(s1 + 28) == 0
        events.append('base-stage')
        ret(4)

    def run(body, ordinary_cursor, expected, waiting=True, opcode=4, stop_at=end):
        events.clear()
        put(stage + 6848, waiting)
        packet = st.pack('>H', opcode ^ 0xA569) + body + b'\xEE'
        u.mem_write(rx, packet)
        u.mem_write(s1, st.pack('<9I', vt, 0, 0x100, rx, 0, 0, len(packet), 0, 3))
        call(0x5D5D83, s1, this=stage, stop_at=stop_at)
        if stop_at == end:
            assert events == expected + [('cursor', ordinary_cursor), 'base-stage'], events
        else:
            assert events == expected and get(s1 + 28) == ordinary_cursor
            put(0, 0xFFFFFFFF)  # interrupted before native SEH exit

    saved = {addr: get(addr) for addr in globals_}
    u.mem_map(mem, 0x8000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr, value in globals_.items():
            put(addr, value)
        put(flags, 8)
        put(stage + 6032, controls)
        put(controls + 152, control_stub)
        hook(control_stub, track_control)
        hook(0x62F929, track_close)
        hook(0x6550AD, query_cfg)
        hook(0x402989, init_output)
        hook(0x40274F, ui_string_ctor)
        hook(0x657E73, lookup_key)
        hook(0x402362, lambda: ret())
        hook(0x4768E6, lambda: ret())
        hook(0x4A349D, format_until)
        hook(0x6F4FD0, lambda: ret())
        hook(0x47B181, dialog)
        hook(0x47CC46, confirm)
        hook(0x727340, allocate)
        hook(0x5FDCA3, send)
        hook(0x5FDB1C, lambda: ret())
        entry_hook = hook(0x5D346B, success_entry)
        for addr, label in ((0x62B601, 'opt-a'), (0x62B60C, 'opt-b')):
            def option(label=label):
                assert ecx() == session
                events.append((label, args(1)[0] & 255))
                ret(4)
            hook(addr, option)
        hook(0x5D5DF5, lambda: events.append(('cursor', get(s1 + 28))))
        hook(0x4E1393, fallback)

        def status_byte(n):
            return bytes([n ^ 0x5A])

        run(status_byte(1), 2, ['close'], waiting=False)
        run(status_byte(1), 2, [], opcode=23)  # not Login opcode 4
        run(status_byte(0), 3, ['success-entry'])
        cfg5 = True
        run(status_byte(0) + b'\xC1\x9C', 5, [('opt-a', 0x9B), ('opt-b', 0xC6), 'success-entry'])
        cfg5 = False
        run(status_byte(1), 3, ['control', ('key', 'ErrLoginNotRegistered'), 'dialog'])
        run(status_byte(3), 3, ['control', ('key', 'ErrLoginUnknown'), 'dialog'])
        for status in (6, 255):
            run(status_byte(status), 3, [])
        for confirmed in (False, True):
            choice = ['control', ('key', 'ErrLoginAlready'), 'confirm']
            if confirmed:
                choice += [('send', 10, 2, b'\xA5\x63'), ('key', 'ReqDisconn'), 'dialog']
            run(status_byte(2), 3, choice)

        for region, cfg32, scope in ((8, False, 0), (8, True, 0), (8, True, 3), (64, True, 3)):
            put(flags, region)
            for a, b in ((0, 0), (0x2345, 0x1567)):
                status4 = status_byte(4) + status_byte(0x31) + st.pack('>HH', a ^ 0xA569, b ^ 0xA569)
                if cfg32:
                    status4 += status_byte(scope)
                timed = bool(a or b)
                key = ('ErrLoginForbiddenNexonID' if scope and not (region == 64 and timed)
                       else 'ErrLoginConnectionForbidden')
                shown = ['control', ('key', key + ('Until' if timed else ''))]
                if timed:
                    shown.append(('format', b, a) if region == 64 else ('format', a, b))
                run(status4, 3 + len(status4) - 1, shown + ['dialog'])
        # Boundary of the status-0 branch: run the actual count gate, but
        # stop before processing records if it matches. No user data needed.
        u.hook_del(entry_hook)
        hooks.remove(entry_hook)
        hook(0x6B1F18, lambda: ret(val=0x37))  # deterministic protected-field storage
        put(flags, 8)
        put(local + 16, cells)
        hook(0x5D3575, u.emu_stop)
        for local_count, incoming_count, eligibility in (
            (1, 2, 0xA134), (2, 1, 0), (1, 1, 0), (2, 2, 0xB2C7),
        ):
            call(0x6623C5, local_count, this=local)
            u.mem_write(settings + 252, b'\xCC\xCC')
            packet = status_byte(0) + st.pack('>H', eligibility ^ 0xA569) + status_byte(incoming_count)
            if incoming_count != local_count:
                run(packet, 6, ['control', ('key', 'ErrLoginUnknown'), 'dialog'])
            else:
                run(packet, 6, [], stop_at=0x5D3575)
            assert st.unpack('<H', u.mem_read(settings + 252, 2))[0] == eligibility
            assert call(0x66249E, this=local)[0] == local_count

        # Check width and per-player separation directly in the A/B accessors.
        # This does not execute the player table parser or a reconnect sender.
        samples = ((0, 0xA1B2C300, 0x81234500), (1, 0xD4E5F601, 0x12345600))
        for player, a, b in samples:
            put(local + 388 + 12 * player + 8, cells + 16 * (player + 1))
            call(0x662276, player, a, this=local)
            call(0x6623E7, player, b, this=local)
        for player, a, b in samples:
            assert call(0x662268, player, this=local)[0] == a
            assert call(0x662547, player, this=local)[0] == b
        call(0x6623E7, 0, 0, this=local)
        assert call(0x662547, 0, this=local)[0] == 0
        assert call(0x662547, 1, this=local)[0] == 0x12345600
        # cfg(30) login fields use separate per-player stores. Test the
        # setter/getter pairs with nonzero high bytes and shared low bytes.
        optional_words = ((0x9123, 0xDA45), (0x3423, 0x6745))
        for player, (word_a, word_b) in enumerate(optional_words):
            put(local + 460 + 12 * player + 8, cells + 16 * (3 + 2 * player))
            put(local + 436 + 12 * player + 8, cells + 16 * (4 + 2 * player))
            call(0x4DC7EC, player, word_a, this=local)
            call(0x4DC7A6, player, word_b, this=local)
        for player, (word_a, word_b) in enumerate(optional_words):
            assert call(0x4E4610, player, this=local)[0] == word_a
            assert call(0x595208, player, this=local)[0] == word_b
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, val in saved.items():
            put(addr, val)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x8000)
    print('native Login opcode 4 passed (18 first-pass, 4 count-gate cases, A/B and cfg(30) stores)')


verify_login_reply_dispatch()


def verify_square_facade_switch():
    """Check native endpoint state switching; no socket is constructed here."""
    facade = S + 0x11000
    main_conn, square_conn = S + 0x11100, S + 0x11200  # pointer sentinels
    app_root, channel_root = 0x8D2760, 0x8D606C
    fixture_vtable, destructor = S + 0x11300, S + 0x11400
    hooks = []
    lookups, destroyed = [], []

    def get(offset, fmt='<I'):
        return st.unpack(fmt, u.mem_read(facade + offset, st.calcsize(fmt)))[0]

    def put(offset, value, fmt='<I'):
        u.mem_write(facade + offset, st.pack(fmt, value))

    def stub_channel_lookup(uc, *_):
        sp = uc.reg_read(UC_X86_REG_ESP)
        addr, route, endpoint = st.unpack('<3I', uc.mem_read(sp, 12))
        assert uc.reg_read(UC_X86_REG_ECX) == 0
        lookups.append((route & 0xFF, endpoint))
        uc.reg_write(UC_X86_REG_EAX, endpoint + 10)  # distinct synthetic index
        uc.reg_write(UC_X86_REG_ESP, sp + 12)
        uc.reg_write(UC_X86_REG_EIP, addr)

    def stub_destructor(uc, *_):
        sp = uc.reg_read(UC_X86_REG_ESP)
        addr, delete_flag = st.unpack('<2I', uc.mem_read(sp, 8))
        assert delete_flag == 1
        destroyed.append(uc.reg_read(UC_X86_REG_ECX))
        uc.reg_write(UC_X86_REG_ESP, sp + 8)
        uc.reg_write(UC_X86_REG_EIP, addr)

    saved = {addr: bytes(u.mem_read(addr, 4)) for addr in (app_root, channel_root)}
    previous = bytes(u.mem_read(facade, 0x500))
    try:
        u.mem_write(facade, bytes(0x100))
        u.mem_write(app_root, st.pack('<I', facade))
        u.mem_write(channel_root, bytes(4))
        hooks.append(u.hook_add(UC_HOOK_CODE, stub_channel_lookup, begin=0x65D050, end=0x65D050))
        u.mem_write(fixture_vtable, st.pack('<I', destructor))
        for conn in (main_conn, square_conn):
            u.mem_write(conn, st.pack('<I', fixture_vtable))
        hooks.append(u.hook_add(UC_HOOK_CODE, stub_destructor, begin=destructor, end=destructor))
        old = (2, 17, 0xC0000201, 3838)
        new = (4, 31, 0xC6336401, 5000)
        call(0x6611CB, *old, this=facade)
        put(40, main_conn)
        put(52, main_conn)
        call(0x661308, this=facade)
        assert (get(30, '<B'), get(32), get(36)) == (old[0], old[1], old[1] + 10)

        # Entering uses the second slot and preserves metadata for return.
        assert get(56) == 0
        call(0x66132A, this=facade)
        assert (get(40), get(48), get(52)) == (0, 1, main_conn)
        assert (get(60, '<B'), get(64), get(68), get(72, '<H')) == old
        call(0x6611CB, *new, this=facade)
        put(40, square_conn)
        put(56, square_conn)
        assert (get(12, '<B'), get(16), get(24), get(28, '<H')) == new

        # The same helper returns to the first slot and restores metadata.
        call(0x66132A, this=facade)
        assert (get(40), get(48), get(52), get(56)) == (main_conn, 0, main_conn, square_conn)
        assert (get(12, '<B'), get(16), get(24), get(28, '<H')) == old
        assert lookups == [old[:2], new[:2], old[:2]]

        # Return caller closes the secondary slot only.
        assert call(0x66121D, this=facade)[0] == 1
        assert destroyed == [square_conn]
        assert (get(40), get(48), get(52), get(56)) == (main_conn, 0, main_conn, 0)

        # The general close is distinct: its active-slot guard precedes
        # removal of both stored slots. Check both outcomes on our objects.
        put(56, square_conn)
        put(48, 1)
        put(40, 0)
        destroyed.clear()
        assert call(0x6613C0, this=facade)[0] == 0 and not destroyed
        assert (get(40), get(48), get(52), get(56)) == (0, 1, main_conn, square_conn)
        put(40, square_conn)
        assert call(0x6613C0, this=facade)[0] == 1
        assert destroyed == [main_conn, square_conn]
        assert (get(40), get(48), get(52), get(56)) == (0, 0, 0, 0)
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, data in saved.items():
            u.mem_write(addr, data)
        u.mem_write(facade, previous)
    print('native redirect metadata and Square facade switch passed (enter/return/close scope, no socket)')


verify_square_facade_switch()


def verify_poll_policy():
    # Execute both native polling loops. Replace only the receive boundary
    # and Sleep, to count iterations without I/O or a real clock.
    facade, conn, vtable = S + 0x11000, S + 0x11100, S + 0x11200
    connect_stub, base_stub, sleep_stub = (S + x for x in (0x11400, 0x11500, 0x11600))
    sleep_iat = 0x7F4294
    old = bytes(u.mem_read(facade, 0x700))
    old_sleep = bytes(u.mem_read(sleep_iat, 4))
    hooks, events = [], []
    attempt = 0
    close_on = ready_on = None

    def replace_return(pop, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + pop + 4)
        u.reg_write(UC_X86_REG_EIP, st.unpack('<I', u.mem_read(sp, 4))[0])

    def read(*_):
        nonlocal attempt
        assert u.reg_read(UC_X86_REG_ECX) == conn
        attempt += 1
        events.append(('pump', attempt))
        replace_return(0, 10 if attempt == close_on else 0)

    def parse(_uc, addr, *_):
        assert u.reg_read(UC_X86_REG_ECX) == conn
        sp = u.reg_read(UC_X86_REG_ESP)
        assert st.unpack('<I', u.mem_read(sp + 4, 4))[0] == s1
        events.append(('Connect' if addr == connect_stub else 'Base', attempt))
        replace_return(4, 0 if attempt == ready_on else 2)

    def sleep(*_):
        sp = u.reg_read(UC_X86_REG_ESP)
        events.append(('sleep', st.unpack('<I', u.mem_read(sp + 4, 4))[0]))
        replace_return(4)

    def put(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    try:
        put(facade + 40, conn)
        put(conn, vtable)
        put(vtable + 52, connect_stub)
        put(vtable + 56, base_stub)
        put(sleep_iat, sleep_stub)
        for addr, cb in ((0x5FB1E2, read), (sleep_stub, sleep), (connect_stub, parse), (base_stub, parse)):
            hooks.append(u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr))
        for addr, label in ((0x660F73, 'Connect'), (0x660FCB, 'Base')):
            for preset, interval, ready_on, close_on, count in (
                (10000, 100, None, None, 100), (10000, 100, 100, None, 100),
                (10000, 100, None, 2, 2), (250, 100, None, None, 2),
                (99, 100, None, None, 0), (10000, 0, None, None, 0),
            ):
                attempt = 0
                events.clear()
                assert call(addr, s1, preset, interval, this=facade)[0] == int(ready_on is not None)
                expected = []
                for i in range(1, count + 1):
                    expected.append(('pump', i))
                    if i != close_on:
                        expected.append((label, i))
                        if i != ready_on:
                            expected.append(('sleep', interval))
                assert events == expected
    finally:
        for h in hooks:
            u.hook_del(h)
        u.mem_write(sleep_iat, old_sleep)
        u.mem_write(facade, old)
    print('native Connect/Base polling policy passed (12 cases; no I/O or Sleep)')


verify_poll_policy()


def verify_login_season_tail():
    """Run the native cfg(8) consumer on ordinary synthetic season records."""
    mem = 0x10800000
    settings, season, rx = mem, mem + 520, mem + 0x1000
    heap, limit = mem + 0x2000, mem + 0x10000
    bump = heap
    live, hooks = set(), []

    def get(addr, fmt='<I'):
        return st.unpack(fmt, u.mem_read(addr, st.calcsize(fmt)))[0]

    def ret(value=0, pop=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def alloc(_uc, addr, *_):
        nonlocal bump
        arg = get(u.reg_read(UC_X86_REG_ESP) + 4)
        size = get(arg) if addr == 0x401589 else arg
        base = bump
        bump += (size + 15) & ~15
        assert 0 < size <= 0x1000 and bump < limit, (hex(addr), size)
        live.add(base)
        ret(base)

    def free(*_):
        addr = get(u.reg_read(UC_X86_REG_ESP) + 4)
        if addr:
            live.remove(addr)
        ret()

    def num(value, width, degree):
        masks = {1: 0x5A, 2: 0xA569, 4: 0x96CA5395}
        return (value ^ (masks[width] if degree else 0)).to_bytes(width, 'big')

    def string(value, degree):
        encoded = bytearray()
        if degree:
            off = 0
            for width in (4, 2, 1):
                while off + width <= len(value):
                    encoded += num(int.from_bytes(value[off:off + width], 'little'), width, degree)
                    off += width
        else:
            encoded.extend(value)
        return num(len(value), 2, degree) + encoded

    def read_string(text):
        start = text if get(text + 20) == text + 16 else get(text)
        length = get(text + 16) - start
        assert 0 <= length <= 64
        return bytes(u.mem_read(start, length)) if length else b''

    def encode_season(degree, count, rows):
        tail = bytearray(num(count, 4, degree))
        for ident, key, kind, label, attr in rows:
            tail.extend(num(ident, 4, degree) + num(key, 2, degree) + num(kind, 1, degree)
                        + string(label, degree) + num(attr, 1, degree))
        return tail

    def set_packet(body, cursor, degree):
        packet = body + b'\xEE'
        u.mem_write(rx, packet)
        u.mem_write(s1, st.pack('<9I', vt, 0, 0x1000, rx, 0, 0, len(packet), cursor, degree))

    def verify_groups(count, expected):
        assert get(season + 4) == count
        group_begin, group_end, group_limit = st.unpack('<3I', u.mem_read(season + 20, 12))
        assert group_end - group_begin == 16 * len(expected) and group_end <= group_limit
        observed = []
        for group in range(group_begin, group_end, 16):
            key, begin, end_, limit_ = st.unpack('<i3I', u.mem_read(group, 16))
            assert begin < end_ <= limit_ and (end_ - begin) % 36 == 0
            entries = []
            for record in range(begin, end_, 36):
                ident, wire_key, kind = st.unpack('<IHB', u.mem_read(record, 7))
                label = read_string(record + 8)
                entries.append((ident, wire_key, kind, label, get(record + 32, '<B')))
            observed.append((key, entries))
        assert observed == expected, observed

    def load(degree, count, rows, expected):
        prefix = b'\xDE\xAD\xBE'
        body = prefix + encode_season(degree, count, rows)
        set_packet(body, len(prefix), degree)
        call(0x6631A6, s1, this=settings)
        assert get(s1 + 28) == len(body)
        verify_groups(count, expected)

    def verify_post_count(row):
        # Continue from the eligibility word inside an already-deframed Login 4.
        # Keep the parser, account/state storage, cache getter and season parser
        # native; substitute unrelated UI, profile objects, clock and transport.
        stage, cache = mem + 0x10000, mem + 0x13000
        local, profile, app, session, flags, stores, tx, clock = (mem + 0x20000 + off for off in
            (0, 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000))
        global_values = {
            0x8D1790: settings, 0x8D1810: local, 0x8D1AD0: profile,
            0x8D1AC0: app, 0x8D1814: session, 0x921760: flags,
            0x8D275C: cache, 0x7F45CC: clock, 0x967B60: 0, 0x967B5C: 0,
        }
        before = {addr: get(addr) for addr in global_values}
        active_hooks, events = [], []
        cfg8 = cfg30 = False
        stamp, tick, send_ok = 0, 0, 0

        def put(addr, value):
            u.mem_write(addr, st.pack('<I', value))

        def ecx():
            return u.reg_read(UC_X86_REG_ECX)

        def args(count):
            return st.unpack(f'<{count}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4 * count))

        def hook(addr, fn):
            active_hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

        def stub(pop=0, value=0):
            ret(value, pop)

        def cfg():
            key, = args(1)
            assert key in (8, 30)
            stub(value=cfg8 if key == 8 else cfg30)

        def captured_text(label):
            player, ptr = args(2)
            events.append((label, player, read_string(ptr)))
            stub(8)

        def common_setter():
            if ecx() == settings + 356:
                events.append(('common', args(1)[0] & 255))
            stub(4)

        def allocate_packet():
            obj = ecx()
            capacity, _ = args(2)
            assert 6 <= capacity <= 0x100
            u.mem_write(obj + 4, st.pack('<4I', 0, capacity, tx, 0))
            stub(8, obj)

        def capture_tx():
            obj = ecx()
            assert (get(obj + 12), get(obj + 20), get(obj + 24), get(obj + 28)) == (tx, 9, 6, 2)
            assert get(session + 1416) == 0
            assert get(settings + 300) == 0
            assert bytes(u.mem_read(tx, 6)) == num(9, 2, 2) + num(stamp, 4, 2)
            events.append(('tx', get(s1 + 28)))
            stub(value=send_ok)

        def time_now():
            events.append(('tick', get(app + 97, '<B')))
            stub(value=tick)

        def before_season():
            assert ecx() == settings and args(1) == (s1,)
            assert get(settings + 296) == tick and get(settings + 300) == 1
            events.append(('season', get(s1 + 28)))  # observer, native parse follows

        try:
            for addr, value in global_values.items():
                put(addr, value)
            hook(clock, time_now)
            hook(0x6550AD, cfg)
            hook(0x6B1F18, lambda: stub(value=0x37))
            hook(0x66229B, lambda: captured_text('id'))
            hook(0x6622D2, lambda: captured_text('label'))
            hook(0x436822, common_setter)
            hook(0x727340, allocate_packet)
            hook(0x5FDCA3, capture_tx)
            hook(0x6631A6, before_season)
            for addr, pop in {
                0x66373B: 4, 0x67718C: 0, 0x676AC0: 8, 0x676ADA: 16,
                0x676B6D: 8, 0x676A78: 8, 0x5CD8AE: 8, 0x676A5F: 8,
                0x676A06: 8, 0x67778E: 8, 0x4C110E: 4, 0x64AFBE: 4,
                0x64AD6C: 0, 0x623F89: 8, 0x5D24D8: 8, 0x489435: 0, 0x5FDB1C: 0,
            }.items():
                hook(addr, lambda pop=pop: stub(pop))

            for index, (players, cfg8, cfg30, region, stamp, send_ok) in enumerate((
                (1, True, True, 8, 0xAB12CD34, 1), (2, True, True, 8, 0, 0),
                (2, False, False, 1, 0x62FE0137, 1),
            )):
                u.mem_write(local, bytes(0x400))
                u.mem_write(stores, bytes(0xC0))
                for i, offset in enumerate((16, 396, 408, 468, 480, 444, 456, 364, 376, 496, 508, 856)):
                    put(local + offset, stores + 16 * i)
                put(profile + 16, stores + 0xC0)
                put(0x967B60, 0)
                call(0x6623C5, players, this=local)
                put(flags, region)
                put(cache + 48140, stamp)
                put(settings + 296, 0)
                put(settings + 300, 0)
                put(settings + 684, 0xCCCCCCCC)
                put(session + 1416, 0xCCCCCCCC)
                u.mem_write(app + 97, bytes([2 if index == 2 else 0]))
                tick = 0x07531620 + index
                degree = 3
                entry = b'\xDE\xAD\xBE'  # bytes preceding the eligibility word
                body = bytearray(entry + num(0x9151, 2, degree) + num(players, 1, degree))
                expected_events = []
                for i in range(players):
                    ident, label = f'ID{i}'.encode(), f'Label{i}'.encode()
                    body.extend(b''.join(num(value, width, degree) for value, width in (
                        (i + 0x100, 4), (0x202, 4), (0x303, 2), (0x404, 2),
                        (0x505, 4), (0xAB010203 + i, 4),
                    )))
                    body.extend(string(ident, degree) + num(7, 1, degree) + string(label, degree))
                    body.extend(b''.join(num(value, width, degree) for value, width in (
                        (0x10101010, 4), (0x11, 1), (0x1212, 2), (0x13, 1),
                    )))
                    if cfg30:
                        body.extend(num(0x9010 + i, 2, degree) + num(0x9020 + i, 2, degree))
                    body.extend(b''.join(num(value, width, degree) for value, width in (
                        (0x80123450 if i == 0 else 0, 4), (0xD1, 1), (0xD2, 1),
                        (0xFE121234, 4), (0xD4, 1),
                    )))
                    expected_events.extend([('id', i, ident), ('label', i, label)])
                body.extend(b''.join(num(value, width, degree) for value, width in (
                    (0xE1, 1), (0xE2, 1), (0xE3, 1), (0xE4, 1), (0xE567, 2), (0xE6, 1),
                )))
                if region & 1:
                    body.extend(num(0xE7, 1, degree))
                tail_cursor = len(body)
                if cfg8:
                    body.extend(encode_season(3, 1, [row]))
                events.clear()
                set_packet(bytes(body), len(entry), degree)
                call(0x5D346B, s1, this=stage)
                expected_events.extend([('common', 0xE3), ('tx', tail_cursor), ('tick', 2 if index == 2 else 1)])
                if cfg8:
                    expected_events.append(('season', tail_cursor))
                # Disabled cfg(8) neither parses nor clears the existing table.
                verify_groups(1, [(0, [row])])
                assert events == expected_events, events
                assert get(s1 + 28) == len(body), (index, get(s1 + 28), len(body))
                assert (get(settings + 288), get(settings + 292), get(settings + 368, '<B'),
                        get(settings + 512, '<H'), get(settings + 680), get(settings + 684)) == (
                            0xE1, 0xE2, 0xE4, 0xE567, 0xE6, 0xE7 if region & 1 else 0xCCCCCCCC)
                assert (get(settings + 296), get(settings + 300)) == (tick, 1)
                assert call(0x438F32, this=local + 848)[0] == int(players == 1)
                for i in range(players):
                    assert call(0x662268, i, this=local)[0] == 0xAB010203 + i
                    assert call(0x662547, i, this=local)[0] == (0x80123450 if i == 0 else 0)
                    if cfg30:
                        assert call(0x4E4610, i, this=local)[0] == 0x9010 + i
                        assert call(0x595208, i, this=local)[0] == 0x9020 + i
        finally:
            for handle in active_hooks:
                u.hook_del(handle)
            for addr, value in before.items():
                put(addr, value)

    u.mem_map(mem, 0x28000)
    u.mem_map(0, 0x1000)
    u.mem_write(0, b'\xFF' * 4)
    try:
        for addr, cb in ((0x401589, alloc), (0x6AFCC0, alloc),
                         (0x4015A6, free), (0x6B6627, free)):
            hooks.append(u.hook_add(UC_HOOK_CODE, cb, begin=addr, end=addr))
        call(0x652958, this=season)
        rows = [(0x10203040, 0x8001, 1, b'A', 0xA1),
                (0xAABBCCDD, 0x8001, 2, b'long season label', 0xB2),
                (0x55667788, 0, 4, b'', 0xC3),
                (0xABCDEF12, 0x8001, 3, b'XYZ', 0xD4)]
        expected = [(-32767, rows[:2]), (0, rows[2:3]), (-32767, rows[3:])]
        load(3, len(rows), rows, expected)
        load(3, 0, [], [])  # clears previously parsed groups
        load(0, 1, rows[2:3], [(0, rows[2:3])])
        load(3, 0xFFFFFFFF, [], [])
        load(0, len(rows), rows, expected)
        load(0, 0x80000000, [], [])
        verify_post_count(rows[2])
        call(0x652AE3, this=season)
        assert not live, live
    finally:
        for h in hooks:
            u.hook_del(h)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x28000)
    print('native Login cfg(8) season tail passed (6 cases; native records, groups and replacement)')
    print('native Login 4 player/common/season sequencing passed (3 cases; TX 9 captured before season)')


verify_login_season_tail()


def verify_channel_cache_paths():
    """Channel-cache routing and ordinary lists without disk or sockets."""
    mem = 0x10800000
    cache, app, channels, facade, settings, rx, tx, stage = (
        mem + off for off in (0, 0x12000, 0x29000, 0x14000, 0x15000, 0x16000, 0x17000, 0x18000)
    )
    session, flags, select_stage, context = (mem + off for off in (0x13000, 0x13500, 0x55000, 0x5B000))
    heap, limit = mem + 0x19000, mem + 0x29000
    bump = heap
    live, hooks, events = set(), [], []
    stamp = 0x1256DD76
    filename = b'channel2_042.ssd\0'  # fixture name, not a scan of local files
    disk_blob = None
    cfg25 = cfg5 = False
    tx_result = 1
    globals_ = {
        0x8D1AC0: app, 0x8D275C: cache, 0x8D606C: channels, 0x8D2760: facade, 0x8D1790: settings,
        0x8D1814: session, 0x921760: flags, 0x8D1928: 0, 0x8D2A1C: context,
        0x967B60: 0, 0x967B5C: 0, 0x8D2768: 0, 0x8D89E8: 0, 0x8D89EC: 0, 0x8D29F8: 0, 0x8D8EB0: 0, 0x974118: mem + 0x5C000,
    }

    def get(addr, fmt='<I'):
        return st.unpack(fmt, u.mem_read(addr, st.calcsize(fmt)))[0]

    def put(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    def ecx():
        return u.reg_read(UC_X86_REG_ECX)

    def args(n):
        sp = u.reg_read(UC_X86_REG_ESP)
        return st.unpack(f'<{n}I', u.mem_read(sp + 4, 4 * n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_EIP, get(sp))
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def report(label, obj, pop):
        assert ecx() == obj
        if pop:
            assert args(1) == (s1,)
        events.append((label, get(s1 + 28)))
        ret(pop)

    def alloc_tx():
        capacity, _ = args(2)
        assert 6 <= capacity <= 0x100
        u.mem_write(ecx() + 4, st.pack('<4I', 0, capacity, tx, 0))
        ret(8, ecx())

    def capture_tx():
        opcode, count, degree = st.unpack('<3I', u.mem_read(ecx() + 20, 12))
        expected = st.pack('>H', opcode ^ 0xA569)
        if opcode == 5:
            assert degree == 2 and count in (7, 9) and get(ecx() + 12) == tx
            packet = bytes(u.mem_read(tx, count))
            assert packet[:3] == expected + bytes([10 ^ 0x5A])
            ordinal = int.from_bytes(packet[3:7], 'big') ^ 0x96CA5395
            extra = (int.from_bytes(packet[7:], 'big') ^ 0xA569) if count == 9 else None
            events.append(('TX5', ordinal, extra, get(select_stage + 21004), get(session + 1544)))
            ret(value=tx_result)
            return
        if opcode == 9:
            expected += st.pack('>I', stamp ^ 0x96CA5395)
        assert degree == 2 and get(ecx() + 12) == tx and count == len(expected)
        assert bytes(u.mem_read(tx, count)) == expected
        events.append(('TX', opcode, get(app + 97, '<B')))
        ret(value=1)

    def cfg():
        key, = args(1)
        assert key in (5, 17, 25)
        ret(value=cfg5 if key == 5 else key == 25 and cfg25)

    def set_packet(body, degree):
        packet = body + b'\xEE'
        u.mem_write(rx, packet)
        u.mem_write(s1, st.pack('<9I', vt, 0, 0x1000, rx, 0, 0, len(packet), 0, degree))

    def dispatch(op, body, app_state, want_pos, want_events, *, stack_top=S + 0x18000):
        u.mem_write(app + 97, bytes([app_state]))
        set_packet(st.pack('>H', op ^ 0xA569) + body, 3)
        events.clear()
        call(0x4E1393, s1, this=stage, stack_top=stack_top)
        assert (get(s1 + 28), events) == (want_pos, want_events), (op, app_state, events)

    def allocate(size):
        nonlocal bump
        base = bump
        bump += (size + 15) & ~15
        assert 0 < size <= 0x1000 and bump < limit
        live.add(base)
        return base

    def free():
        ptr, = args(1)
        if ptr:
            live.remove(ptr)
        ret()

    def realloc():
        ptr, size = args(2)
        assert ptr == 0
        ret(value=allocate(size))

    def check_filename(ptr):
        assert bytes(u.mem_read(ptr, len(filename))) == filename

    def read_disk():
        name, stream = args(2)
        check_filename(name)
        events.append('load')
        if disk_blob is None:
            ret()
            return
        ptr = allocate(len(disk_blob))
        u.mem_write(ptr, disk_blob)
        u.mem_write(stream + 8, st.pack('<3I', ptr, len(disk_blob), 0))
        ret(value=1)

    def save_disk():
        name, stream = args(2)
        check_filename(name)
        events.append(('save', bytes(u.mem_read(get(stream + 8), get(stream + 12)))))
        ret(value=1)

    def copy_ascii_name():
        dst, src, count = args(3)
        text = bytes(u.mem_read(src, 16)).split(b'\0', 1)[0]
        assert count == 32 and len(text) < 16 and text.isascii()
        u.mem_write(dst, text.ljust(count, b'\0'))
        ret(value=dst)

    def row(label, typ, sub):
        return (st.pack('<I', len(label)) + label
                + st.pack('<HBBHBBBBHHBB', 0x8912, 0x22, typ, 0xCA04, 0x41, sub,
                          0x61, 0x71, 0x8512, 0x9612, 0xB1, 0xC1))

    def check_rows(expected):
        assert get(cache + 8) == len(expected)
        fields = ((37900, 4, '<I'), (41996, 1, '<B'), (43020, 1, '<B'), (44044, 2, '<H'),
                  (46092, 1, '<B'), (47116, 1, '<B'), (48144, 4, '<I'), (52240, 4, '<I'),
                  (56336, 4, '<I'), (60432, 4, '<I'), (64528, 4, '<I'), (68624, 4, '<I'))
        for idx, (label, typ, sub) in enumerate(expected):
            want = (0x8912, 0x22, typ, 0xCA04, 0x41, sub, 0x61, 0x71, 0x8512, 0x9612, 0xB1, 0xC1)
            assert bytes(u.mem_read(cache + 12 + 33 * idx, 32)) == label.ljust(32, b'\0')
            assert tuple(get(cache + off + stride * idx, fmt) for off, stride, fmt in fields) == want

    saved = {addr: get(addr) for addr in globals_}
    u.mem_map(mem, 0x70000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr, value in globals_.items():
            put(addr, value)
        put(cache + 48140, stamp)
        u.mem_write(cache + 72728, filename)
        hook(0x6550AD, cfg)
        route_hook = len(hooks)
        hook(0x65D2A1, lambda: report('apply', channels, 4))
        hook(0x661200, lambda: report('remap', facade, 0))
        hook(0x6631B1, lambda: report('properties', settings, 4))
        hook(0x727340, alloc_tx)
        hook(0x5FDB1C, ret)
        hook(0x5FDCA3, capture_tx)
        good = st.pack('>I', stamp ^ 0x96CA5395)
        stale = st.pack('>I', (stamp ^ 0x10000) ^ 0x96CA5395)  # same low byte
        dispatch(79, good + b'\x5A', 0, 6, [('apply', 6), ('remap', 6)])
        dispatch(79, stale + b'\x5A', 0, 6, [])
        dispatch(79, good + b'\x5A', 1, 2, [])
        dispatch(10, b'\x5A', 1, 2, [('apply', 2), ('remap', 2)])
        dispatch(78, b'', 0, 2, [('properties', 2), ('TX', 9, 1), ('TX', 82, 1)])
        cfg25 = True
        dispatch(78, b'', 1, 2, [('properties', 2), ('TX', 82, 1), ('TX', 365, 1)])

        # Exercise RX 78's native CQuestConfigTable replacement separately
        # from the route-only probes above, including duplicate-key policy.
        u.hook_del(hooks.pop(route_hook + 2))
        quest_hook = len(hooks)
        hook(0x401589, lambda: ret(value=allocate(get(args(1)[0]))))
        hook(0x4015A6, free)
        quest_map = settings + 552 + 68
        call(0x64957F, 0, this=quest_map)

        def quest_body(records):
            return st.pack('>I', len(records) ^ 0x96CA5395) + b''.join(
                st.pack('>IH', key ^ 0x96CA5395, len(name) ^ 0xA569) + blob(name)
                for key, name in records
            )

        cfg25 = False
        for records, want, state78, tx78 in (
            (((7, b'Alpha'), (3, b'Beta'), (7, b'Other')), {3: b'Beta', 7: b'Alpha'}, 0,
             [('TX', 9, 1), ('TX', 82, 1)]),
            (((12, b'Next'),), {12: b'Next'}, 1, [('TX', 82, 1)]),
            ((), {}, 1, [('TX', 82, 1)]),
        ):
            body = quest_body(records)
            dispatch(78, body, state78, 2 + len(body), tx78, stack_top=mem + 0x6F000)
            assert get(quest_map + 16) == len(want)
            for key in (3, 7, 12):
                u.mem_write(rx, st.pack('<I', key))
                node = call(0x6494CA, rx, this=quest_map)[0]
                if key in want:
                    assert get(node + 16) == key
                    assert bytes(u.mem_read(node + 24, len(want[key]) + 1)) == want[key] + b'\0', (key, bytes(u.mem_read(node, 80)).hex())
                else:
                    assert node == quest_map
        assert not live, live

        # From native RX78 table to its public lookup and native Quest resource
        # name resolver. Probe resource metadata only; never load or run scripts.
        quest_base, lock_vt = settings + 552, mem + 0x5C100
        lock_enter, lock_exit = lock_vt + 0x40, lock_vt + 0x50
        u.mem_write(lock_enter, bytes.fromhex('c2 04 00'))
        u.mem_write(lock_exit, bytes.fromhex('c3'))
        put(lock_vt + 12, lock_enter)
        put(lock_vt + 16, lock_exit)
        put(quest_base + 4, lock_vt)
        call(0x402989, 0, this=quest_base + 92)
        route_hooks = len(hooks)
        path_trace, resources = [], set()

        def name_at(ptr):
            return bytes(u.mem_read(ptr, 32)).split(b'\0', 1)[0]

        def has_asset():
            assert ecx() == globals_[0x974118]
            path = name_at(args(1)[0])
            path_trace.append(('probe', path))
            ret(4, path in resources)

        def fail_open():
            path = name_at(args(1)[0])
            assert path in resources
            path_trace.append(('open', path))
            ret(4, 0)

        def missing_asset():
            path_trace.append(('missing',))
            ret()

        def no_script():
            raise AssertionError('resource fixture must not execute a script')

        for addr, fn in ((0x6FC6F0, has_asset), (0x6FC030, fail_open), (0x59FC92, missing_asset),
                         (0x744CF0, no_script)):
            hook(addr, fn)
        records = ((7, b'Demo.luc'), (3, b'Init.lua'))
        body = quest_body(records)
        dispatch(78, body, 1, 2 + len(body), [('TX', 82, 1)], stack_top=mem + 0x6F000)
        for key, label in records:
            value = call(0x6631BC, key, this=settings)[0]
            assert value != quest_base + 92 and name_at(value) == label
        value = call(0x6631BC, 11, this=settings)[0]
        assert value == quest_base + 92 and name_at(value) == b''

        bare, full = b'Quest/cDemo', b'Quest/cDemo.lua'
        for key, available, want in (
            (7, set(), [('probe', bare), ('probe', full), ('missing',)]),
            (7, {bare, full}, [('probe', bare), ('open', bare)]),
            (7, {full}, [('probe', bare), ('probe', full), ('open', full)]),
            (3, {b'Quest/cInit.lua'}, [('probe', b'Quest/cInit'), ('probe', b'Quest/cInit.lua'),
                                     ('open', b'Quest/cInit.lua')]),
        ):
            resources = available
            path_trace.clear()
            value = call(0x6631BC, key, this=settings)[0]
            assert call(0x59FD6B, 0, 0, this=value, stack_top=mem + 0x6F000)[0] == 0
            assert path_trace == want
        body = quest_body(())
        dispatch(78, body, 1, 2 + len(body), [('TX', 82, 1)], stack_top=mem + 0x6F000)
        assert call(0x6631BC, 7, this=settings)[0] == quest_base + 92
        assert get(quest_map + 16) == 0 and not live
        while len(hooks) > route_hooks:
            u.hook_del(hooks.pop())

        for _ in range(2):
            u.hook_del(hooks.pop(quest_hook))

        # Exercise cache input and normal record parsing independently of
        # CStage's application/remapping and of any actual file I/O.
        hook(0x6B6779, lambda: ret(value=allocate(args(1)[0])))
        hook(0x6B740A, realloc)
        hook(0x6B6627, free)
        hook(0x6BA942, copy_ascii_name)
        hook(0x724870, read_disk)
        hook(0x723DD0, save_disk)
        batch = st.pack('<H', 3) + row(b'Alpha', 10, 7) + row(b'Beta', 10, 10) + row(b'Gamma', 11, 8)
        block = b'\0' + batch  # raw SmartStream
        envelope = b'\x18' + st.pack('<I', len(block)) + block
        for updated in (1, 2):
            events.clear()
            set_packet(bytes([updated]) + envelope, 0)
            assert call(0x65CE39, s1, this=cache)[0] == 1
            assert events == [('save', batch)]
            assert get(s1 + 28) == 1 + len(envelope)
            check_rows([(b'Alpha', 18, 2), (b'Beta', 10, 10), (b'Gamma', 11, 8)])
            assert get(cache + 48140) == stamp
        events.clear()
        set_packet(b'\0', 0)
        assert call(0x65CE39, s1, this=cache)[0] == 1 and events == ['load']
        assert get(s1 + 28) == 1
        check_rows([(b'Alpha', 18, 2), (b'Beta', 10, 10), (b'Gamma', 11, 8)])
        events.clear()
        disk_blob = st.pack('<H', 1) + row(b'Disk', 8, 3)
        set_packet(b'\0', 0)
        assert call(0x65CE39, s1, this=cache)[0] == 1 and events == ['load']
        assert get(cache + 48140) == stamp and get(s1 + 28) == 1
        check_rows([(b'Disk', 8, 3)])
        # Run dispatcher, native cache parser/materializer, and selection remap
        # together. Only small, initialized slices of CChannelInfo are needed.
        for _ in range(2):
            u.hook_del(hooks.pop(route_hook))
        hook(0x6B1F18, lambda: ret(value=0x37))  # deterministic CRT rand
        hook(0x6AE9F5, lambda: ret(value=allocate(args(1)[0])))
        hook(0x6B1C93, free)
        scalar_offsets = tuple(0x6014 + bank * 0x3000 for bank in range(13))
        backing = mem + 0x54000
        for field in (channels + 8, *(channels + off + 12 * i
                                      for i in range(3) for off in scalar_offsets)):
            put(field + 8, backing)
            backing += 16
        for i in range(3):
            name = channels + 20 + 24 * i
            put(name + 16, name)
            put(name + 20, name + 16)

        def scalar(offset, i=0, reader=0x438F32):
            return call(reader, this=channels + offset + 12 * i)[0]

        def selection(kind, ordinal):
            u.mem_write(facade + 12, bytes([kind]))
            u.mem_write(facade + 16, st.pack('<H', ordinal))
            put(facade + 20, 0xCCCCCCCC)

        def wire_words(*words):
            return b''.join(st.pack('>H', word ^ 0xA569) for word in words)

        def refresh(op, wanted, source, data):
            put(0x967B60, 0)
            prefix = good if op == 79 else b''
            body = bytes([1 ^ 0x5A]) + st.pack('>I', len(envelope) ^ 0x96CA5395) + blob(envelope)
            if source == 'load':
                body = b'\x5A'
            dispatch(op, prefix + body, int(op == 10), 2 + len(prefix) + len(body),
                     [('save', batch)] if source == 'save' else ['load'])
            assert get(facade + 20) == wanted
            assert get(cache + 48140) == stamp
            assert scalar(8) == len(data)
            for i, (label, kind, sub) in enumerate(data):
                name = channels + 20 + i * 24
                assert bytes(u.mem_read(name, len(label) + 1)) == label + b'\0'
                assert scalar(0x6014, i) == 0xFFFFFFFF
                assert scalar(0x9014, i) == 0x8912
                assert scalar(0xF014, i, 0x43699F) & 255 == kind
                assert scalar(0x18014, i, 0x43699F) & 255 == sub
                assert call(0x65D027, i, this=channels)[0] & 255 == (10 if kind == 18 else kind)

        entries = [(b'Alpha', 18, 2), (b'Beta', 10, 10), (b'Gamma', 11, 8)]
        selection(10, 1)
        refresh(10, 1, 'save', entries)
        for i, ordinal in enumerate((0, 1, 0)):
            assert call(0x65D0AB, i, this=channels)[0] & 0xFFFF == ordinal

        # Opcode 12 updates only its own column, and only on equal counts.
        fields = (0x012C, 0x8001, 0xFFFF)
        dispatch(12, wire_words(2, *fields), 1, 4, [])
        assert [scalar(0x6014, i) for i in range(3)] == [0xFFFFFFFF] * 3
        dispatch(12, wire_words(3, *fields), 1, 10, [])
        assert tuple(scalar(0x6014, i) for i in range(3)) == (300, 0xFFFF8001, 0xFFFFFFFF)
        assert scalar(8) == 3 and get(facade + 20) == 1

        selection(10, 0)
        refresh(79, 0, 'save', entries)  # 18 projects to lookup kind 10; updates reset
        disk_blob = None
        selection(18, 0)
        refresh(10, 0xFFFFFFFF, 'load', entries)  # projection is not applied to the query
        disk_blob = st.pack('<H', 1) + row(b'Disk', 8, 3)
        selection(8, 0)
        refresh(10, 0, 'load', [(b'Disk', 8, 3)])
        disk_blob = st.pack('<H', 0)
        refresh(10, 0xFFFFFFFF, 'load', [])
        dispatch(12, wire_words(0, 0x012C), 1, 4, [])
        assert scalar(8) == 0 and get(facade + 20) == 0xFFFFFFFF
        # SelectServer overrides opcode 12 instead of using CStage's count gate.
        def select_rx(op, body, pos):
            set_packet(wire_words(op) + body, 3)
            events.clear()
            call(0x5DAE29, s1, this=select_stage)
            assert get(s1 + 28) == pos

        select_rx(12, wire_words(2, 300, 400), 2)  # empty local table
        assert scalar(8) == 0
        selection(10, 0)
        refresh(10, 0, 'save', entries)
        select_rx(12, wire_words(2, 0x8001, 0x012C), 8)  # different count is accepted here
        assert scalar(8) == 2
        assert tuple(scalar(0x6014, i) for i in range(3)) == (0xFFFF8001, 300, 0xFFFFFFFF)
        assert get(facade + 20) == 0  # not remapped
        select_rx(12, wire_words(3, 300, 400, 0xFFFF), 10)
        assert scalar(8) == 3
        assert tuple(scalar(0x6014, i) for i in range(3)) == (300, 400, 0xFFFFFFFF)

        # SelectServer click -> native row validation -> native TX 5 builder.
        hook(0x676ED8, lambda: ret(4, value=1))  # local manager query fixture
        hook(0x63E160, lambda: ret(4, value=0))  # downstream profile check fixture
        hook(0x6AED33, free)
        put(session + 560, backing)
        u.mem_write(settings + 516, st.pack('<H', 0xFEDC))
        pending = select_stage + 21004
        latch = session + 1544
        selection(11, 0)  # cases select a different row, not the return-to-current route
        for idx, state, gate, cfg5, opt, region, result, want_state, expected in (
            (1, 1, 1, False, 1, 8, 1, 1, None),  # already waiting
            (3, 0, 1, False, 1, 8, 1, 0, None),  # out of range
            (2, 0, 1, False, 1, 8, 1, 0, None),  # column is -1
            (0, 0, 0, False, 1, 8, 1, 1, None),  # builder gate after entering wait state
            (0, 0, 1, False, 1, 8, 1, 1, (0, None)),
            (1, 0, 1, True, 0, 64, 1, 1, (1, 0)),
            (1, 0, 2, True, 2, 8, 0, 1, (1, 0xFEDC)),
        ):
            put(0x967B60, 0)
            put(pending, state)
            put(session + 620, gate)
            put(flags, region)
            put(latch, 0xCCCCCCCC)
            call(0x438C73, opt, this=session + 552)
            tx_result = result
            events.clear()
            call(0x5D6BFE, idx, this=select_stage)
            assert get(pending) == want_state
            assert events == ([] if expected is None else [('TX5', *expected, 1, 0xCCCCCCCC)])
            assert get(latch) == (1 if expected is not None and not (region & 64) else 0xCCCCCCCC)
            assert not live, live

        # Native reply dispatcher: intercept only the UI/transport and handoff.
        def string_key(ptr):
            data = ptr if get(ptr + 20) == ptr + 16 else get(ptr)
            return bytes(u.mem_read(data, get(ptr + 16) - data)).decode('ascii')

        def lookup():
            obj, = args(1)
            assert ecx() == settings
            events.append(string_key(obj))
            ret(4, obj)

        def reconnect():
            assert ecx() == app and args(1) == (0,)
            assert get(pending) == 1
            events.append(('connect', get(facade + 12, '<B'), get(facade + 16), get(facade + 20),
                           get(facade + 24), get(facade + 28, '<H')))
            ret(4, connected)

        def prepare_wait():
            assert ecx() == select_stage + 21724 and args(1) == (select_stage,)
            assert get(pending) == 2
            events.append('prepare-wait')
            ret(4)

        def wait_ui():
            assert ecx() == select_stage + 21724 and args(3) == (0, 1, 1)
            events.append('wait-ui')
            ret(12, wait_result)

        def tx6_handoff():
            assert ecx() == facade and args(3) == (0xAABBCCDD, 0x12345678, context + 896)
            assert get(pending) == 1
            events.append('tx6-entry')
            ret(12)

        def mark(label):
            events.append(label)
            ret()

        def alloc_string():
            size_ptr, = args(1)
            ret(value=allocate(get(size_ptr)))

        put(0x8D1928, settings)  # stand-in dictionary object; native strings still decoded
        put(context + 888, 0xAABBCCDD)
        put(context + 892, 0x12345678)
        put(select_stage + 21724, context)
        put(context + 132, context + 0x400)
        hook(0x401589, alloc_string)
        hook(0x4015A6, free)
        hook(0x657E73, lookup)
        hook(0x6F4FD0, ret)
        hook(0x47B181, lambda: mark('dialog'))
        hook(0x5D6FA0, lambda: mark('out-of-state'))
        hook(0x62F929, lambda: mark('close'))
        hook(0x631F28, reconnect)
        hook(0x66189D, tx6_handoff)
        hook(0x5DAFF6, prepare_wait)
        hook(context + 0x400, wait_ui)
        hook(0x5D709C, lambda: mark('stage-tail'))

        def reply(state, body, pos, expected, after):
            put(pending, state)
            select_rx(7, body, pos)
            assert events == expected and get(pending) == after, (state, events, expected)
            assert not live, live

        def status(value):
            return bytes([value ^ 0x5A])

        reply(0, status(0), 2, ['ErrDisconnect', 'dialog', 'out-of-state'], 0)
        reply(2, status(0), 2, ['ErrDisconnect', 'dialog', 'out-of-state'], 2)
        for code, key in ((0, 'ErrCannotConnect'), (2, 'PremiumRecommend'), (4, 'ErrVersionMisMatch'),
                          (5, 'ErrServerNotActive'), (11, 'ErrCheckingServer'), (12, 'AdultOnlyCh'),
                          (13, 'NexClubRegNotice'), (15, 'TournamentAlreadyStarted'),
                          (16, '2PCannotEnterTournament'), (17, 'TournamentChannelChecking')):
            reply(1, status(code), 3, [key, 'dialog'], 0)
        key = b'FixtureKey'
        reply(1, status(14) + wire_words(len(key)) + blob(key), 5 + len(key), [key.decode(), 'dialog'], 0)

        def endpoint(code, ip, port):
            return (status(code) + status(10) + st.pack('>II', 0xCDEF0001 ^ 0x96CA5395, ip ^ 0x96CA5395)
                    + wire_words(port))

        for ip, port in ((0, 0x8123), (0xC0000201, 0)):
            reply(1, endpoint(1, ip, port), 14, ['ErrCannotConnect', 'dialog'], 0)
        connected = False
        handoff = ['close', ('connect', 10, 1, 1, 0xC0000201, 0x8123)]
        reply(1, endpoint(1, 0xC0000201, 0x8123), 14,
              handoff + ['ErrDisconnectByServer', 'dialog', 'stage-tail'], 1)
        connected = True
        for wait_result in (1, 2):
            reply(1, endpoint(3, 0xC0000201, 0x8123), 14,
                  handoff + ['tx6-entry', 'prepare-wait', 'wait-ui']
                  + (['stage-tail'] if wait_result == 2 else []), 2)
        assert not live, live
    finally:
        for handle in hooks:
            u.hook_del(handle)
        for addr, val in saved.items():
            put(addr, val)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x70000)
    print('native channel cache passed (6 dispatch, 4 cache-input cases; no disk/socket)')
    print('native RX 78 Quest passed (3 replacement cases, 4 resource probes, no script execution)')
    print('native channel materialization/remap passed (6 refresh, 3 CStage opcode 12 cases)')
    print('native SelectServer passed (3 opcode 12, 7 selection/TX 5, 18 reply cases; no UI/socket)')


verify_channel_cache_paths()


def verify_redirect_tx6():
    """Build all TX 6 payloads in the PE and intercept transport in memory."""
    mem = 0x10800000
    local, facade, app, session, context, records, tx, stage, peer, peer_vt, send_slot, wait_slot = (
        mem + off for off in (0, 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x11000,
                              0xD000, 0xD100, 0xD200, 0xD300)
    )
    globals_ = {0x8D1810: local, 0x8D1814: session, 0x8D2760: facade, 0x8D1AC0: app,
                0x8D606C: 0, 0x8D2A1C: context, 0x8D2758: context, 0x967B60: 0, 0x967B5C: 0}
    hooks, events, live = [], [], set()
    cfg50 = False
    send_result = 1
    bump = mem + 0xE000
    state = 0x102030AB
    players = ((b'Row-A', 0xAB011234, 0x81234567), (b'Fixture-long-name-B', 0xCDEF1234, 0))
    rows = ((b'Meta', 0x12345678), (b'Extended-metadata-label', 0xAABBCCDD))
    contexts = (0x77553311, 0x81224466)
    vector = context + 896

    def get(addr, fmt='<I'):
        return st.unpack(fmt, u.mem_read(addr, st.calcsize(fmt)))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def ecx():
        return u.reg_read(UC_X86_REG_ECX)

    def args(n):
        return st.unpack(f'<{n}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4 * n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_EIP, get(sp))
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def alloc_string():
        nonlocal bump
        size = get(args(1)[0])
        ptr = bump
        bump += (size + 15) & ~15
        assert 0 < size <= 0x100 and bump <= mem + 0x10000
        live.add(ptr)
        ret(value=ptr)

    def free_string():
        ptr = args(1)[0]
        live.remove(ptr)
        ret()

    def alloc_tx():
        size, _ = args(2)
        assert 6 <= size <= 0x200
        u.mem_write(ecx() + 4, st.pack('<4I', 0, 0x200, tx, 0))
        events.append('alloc')
        ret(8, ecx())

    def cfg():
        assert args(1) == (50,)
        events.append('cfg50')
        ret(value=cfg50)

    def capture(packet, label, pop):
        assert (get(packet + 12), get(packet + 20), get(packet + 28)) == (tx, 6, 2)
        events.append((label, get(facade + 8), bytes(u.mem_read(tx, get(packet + 24)))))
        ret(pop, send_result)

    def socket_slot():
        assert ecx() == peer
        capture(args(1)[0], 'active-slot', 4)

    def num(value, width):
        return (value ^ {1: 0x5A, 2: 0xA569, 4: 0x96CA5395}[width]).to_bytes(width, 'big')

    def text(value):
        return num(len(value), 2) + blob(value)

    def payload(n, form, trailing=None):
        packet = num(6, 2) + num(n, 1)
        for ident, a, bval in players[:n]:
            packet += text(ident) + num(a, 4)
            if form == 'extended':
                packet += num(bval, 4)
        if form == 'route':
            packet += num(trailing, 1)
        if form == 'extended':
            packet += num(state & 255, 1) + b''.join(num(x, 4) for x in contexts)
            if trailing is not None:
                packet += num(len(trailing), 1) + b''.join(text(key) + num(val, 4) for key, val in trailing)
        return packet

    def lobby_or_session_reconnect():
        assert ecx() == app and args(1)[0] == want_context
        assert (get(facade + 12, '<B'), get(facade + 16), get(facade + 24), get(facade + 28, '<H')) == (
            10, want_ordinal, 0xC0000201, 0x8123)
        events.append(('connect', want_context))
        put(facade + 40, peer)
        ret(4, 1)

    def close():
        assert ecx() == app
        events.append('close')
        ret()

    def select_wait_setup():
        assert ecx() == stage + 21724 and args(1) == (stage,)
        assert get(stage + 21004) == 2 and get(facade + 8) == 0
        events.append('wait-setup')
        ret(4)

    def select_wait():
        assert ecx() == stage + 21724 and args(3) == (0, 1, 1)
        events.append('wait-ui')
        ret(12, 1)

    saved = {addr: get(addr) for addr in globals_}
    u.mem_map(mem, 0x19000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr, value in globals_.items():
            put(addr, value)
        hook(0x6B1F18, lambda: ret(value=0x37))
        put(local + 16, mem + 0x400)
        for idx, (ident, a, bval) in enumerate(players):
            put(local + 396 + 12 * idx, mem + 0x410 + 16 * idx)
            call(0x662276, idx, a, this=local)
            call(0x6623E7, idx, bval, this=local)
            # Seed the ID object's protected byte cells, then let the native
            # 662288 / 642568 accessors reconstruct the C string.
            obj = local + 20 + 72 * idx
            cells = mem + 0x500 + 0x200 * idx
            data = mem + 0xA00 + 0x200 * idx
            put(obj, cells)
            put(obj + 4, len(ident))
            for j, byte in enumerate(ident):
                cell = data + 8 * j
                put(cells + 12 * j + 8, cell)
                stored = byte ^ 42
                check = 0xD328 | (((stored + 84) & 255) + 4)
                u.mem_write(cell, st.pack('<4BH', stored, 0, 0, 0, check))
        for idx, (key, value) in enumerate(rows):
            obj = records + 28 * idx
            cstr = records + 0x100 + 0x40 * idx
            u.mem_write(cstr, key + b'\0')
            put(obj, cstr)
            put(obj + 16, cstr + len(key))
            put(obj + 20, cstr + 0x40)
            put(obj + 24, value)
        put(vector, records)
        put(vector + 8, records + 56)
        put(context + 888, contexts[0])
        put(context + 892, contexts[1])
        put(peer, peer_vt)
        put(peer_vt + 80, send_slot)
        hook(send_slot, socket_slot)
        hook(0x727340, alloc_tx)
        hook(0x726FC0, ret)
        hook(0x401589, alloc_string)
        hook(0x4015A6, free_string)
        hook(0x6550AD, cfg)
        for addr, params in ((0x6617D9, ()), (0x6619F7, (0x1234,)), (0x66189D, (*contexts, 0))):
            put(facade + 40, 0)
            put(facade + 8, state)
            events.clear()
            call(addr, *params, this=facade)
            assert events == [] and get(facade + 8) == state

        for addr, n, form, cfg50, trailing, send_result in (
            (0x6617D9, 1, 'plain', False, None, 1),
            (0x6619F7, 2, 'route', False, 0x34, 1),
            (0x66189D, 2, 'extended', False, None, 0),
            (0x66189D, 1, 'extended', True, (), 1),
            (0x66189D, 2, 'extended', True, rows, 1),
        ):
            put(facade + 40, peer)
            put(facade + 8, state)
            call(0x6623C5, n, this=local)
            put(vector + 4, records + 28 * len(trailing or ()) if form == 'extended' else records)
            params = {'plain': (), 'route': (0x1234,), 'extended': (*contexts, vector if cfg50 else 0)}[form]
            events.clear()
            put(0x967B60, 0)  # keep fixture buffers out of periodic relocation
            call(addr, *params, this=facade)
            assert events == ['alloc'] + (['cfg50'] if form == 'extended' else []) + [
                ('active-slot', state, payload(n, form, trailing))], (form, cfg50, events)
            assert get(facade + 8) == (0 if form == 'extended' else state)
            assert not live, live

        # Positive redirect continuations, stopping at the actual TX boundary.
        hook(0x65D050, lambda: ret(8, 0xFFFFFFFF))  # lookup fixture only
        hook(0x62F929, close)
        hook(0x631F28, lobby_or_session_reconnect)
        hook(0x5FDCA3, lambda: capture(ecx(), 'game-send', 0))
        hook(0x5FDB1C, ret)
        hook(0x5DAFF6, select_wait_setup)
        hook(wait_slot, select_wait)
        put(stage + 21724, peer_vt)
        put(peer_vt + 132, wait_slot)
        put(stage + 21004, 1)
        put(session + 568, 0x1234)
        call(0x6623C5, 2, this=local)
        cfg50 = False
        ordinal = 0xCDEF0001
        body = num(1, 1) + num(10, 1) + num(ordinal, 4) + num(0xC0000201, 4) + num(0x8123, 2)
        for handler, initial, want_context, want_ordinal, form in (
            (0x4E75E8, [], 1, ordinal, 'plain'),
            (0x4D9281, ['close'], 0, ordinal, 'route'),
            (0x5DAE29, ['close'], 0, ordinal & 0xFFFF, 'extended'),
        ):
            put(facade + 40, 0)
            put(facade + 8, state)
            packet = (num(7, 2) if handler == 0x5DAE29 else b'') + body
            u.mem_write(p1, packet + b'\xEE')
            u.mem_write(s1, st.pack('<9I', vt, 0, 0x1000, p1, 0, 0, len(packet) + 1, 0, 3))
            events.clear()
            put(0x967B60, 0)
            call(handler, s1, this=stage)
            expect = initial + [('connect', want_context), 'alloc']
            if form == 'extended':
                expect.append('cfg50')
            expect.append(('game-send' if form == 'plain' else 'active-slot', state,
                           payload(2, form, 0x34 if form == 'route' else None)))
            if form == 'extended':
                expect += ['wait-setup', 'wait-ui']
            assert events == expect, (hex(handler), events, expect)
            assert get(s1 + 28) == len(packet)
            assert not live, live
        # Square switches slots before handoff. A positive reconnect result
        # sets the stage field, but still does not bypass the builder's guard.
        square_flag = stage + 0x7DF4
        main_peer = peer + 4
        hwnd_call = wait_slot + 0x100
        put(context + 8, peer_vt)
        put(peer_vt, hwnd_call)
        put(app + 0xB0, 0xDA)
        hook(hwnd_call, lambda: ret(value=0xBEEF))

        def square_connect():
            assert ecx() == facade and args(5) == (0xBEEF, 0x402, 0xC0000201, 0x8123, 0xDA)
            assert (get(facade + 40), get(facade + 48), get(facade + 52), get(square_flag)) == (0, 1, main_peer, 0)
            assert get(facade + 16) == ordinal
            events.append('square-connect')
            if attach:
                put(facade + 40, peer)
                put(facade + 56, peer)
            ret(20, result)

        hook(0x661E9D, square_connect)
        for result, attach in ((0, False), (1, False), (1, True)):
            put(facade + 40, main_peer)
            put(facade + 48, 0)
            put(facade + 52, main_peer)
            put(facade + 56, 0)
            put(facade + 8, state)
            put(facade + 16, 0x11112222)
            put(square_flag, 0xCCCCCCCC)
            put(0x967B60, 0)
            u.mem_write(p1, body)
            u.mem_write(s1, st.pack('<9I', vt, 0, 0x1000, p1, 0, 0, len(body), 0, 3))
            events.clear()
            call(0x4E789C, s1, this=stage)
            assert get(square_flag) == result and get(s1 + 28) == len(body)
            assert get(facade + 52) == main_peer and get(facade + 64) == 0x11112222
            expected = ['alloc', 'cfg50', ('active-slot', state, payload(2, 'extended'))] if attach else []
            assert events == ['square-connect', *expected], events
            assert get(facade + 8) == (0 if attach else state) and not live
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, value in saved.items():
            put(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x19000)
    print('native redirect TX 6 passed (8 builder, 6 redirect handoff cases; no socket/UI)')


verify_redirect_tx6()


def verify_select_server_wait():
    """Check the wait-state event, dialog deadline and failure-tail policy offline."""
    mem = 0x10800000
    stage, session, app, facade, channels, status_obj, local, clock, peer_vtable = (
        mem + off for off in (0, 0x6000, 0x7000, 0x8000, 0x9000, 0x16000, 0x17000, 0x18000, 0x18100)
    )
    dialog = stage + 21724
    state = stage + 21004
    channel_class = channels + 49172
    main_peer, square_peer, destroy = (mem + off for off in (0x18200, 0x18210, 0x18300))
    globals_ = {
        0x8D1814: session, 0x8D1AC0: app, 0x8D2760: facade, 0x8D606C: channels,
        0x8D189C: status_obj, 0x8D1810: local, 0x8D61AC: 0, 0x7F45CC: clock,
        0x967B60: 0, 0x967B5C: 0, 0x8D2768: 0, 0x8D89E8: 0,
        0x8D89EC: 0, 0x8D29F8: 0, 0x8D8EB0: 0,
    }
    hooks, events = [], []
    cfg = set()
    now = 0
    failed_dialog = 0
    marker = 0xCCCCCCCC

    def get(addr, fmt='<I'):
        return st.unpack(fmt, u.mem_read(addr, st.calcsize(fmt)))[0]

    def put(addr, value, fmt='<I'):
        u.mem_write(addr, st.pack(fmt, value))

    def ecx():
        return u.reg_read(UC_X86_REG_ECX)

    def args(n):
        return st.unpack(f'<{n}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, 4 * n))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def config():
        key, = args(1)
        assert key in (17, 23, 36, 52)
        ret(value=key in cfg)

    def rx13(waiting, region_cfg, type_code, a, b, expected, stage_id):
        nonlocal cfg
        cfg = region_cfg
        put(state, waiting)
        put(facade + 20, 0 if type_code is not None else 0xFFFFFFFF)
        if type_code is not None:
            call(0x436822, type_code, this=channel_class)
        put(app + 16, 10)
        put(status_obj + 188, marker)
        put(dialog + 136, 0)
        for off in (1400, 1404, 1408, 1412, 1516):
            put(session + off, marker)
        body = ([0xB9] if 17 in cfg else []) + ([0xE1] if 23 in cfg else []) + [a, b]
        packet = st.pack('>H', 13 ^ 0xA569) + bytes(x ^ 0x5A for x in body)
        u.mem_write(p1, packet + b'\xEE')
        u.mem_write(s1, st.pack('<9I', vt, 0, 0x1000, p1, 0, 0, len(packet) + 1, 0, 3))
        call(0x5DAE29, s1, this=stage)
        assert get(s1 + 28) == (len(packet) if waiting == 2 else 2)
        assert get(state) == waiting and get(dialog + 136) == 0
        assert get(status_obj + 188) == (21 if waiting == 2 else marker)
        assert get(app + 16) == stage_id
        if waiting == 2:
            assert call(0x438F32, this=app + 20)[0] == 10
        assert tuple(get(session + off) for off in (1400, 1404, 1408, 1412, 1516)) == expected

    def destroy_fixture():
        assert args(1) == (1,) and ecx() in (main_peer, square_peer)
        assert get(dialog + 136) == 1 and get(app + 16) == 10
        events.append('main-close' if ecx() == main_peer else 'square-close')
        ret(4)

    def init_failed_dialog():
        nonlocal failed_dialog
        assert args(1) == (stage,) and get(dialog + 136) == 1
        assert get(app + 16) == 10
        failed_dialog = ecx()
        events.append('failed-dialog-init')
        ret(4, failed_dialog)

    def show_failure():
        assert ecx() == failed_dialog and args(3) == (0, 1, 1)
        assert get(app + 16) == 10
        events.append('failed-dialog-run')
        ret(12, 2)

    def destroy_failed_dialog():
        assert ecx() == failed_dialog and get(app + 16) == 1
        events.append('failed-dialog-destroy')
        ret()

    def verify_modal_handoff():
        wnd_manager, effects, sock, fifo, loop_vtable, next_stage, next_vtable, tramp = (
            mem + off for off in (0x19000, 0x19300, 0x19600, 0x1A000, 0x1C000, 0x1D000, 0x1E000, 0x1F000)
        )
        default_modal_result = 1
        trailing_op = 103
        quit_flag = 0x9218E8
        original = {addr: get(addr) for addr in (
            0x9760B4, 0x8D2744, 0x8D20EC, 0x9219C8, quit_flag, 0x9218D8, 0x7F4464,
        )}
        hook_base = len(hooks)

        def trace(label, pop=0, value=0):
            events.append(label)
            ret(pop, value)

        def modal_poll():
            assert ecx() == app and get(dialog + 136) == 0
            assert get(wnd_manager + 68) == get(dialog + 116)
            events.append('drain')

        def rx_registry():
            packet, = args(1)
            assert get(packet + 28) == 0
            opcode = packet_opcode(packet)
            events.append(('rx', get(status_obj + 188), opcode))
            ret(4)

        def packet_ctor():
            u.mem_write(ecx(), st.pack('<9I', loop_vtable + 0x100, 0, 4096, fifo + 0x1000, 0, 0, 0, 0, 0))
            ret(value=ecx())

        def modal_teardown():
            assert ecx() == dialog and get(dialog + 136) == default_modal_result
            assert get(status_obj + 180) == stage and get(status_obj + 188) == 21
            assert get(app + 16) == intended_stage
            trace('modal-teardown')

        def old_leave():
            assert ecx() == stage and get(status_obj + 180) == stage
            assert get(status_obj + 188) == 21
            trace('old-stage-leave')

        def old_destroy():
            assert ecx() == stage and args(1) == (1,)
            assert get(status_obj + 188) == 21
            trace('old-stage-destroy', 4)

        def factory_error():
            assert get(status_obj + 180) == 0 and get(status_obj + 188) == intended_stage
            assert get(quit_flag) == 0  # set by the factory, not the dialog stub
            trace('factory-error-dialog', 16)

        def factory_alloc():
            size, = args(1)
            assert get(status_obj + 180) == 0 and get(status_obj + 188) == intended_stage
            events.append(('allocation', size))
            ret(value=next_stage)

        def factory_ctor(label):
            assert ecx() == next_stage
            put(next_stage, next_vtable)
            trace(label, value=next_stage)

        def activated():
            assert ecx() == next_stage and get(status_obj + 180) == next_stage
            assert get(status_obj + 188) == intended_stage
            put(quit_flag, 1)  # one outer-loop cycle only; no real application exit
            trace('new-stage-enter')

        def next_rx():
            packet, = args(1)
            assert ecx() == next_stage and get(packet + 28) == 0
            assert packet_opcode(packet) == trailing_op
            trace('next-stage-packet', 4)

        def packet_opcode(packet):
            return int.from_bytes(u.mem_read(get(packet + 12), 2), 'big') ^ 0xA569

        try:
            put(0x9760B4, app)
            put(0x8D2744, wnd_manager)
            put(0x8D20EC, effects)
            put(0x9219C8, effects + 0x100)
            put(0x7F4464, tramp + 8)
            put(app, loop_vtable)
            put(app + 8, status_obj)
            put(status_obj, 0x81B084)
            assert get(0x81B084 + 160) == 0x6341F4
            assert get(0x81AD40 + 12) == 0x62F371 and get(0x81AD40 + 20) == 0x631BCB
            assert get(wait_vtable + 132) == 0x732B0A
            put(loop_vtable + 12, 0x62F371)
            # Keep the RX packet vtable private: other fixtures reuse shared scratch.
            put(loop_vtable + 0x110, tramp + 0x50)
            hook(tramp + 0x50, lambda: ret(4, 1))
            put(loop_vtable + 16, tramp)
            # Skip unrelated work in the wrapper, but execute its native TCP drain.
            put(loop_vtable + 20, tramp + 0x40)
            u.mem_write(tramp + 0x40, b'\xE9' + st.pack('<i', 0x630E7D - (tramp + 0x45)))
            put(next_vtable + 160, tramp + 12)
            put(next_vtable + 184, tramp + 16)
            hook(tramp, lambda: trace('pump16'))
            hook(tramp + 0x40, modal_poll)
            hook(tramp + 8, factory_error)
            hook(tramp + 12, activated)
            hook(tramp + 16, next_rx)
            for addr, pop in ((0x7347C5, 4), (0x7343BD, 4), (0x7337BF, 4), (0x6FFCB0, 0), (0x700700, 12),
                              (0x634190, 4), (0x720C90, 0), (0x6F38A0, 0), (0x6F3930, 4),
                              (0x46CCEB, 0), (0x7366CD, 4)):
                hook(addr, lambda pop=pop: ret(pop))
            hook(0x62F5C1, ret)  # no auxiliary relay/UDP datagrams in the fixture
            hook(0x720C60, packet_ctor)
            hook(0x6341C2, rx_registry)  # observe, then allow the native window dispatcher to continue
            hook(get(wait_vtable + 72), modal_teardown)
            hook(get(select_vtable + 164), old_leave)
            hook(get(select_vtable), old_destroy)
            hook(0x7255F0, factory_alloc)
            hook(0x4EE46B, lambda: factory_ctor('lobby-ctor'))
            hook(0x5F0EBB, lambda: factory_ctor('square-ctor'))

            for type_code, intended_stage, cfg36 in ((80, 11, True), (120, 20, True), (121, 20, False)):
                cfg.clear()
                cfg.update(bundled_tw_cfg & {17, 23, 36, 52})
                if not cfg36:
                    cfg.remove(36)
                assert (36 in cfg) == cfg36
                put(state, 2)
                put(app + 16, 10)
                put(status_obj + 188, 10)
                put(status_obj + 180, stage)
                put(facade + 20, 0)
                put(facade + 52, sock if intended_stage == 11 else 0)
                put(facade + 56, sock if intended_stage == 20 else 0)
                put(dialog + 116, 0xFA10)
                put(dialog + 136, 0)
                put(dialog + 176, default_modal_result)  # CDialogWnd default result from its constructor
                put(wnd_manager + 68, 0xFA20)
                put(quit_flag, 0)
                put(0x967B60, 0)
                call(0x436822, type_code, this=channel_class)
                first = tcp_rx_fixture_frame(13, 0x77, 40, bytes((0xB9, 0xE1, 1, 0)))
                second = tcp_rx_fixture_frame(trailing_op, 0x68, 43)
                preload_tcp_rx_fixture(sock, fifo, first + second)
                put(session + 1412, marker)
                put(session + 1516, marker)
                events.clear()
                result = call(0x732B0A, 0, 1, 1, this=dialog)[0]
                assert result == default_modal_result and get(wnd_manager + 68) == 0xFA20
                assert events == ['pump16', 'drain', ('rx', 10, 13), 'modal-teardown'], events
                assert get(session + 1412) == 0xE1
                assert get(session + 1516) == (2 if type_code == 80 else marker)
                assert get(sock + 52) == 43 and get(sock + 112) == len(second)
                assert bytes(u.mem_read(fifo, len(second))) == second
                assert get(status_obj + 180) == stage and get(status_obj + 188) == 21
                assert get(app + 16) == intended_stage and get(quit_flag) == 0
                call(0x630E7D, this=app)
                assert events[-1] == 'modal-teardown' and get(sock + 112) == len(second)
                assert bytes(u.mem_read(fifo, len(second))) == second

                events.clear()
                call(0x62F387, this=app)
                expected = ['old-stage-leave', 'old-stage-destroy']
                assert get(status_obj + 188) == intended_stage and get(quit_flag) == 1
                if intended_stage == 11 or cfg36:
                    size, label = (0x7DF8, 'lobby-ctor') if intended_stage == 11 else (0x48B0, 'square-ctor')
                    assert events == expected + [('allocation', size), label, 'new-stage-enter']
                    assert get(status_obj + 180) == next_stage
                    assert call(0x62F371, this=app)[0] == 0
                    call(0x630E7D, this=app)
                    assert events[-2:] == [('rx', intended_stage, trailing_op), 'next-stage-packet']
                    assert get(sock + 112) == 0 and get(sock + 52) == 46
                else:
                    assert events == expected + ['factory-error-dialog']
                    assert get(status_obj + 180) == 0 and get(sock + 112) == len(second)
                    assert bytes(u.mem_read(fifo, len(second))) == second
        finally:
            for addr, val in original.items():
                put(addr, val)
            while len(hooks) > hook_base:
                u.hook_del(hooks.pop())

    saved = {addr: get(addr) for addr in globals_}
    u.mem_map(mem, 0x21000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        for addr, value in globals_.items():
            put(addr, value)
        select_vtable, wait_vtable = 0x8165B4, 0x816A14
        assert get(select_vtable + 184) == 0x5DAE29 and get(select_vtable + 192) == 0x5D736B
        assert get(wait_vtable + 52) == 0x5DAFAA and get(wait_vtable + 152) == 0x7329B9
        put(stage, select_vtable)
        put(dialog, wait_vtable)
        put(app + 28, mem + 0x18400)  # backing for saved previous stage
        put(channel_class + 8, mem + 0x18410)
        put(local + 16, mem + 0x18420)
        hook(0x6550AD, config)
        hook(0x6B1F18, lambda: ret(value=0x37))
        call(0x6623C5, 1, this=local)

        for waiting in (0, 1, 3):
            rx13(waiting, {17, 23, 52}, 80, 1, 1, (marker,) * 5, 10)
        rx13(2, set(), None, 1, 1, (marker,) * 5, 11)
        rx13(2, {17}, 120, 0, 1, (marker, marker, 1, marker, marker), 20)
        rx13(2, {23}, 121, 1, 0, (marker, marker, marker, 0xE1, marker), 20)
        rx13(2, {52}, 80, 1, 1, (marker, marker, marker, marker, 3), 11)
        rx13(2, {17, 23, 52}, 80, 1, 0, (marker, marker, 1, 0xE1, 2), 11)
        rx13(2, {17, 23, 52}, 80, 0, 9, (marker, marker, 1, 0xE1, 0), 11)
        rx13(2, {17, 23, 52}, 81, 1, 1, (marker, marker, 1, 0xE1, marker), 11)

        hook(clock, lambda: ret(value=now))
        for start, elapsed, threshold, expected in (
            (1234, 99, 100, 0), (1234, 100, 100, 0), (1234, 101, 100, 2),
            (0xFFFFFFF0, 31, 32, 0), (0xFFFFFFF0, 33, 32, 2),
            (1234, 0, 0, 0), (1234, 1, 0, 2), (1234, 32768, 0x8000, 0),
            (1234, 32769, 0x8000, 2),
        ):
            now = (start + elapsed) & 0xFFFFFFFF
            put(dialog + 988, start)
            put(dialog + 984, threshold, '<H')
            put(dialog + 136, 0)
            call(0x5DAFAA, this=dialog)
            assert get(dialog + 136) == expected
        for command in (0, 1, 2, 3):
            put(dialog + 136, 0)
            call(0x5DAF95, command, this=dialog)
            assert get(dialog + 136) == (2 if command == 2 else 0)

        verify_modal_handoff()

        put(peer_vtable, destroy)
        hook(destroy, destroy_fixture)
        hook(0x5D6887, init_failed_dialog)
        hook(0x732B0A, show_failure)
        hook(0x5D67BF, destroy_failed_dialog)
        for active in (main_peer, 0):
            put(main_peer, peer_vtable)
            put(square_peer, peer_vtable)
            put(facade + 40, active)
            put(facade + 48, 1)
            put(facade + 52, main_peer)
            put(facade + 56, square_peer)
            put(app + 16, 10)
            put(app + 84, marker)
            put(state, 2)
            put(dialog + 136, 2)
            events.clear()
            call(0x5D709C, this=stage)
            expected = ['main-close', 'square-close'] if active else []
            assert events == expected + ['failed-dialog-init', 'failed-dialog-run', 'failed-dialog-destroy']
            assert (get(facade + 40), get(facade + 48), get(facade + 52), get(facade + 56)) == (
                (0, 0, 0, 0) if active else (0, 1, main_peer, square_peer))
            assert (get(dialog + 136), get(app + 16), get(app + 84), get(state)) == (1, 1, 0, 2)
            assert call(0x438F32, this=app + 20)[0] == 10
    finally:
        for h in hooks:
            u.hook_del(h)
        for addr, value in saved.items():
            put(addr, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x21000)
    print('native SelectServer modal and stage factory passed (3 offline handoff cases; UI and stage objects stubbed)')
    print('native SelectServer wait passed (10 RX 13, 13 dialog events, 2 failure-tail cases; no UI/socket)')


verify_select_server_wait()


def verify_game_transition_169():
    """Subtype 2 native reads, component store, and TX 131 serialization."""
    mem = 0x10B00000
    game, table, component, session, glyph, tx_buffer, stubs = (
        mem + off for off in (0, 0x4000, 0x4800, 0x5000, 0x5800, 0x6000, 0x6800)
    )
    events, hooks = [], []

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, val):
        u.mem_write(addr, st.pack('<I', val))

    def args(n):
        return st.unpack(f'<{n}I', u.mem_read(u.reg_read(UC_X86_REG_ESP) + 4, n * 4))

    def ret(pop=0, value=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, value)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr))

    def old_state():
        assert args(1) == (1,)
        ret(4)

    def reset_mode():
        assert args(1) == (2,) and get(game + 10624) == 0
        ret(4)

    def slot_value():
        slot, = args(1)
        assert u.reg_read(UC_X86_REG_ECX) == session and slot == len(events)
        events.append(slot)
        ret(4, 0x100 + slot)

    def set_context():
        assert args(1) == (0xB123,)
        ret(4)

    def move_to_next():
        context, ptr = args(2)
        assert context == 0xB123 and get(s1 + 28) == 10
        assert list(st.unpack('<8I', u.mem_read(ptr, 32))) == list(range(0x100, 0x108))
        events.append('transition')
        ret(8)

    def lookup_component():
        assert args(1) == (14,)
        ret(4, component if has_component else 0)

    def alloc_tx():
        obj = u.reg_read(UC_X86_REG_ECX)
        capacity, _ = args(2)
        assert capacity <= 0x100
        u.mem_write(obj + 4, st.pack('<4I', 0, capacity, tx_buffer, 0))
        ret(8, obj)

    def tx_capture():
        obj = u.reg_read(UC_X86_REG_ECX)
        assert st.unpack('<3I', u.mem_read(obj + 20, 12)) == (131, 3, 2)
        assert bytes(u.mem_read(tx_buffer, 3)) == st.pack('>HB', 131 ^ 0xA569, 1 ^ 0x5A)
        events.append('TX131')
        ret(value=1)

    saved = get(0x8D1814)
    u.mem_map(mem, 0x7000)
    u.mem_map(0, 0x1000)
    put(0, 0xFFFFFFFF)
    try:
        put(0x8D1814, session)
        put(game, table)
        put(game + 10244, table + 0x200)
        put(table + 0x200 + 12, stubs)
        put(table + 380, stubs + 4)
        put(table + 376, stubs + 8)
        hook(stubs, old_state)
        hook(stubs + 4, ret)
        hook(stubs + 8, move_to_next)
        hook(0x62BFE0, slot_value)
        hook(0x51694A, reset_mode)
        hook(0x62B5F6, set_context)
        hook(0x7255F0, lambda: ret(value=glyph))
        hook(0x43ADCE, lambda: ret(value=glyph))
        hook(0x518C11, lookup_component)
        hook(0x727340, alloc_tx)
        hook(0x5FDCA3, tx_capture)
        for address, pop in ((0x517E12, 0), (0x518F6D, 4), (0x43D57A, 0), (0x50C3F2, 8), (0x5FDB1C, 0)):
            hook(address, lambda pop=pop: ret(pop))
        for has_component in (True, False):
            events.clear()
            put(component + 384, 0xCCCCCCCC)
            put(component + 388, 0xCCCCCCCC)
            put(game + 10624, 1)
            body = st.pack('>BIHHB', 2 ^ 0x5A, 0xABCD1234 ^ 0x96CA5395, 0xB123 ^ 0xA569,
                           0xC456 ^ 0xA569, 0xE7 ^ 0x5A)
            u.mem_write(p1, body + b'\xEE')
            u.mem_write(s1, st.pack('<9I', 0, 0, 4096, p1, 0, 0, len(body) + 1, 0, 3))
            call(0x520917, s1, this=game)
            assert get(game + 10476) == 0xABCD1234 and get(s1 + 28) == len(body)
            assert events == list(range(8)) + ['transition', 'TX131']
            assert (get(component + 384), get(component + 388)) == (
                (0xC456, 0xE7) if has_component else (0xCCCCCCCC, 0xCCCCCCCC))
    finally:
        for handle in hooks:
            u.hook_del(handle)
        put(0x8D1814, saved)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x7000)
    print('native Game RX 169 subtype 2 passed (component present/absent, TX 131 serializer)')


verify_game_transition_169()


def verify_prepare_opcode_dispatch():
    """Exercise every unsigned opcode at the raw stage layer, not the handlers."""
    from audit_packet_inventory import PRACTICE_VTABLE, PREPARE_VTABLE, prepare_routes

    prepare, practice = prepare_routes()
    mem, extent = 0x10D00000, 0x10000
    stage, packet, body, child, child_vt, child_handler, session, local = (
        mem + off for off in (0, 0xA000, 0xA100, 0xA200, 0xA220, 0xA260, 0xA400, 0xB000)
    )
    parent = 0x4D9538
    post = practice[103][2]
    targets = sorted({row[2] for table in (prepare, practice) for row in table.values()})
    events, hooks = [], []

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def ret(pop=0, eax=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, eax)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(addr, fn):
        handle = u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=addr, end=addr)
        hooks.append(handle)
        return handle

    def record(addr):
        assert u.reg_read(UC_X86_REG_ECX) == (child if addr == child_handler else stage)
        assert addr == post or get(u.reg_read(UC_X86_REG_ESP) + 4) == packet
        events.append((addr, get(packet + 28)))
        if addr != post:
            # Deliberately distinguish a handler which leaves a nonzero cursor
            # from the zero cursor required at the next dispatch layer.
            put(packet + 28, 3 if addr != child_handler else 2)
        ret(0 if addr == post else 4)

    def expected(op, use_practice, with_child):
        if use_practice and op in practice and practice[op][-1] == '終止':
            return [(practice[op][2], 2)]
        row = prepare.get(op)
        path = [(row[2], 2)] if row else []
        if not row or row[-1] == '續':
            path.append((parent, 0))
            if with_child:
                path.append((child_handler, 0))
        if use_practice and op in practice:
            path.append((practice[op][2], 2 if with_child else 3))
        return path

    def run(addr, op):
        events.clear()
        # Deframed degree-2 opcode followed by a sentinel.
        u.mem_write(body, st.pack('>HB', op ^ 0xA569, 0xE5 ^ 0x5A))
        put(packet + 28, 0)
        call(addr, packet, this=stage)

    saved = {va: get(va) for va in (0x8D1814, 0x8D189C)}
    u.mem_map(mem, extent)
    try:
        u.mem_write(packet + 12, st.pack('<6I', body, 0, 0, 3, 0, 2))
        put(child, child_vt)
        put(child_vt + 16, child_handler)
        u.mem_write(child_handler, b'\xCC')
        put(stage + 9930 * 4, child)
        stubs = {addr: hook(addr, lambda addr=addr: record(addr)) for addr in (*targets, parent, child_handler)}
        for table, is_practice in ((PREPARE_VTABLE, False), (PRACTICE_VTABLE, True)):
            addr = get(table + 184)
            assert addr == (0x4F79F4 if is_practice else 0x5053AF)
            put(stage, table)
            for op in range(0x10000):
                run(addr, op)
                assert events == expected(op, is_practice, True), (is_practice, op, events)
            put(stage + 9930 * 4, 0)
            for op in (7, 94, 103, 105, 108, 109, 110, 261, 365, 368, 0xFFFF):
                run(addr, op)
                assert events == expected(op, is_practice, False), (is_practice, op, events)
            put(stage + 9930 * 4, child)

        # These are real state-only handlers, not unsupported opcodes. Run
        # them without their dispatch-capture hooks and keep the tail unread.
        put(0x8D1814, session)
        put(0x8D189C, local)
        put(stage, PREPARE_VTABLE)
        for op in (365, 366, 367):
            handle = stubs[prepare[op][2]]
            u.hook_del(handle)
            hooks.remove(handle)
        channel_class = 0
        hook(0x62132B, lambda: ret(eax=channel_class))
        for op, channel_class, want_session, want_local in (
            (365, 80, 2, 0xDEADC0DE), (366, 80, 1, 0), (367, 80, 3, 1), (367, 81, 0, 1),
        ):
            put(session + 1516, 0xCCCCCCCC)
            put(local + 256, 0xDEADC0DE)
            run(0x5053AF, op)
            assert not events and get(packet + 28) == 2
            assert (get(session + 1516), get(local + 256)) == (want_session, want_local)
            assert call(0x7228C0, this=packet)[0] & 255 == 0xE5
    finally:
        for handle in hooks:
            u.hook_del(handle)
        for va, value in saved.items():
            put(va, value)
        u.mem_unmap(mem, extent)
    print('native Prepare/Practice dispatch passed (131072 opcode traces, 22 no-child probes, 4 terminal state cases)')


verify_prepare_opcode_dispatch()


def verify_session_chat_dispatch():
    """Cross-check the documented matrix against the unmodified dispatchers."""
    from audit_packet_inventory import session_chat_routes

    session_routes, chat_routes, virtual = session_chat_routes()
    session, chat, cstage = 0x4D9538, 0x4D27EA, 0x4E1393
    stage, packet, body, state, app = (0x10E00000 + x for x in (0, 0xA000, 0xD000, 0xB000, 0xC000))
    events, hooks = [], []

    def get(addr):
        return st.unpack('<I', u.mem_read(addr, 4))[0]

    def put(addr, value):
        u.mem_write(addr, st.pack('<I', value))

    def arg(i=0):
        return get(u.reg_read(UC_X86_REG_ESP) + 4 + 4 * i)

    def ret(pop=0, eax=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EAX, eax)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(va, fn):
        handle = u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=va, end=va)
        hooks.append(handle)
        return handle

    def mark(va):
        events.append((va, get(packet + 28)))

    def record(va, slot_eax=None, packet_arg=True, cursor=True, pop=4):
        if packet_arg:
            assert arg() == packet, hex(va)
        mark(va)
        if cursor:
            put(packet + 28, get(packet + 28) + 1)
        ret(pop, 0 if slot_eax is None else slot_eax)

    def resolve(target, table):
        return get(table + int(target[1:], 16)) if target.startswith('+') else int(target, 16)

    def run(entry, op, suffix=bytes.fromhex('5b96ca539400'), budget=1000000):
        events.clear()
        data = st.pack('>H', op ^ 0xA569) + suffix
        u.mem_write(body, data)
        u.mem_write(packet + 12, st.pack('<6I', body, 0, 0, len(data), 0, 2))
        call(entry, packet, this=stage, stack_top=S + 0x1F000, budget=budget)
        assert get(0) == 0xFFFFFFFF
        return events[:]

    def local(row, table, pos=2):
        site, target, _ = row
        return [(site, pos)] if target == '分支' else [(site, pos), (resolve(target, table), pos)]

    def check_setter(va):
        # 136 consumes its field before calling an actual setter, which has this=session.
        assert arg() == 0 and u.reg_read(UC_X86_REG_ECX) == state
        mark(va)

    saved = {va: get(va) for va in (0x8D1814, 0x8D1928, 0x8D1ACC, 0x8D1AD0, 0x8D89E8, 0x8D89EC)}
    flag_324, modal_result = 0, 0
    app_flags = {36: 0, 172: 0}
    u.mem_map(stage, 0xF000)
    u.mem_map(0, 0x1000)
    try:
        put(0, 0xFFFFFFFF)
        for va, value in zip(saved, (state, 0, app, state, 0, 0)):
            put(va, value)
        tables = list(virtual)
        for table, targets in virtual.items():
            for offset, target in zip((364, 372, 344), targets):
                if target is not None:
                    assert get(table + offset) == target
        targets = {resolve(target, table)
                   for routes, vtables in ((session_routes, tables[1:]), (chat_routes, tables))
                   for table in vtables for _, target, _ in routes.values() if target != '分支'}
        for va in {r[0] for row in (session_routes, chat_routes) for r in row.values()}:
            hook(va, lambda va=va: mark(va))
        # Follow the native Session 20 tail jump to the one shared Chat 20 callee.
        targets.remove(0x4D91B3)
        hook(0x4D91B3, lambda: mark(0x4D91B3))
        targets.remove(0x62A5B7)
        setter_hook = hook(0x62A5B7, lambda: check_setter(0x62A5B7))
        stubs = {va: hook(va, lambda va=va: record(va)) for va in targets}
        hook(chat, lambda: mark(chat))
        hook(cstage, lambda: record(cstage, cursor=False))
        hook(0x438F32, lambda: ret(eax=app_flags[u.reg_read(UC_X86_REG_ECX) - app]))
        hook(0x676ED8, lambda: ret(4, flag_324))
        hook(0x62C117, ret)
        hook(0x489817, ret)  # UI string formatting
        hook(0x6631C7, lambda: ret(4))
        hook(0x4C83F6, lambda: ret(4))
        hook(get(tables[0] + 280), lambda: ret(4))
        hook(0x6F4FD0, lambda: ret(12))
        hook(0x47B181, lambda: record(0x47B181, packet_arg=False, cursor=False, pop=28))
        pair_args = []

        def chat_pair():
            assert u.reg_read(UC_X86_REG_ECX) == state
            pair_args[:] = (arg(0), arg(1))
            record(0x676B8C, packet_arg=False, cursor=False, pop=8)

        hook(0x676B8C, chat_pair)
        for va in (0x4CDD43, 0x4CE82E):
            hook(va, lambda va=va: record(va))
        hook(0x478049, lambda: ret(4))
        hook(0x47774A, ret)
        hook(0x732B0A, lambda: ret(12, modal_result))
        hook(0x46F969, ret)
        hook(0x46F7E3, ret)
        list_stub = hook(0x46F88D, lambda: record(0x46F88D, packet_arg=False, cursor=False, pop=8))

        def expect_chat(op, table):
            result = [(chat, 0)]
            row = chat_routes.get(op)
            if row:
                result.extend(local(row, table))
                if op == 74:
                    result.append((0x4CDD43, 2))
                if op == 264:
                    result += [(0x676B8C, 4), *local(chat_routes[25], table, 4)]
                if op == 266:
                    result.append((0x46F88D, 7))  # fixture status and count both equal one
                    return result
                if row[2] == '返':
                    return result
            return result + [(cstage, 0)]

        put(stage, tables[0])
        for op in range(0x10000):
            assert run(chat, op) == expect_chat(op, tables[0]), (op, events)
        put(stage, 0x80A354)
        for op in range(0x10000):
            row = session_routes.get(op)
            want = local(row, 0x80A354, 3 if op == 136 else 2) if row else []
            if op == 20:
                want.append((0x4D1115, 2))
            if not row or row[2] == '續':
                want += expect_chat(op, 0x80A354)
            assert run(session, op, b'\x5a' if op == 136 else bytes.fromhex('5b96ca539400')) == want, (op, events)
        assert get(state + 1424) == 0
        for table in tables[1:]:
            put(stage, table)
            for op in (103, 104):
                assert run(session, op) == local(session_routes[op], table)
            assert run(session, 76) == expect_chat(76, table)
        for first, second in ((1, 0), (0, 1), (1, 1)):
            app_flags.update({36: first, 172: second})
            assert run(chat, 22) == [(chat, 0), (cstage, 0)]
        put(stage + 280, 1)
        assert run(chat, 74) == [(chat, 0), (0x4D2983, 2), (0x4CE82E, 2), (cstage, 0)]
        assert get(stage + 280) == 0
        for config in ((1, 0), (0, 1), (1, 1)):
            put(0x8D89E8, config[0])
            put(0x8D89EC, config[1])
            assert run(chat, 74) == [(chat, 0), (0x4D2983, 2), (cstage, 0)]
        flag_324, modal_result = 1, 2
        assert run(chat, 324) == [(chat, 0), (0x4D2BC8, 2)] and get(packet + 28) == 2
        for status, count, handler in ((0, 3, 0x47B181), (1, 0, 0x47B181), (1, -1, 0x47B181), (1, 1, 0x46F88D)):
            suffix = st.pack('>BI', status ^ 0x5A, (count & 0xFFFFFFFF) ^ 0x96CA5395)
            want = [(chat, 0), (0x4D2D13, 2), (handler, 7 if status else 3)]
            if handler == 0x47B181:
                want.append((cstage, 0))
            assert run(chat, 266, suffix) == want

        # Real shared notice decoder with a quiet type=0; follow the cursor
        # through the string and type byte, then verify the rewind into CStage.
        u.hook_del(stubs[0x4CB8F4])
        hooks.remove(stubs[0x4CB8F4])
        hook(0x4CB8F4, lambda: mark(0x4CB8F4))
        hook(0x4CB9EA, lambda: mark(0x4CB9EA))
        notice = b'\xA5\x68\x0B\x5A\xEE'  # "Q", type 0, unread sentinel
        assert run(chat, 25, notice) == [(chat, 0), *local(chat_routes[25], tables[0]),
                                         (0x4CB9EA, 6), (cstage, 0)]
        assert run(chat, 264, b'\x5B\x3E' + notice) == [
            (chat, 0), (0x4D2EC5, 2), (0x676B8C, 4), *local(chat_routes[25], tables[0], 4),
            (0x4CB9EA, 8), (cstage, 0)]
        assert pair_args == [1, 100]

        # Let the positive branch's real list parser run, including the native
        # string codec. Only the dialog, UI string assignments and scroll setup are modeled.
        u.hook_del(list_stub)
        hooks.remove(list_stub)
        list_fields = []
        dlg = 0

        def list_parser():
            nonlocal dlg
            assert arg(1) == packet
            dlg = u.reg_read(UC_X86_REG_ECX)
            mark(0x46F88D)

        def list_string():
            index = len(list_fields)
            assert u.reg_read(UC_X86_REG_ECX) == dlg + (1260 if index == 0 else 1284 + 24 * (index - 1))
            text = arg()
            data = text if get(text + 20) == text + 16 else get(text)
            list_fields.append((get(packet + 28), u.mem_read(data, 1)[0]))
            ret(4)

        hook(0x46F88D, list_parser)
        hook(0x437E70, list_string)
        hook(0x72D43D, lambda: ret(4))
        for count in (1, 1024, 1025):
            list_fields.clear()
            take = min(count, 1024)
            # Distinguish the leading query from the list, plus an unread tail.
            suffix = st.pack('>BI', 1 ^ 0x5A, count ^ 0x96CA5395) + b'\xa5\x68\x0b' + b'\xa5\x69' * count + b'\xEE'
            assert run(chat, 266, suffix, budget=25000000) == [(chat, 0), (0x4D2D13, 2), (0x46F88D, 7)]
            assert get(dlg + 1256) == take and get(packet + 28) == 10 + 2 * take
            assert list_fields == [(10, ord('Q'))] + [(12 + 2*i, 0) for i in range(take)]

        # Exercise the real 136 setter, and 135/190 readers through their setter boundaries.
        u.hook_del(setter_hook)
        hooks.remove(setter_hook)
        put(state + 1424, 0xAAAAAAAA)
        assert run(session, 136, b'\xc9\x00') == [(0x4D9584, 3)]
        assert get(state + 1424) == 0x93 and get(packet + 28) == 3
        for va in (0x4D921F, 0x4D9264):
            u.hook_del(stubs[va])
            hooks.remove(stubs[va])
        writes = []

        def slot_write(va):
            assert u.reg_read(UC_X86_REG_ECX) == state
            writes.append((va, arg(0), arg(1) & 0xFF, get(packet + 28)))
            ret(8)

        for va in (0x62B545, 0x62B58F, 0x62B617):
            hook(va, lambda va=va: slot_write(va))
        assert run(session, 135, bytes(x ^ 0x5A for x in range(17))) == [(0x4D958E, 2)]
        assert writes == [(va, i, 2*i + j, 3 + 2*i + j)
                          for i in range(8) for j, va in enumerate((0x62B545, 0x62B58F))]
        assert get(packet + 28) == 18
        writes.clear()
        assert run(session, 190, b'\x5d\x00') == [(0x4D956C, 2)]
        assert writes == [(0x62B617, 7, 1, 3)] and get(packet + 28) == 3
    finally:
        for h in hooks:
            u.hook_del(h)
        for va, value in saved.items():
            put(va, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(stage, 0xF000)
    print('native Session/Chat raw dispatch passed (2 x 65536 opcodes; vtables, guarded exits, RX 25/135/136/190/264/266)')


verify_session_chat_dispatch()


def verify_cstage_dispatch():
    """Run the real CStage comparisons/jump tables and option-dependent fanout."""
    from audit_packet_inventory import CSTAGE_BASE_VTABLE, CSTAGE_FANOUT, CSTAGE_PROFILES, cstage_routes

    routes = cstage_routes()
    base = 0x4E1393
    stage, packet, data, loop, session, sub, dispatchers, clock = (
        0x10F00000 + offset for offset in (0, 0xB000, 0xB100, 0xC000, 0xC400, 0xD000, 0xD100, 0xD500)
    )
    events, hooks, args_seen = [], [], []
    enabled = {17: 1, 25: 0}
    klass, now = 80, 1000
    registers = (0x8D1AC0, 0x8D1814, 0x8D8EB4, 0x8D1928, 0x7F45CC)

    def get(va):
        return st.unpack('<I', u.mem_read(va, 4))[0]

    def put(va, value):
        u.mem_write(va, st.pack('<I', value))

    def arg(i=0):
        return get(u.reg_read(UC_X86_REG_ESP) + 4 + 4*i)

    def ret(pop=0, eax=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, eax)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(va, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=va, end=va))

    def mark(va):
        events.append((va, get(packet + 28)))

    def dest_va(dest):
        return get(get(stage) + int(dest[1:], 16)) if dest.startswith('+') else int(dest, 16)

    def callee(va, pop=4, body_arg=True):
        if body_arg:
            assert arg() == packet, hex(va)
            put(packet + 28, get(packet + 28) + 1)
        else:
            args_seen.append((va, tuple(arg(i) for i in range(pop//4))))
        ret(pop)

    def fanout(va, obj):
        assert u.reg_read(UC_X86_REG_ECX) == obj and arg() == packet
        mark(va)
        # Every receiver must see zero even though the prior receiver left a nonzero cursor.
        put(packet + 28, 1 + (obj - dispatchers)//0x20)
        ret(4, eax=1)

    def set_fanout(mask):
        for i, (global_va, _, _) in enumerate(CSTAGE_FANOUT):
            put(global_va, (sub if i == 0 else dispatchers + 0x20*i) if mask & (1 << i) else 0)

    def expected_fanout(mask):
        return [(va, 0) for i, (_, _, va) in enumerate(CSTAGE_FANOUT)
                if mask & (1 << i) and (i != 4 or enabled[17])]

    def external_boundary():
        # Stop before the external service helper; never synthesize its response.
        assert arg(1) == 2 and bytes(u.mem_read(arg(), 2)) == b'AB'
        assert get(packet + 28) == 8
        u.emu_stop()

    def run(op, suffix=b'\x5b\x96\xca\x53\x94\xee\xee\xee\xee', entry=base):
        events.clear()
        args_seen.clear()
        code = st.pack('>H', op ^ 0xA569) + suffix
        u.mem_write(data, code)
        u.mem_write(packet + 12, st.pack('<6I', data, 0, 0, len(code), 0, 2))
        call(entry, packet, this=stage, stack_top=S + 0x1F000, stop_at=0x74C870 if op == 322 else end)
        if op == 322:
            put(0, 0xFFFFFFFF)  # The deliberate stop skipped the SEH epilogue.
        assert get(0) == 0xFFFFFFFF
        return events[:]

    def predicted(op, mask):
        row = routes.get(op)
        result = []
        if row:
            site, _, mode = row
            result.append((site, {18: 10, 260: 3, 263: 7, 322: 8}.get(op, 2)))
            result += {10: [(0x4E142A, 3)], 252: [(0x4E17E1, 3)], 254: [(0x4E17FC, 3)]}.get(op, [])
            if op == 326 and enabled[25]:
                result.append((0x4E19D9, 3))
            if mode == '返':
                return result
        return result + expected_fanout(mask)

    saved = {va: get(va) for va in (*registers, *(x[0] for x in CSTAGE_FANOUT))}
    u.mem_map(stage, 0xE000)
    u.mem_map(0, 0x1000)
    try:
        put(0, 0xFFFFFFFF)
        for va, value in zip(registers, (loop, session, sub, 0, clock)):
            put(va, value)
        put(sub + 8, dispatchers)
        u.mem_write(clock, b'\xCC')
        put(stage, CSTAGE_BASE_VTABLE)
        for site in {x[0] for x in routes.values()} - {0x4E1518}:
            hook(site, lambda site=site: mark(site))
        hook(0x4E1518, lambda: mark(0x4E1518) if u.reg_read(UC_X86_REG_EAX) == 53 else None)
        for site in (0x4E142A, 0x4E17E1, 0x4E17FC, 0x4E19D9):
            hook(site, lambda site=site: mark(site))
        hook(0x6550AD, lambda: ret(eax=enabled[arg()]))
        skip = {'返回', '74C870', '6550AD', '7236A0', '4DC058', '4DC046', '4DC06A'}
        numeric = {0x4D0AF1: 8, 0x51688D: 8, 0x4DAC30: 4, 0x4F9971: 4, 0x618615: 4, 0x630792: 4}
        targets = {dest_va(t) for _, t, _ in routes.values() if t not in skip}
        targets |= set(numeric) | {0x661200, 0x4DAC65, 0x4DAC66, 0x5CAF16}
        numeric.update({0x661200: 0, 0x4DAC65: 0, 0x4DAC66: 0, 0x5CAF16: 4, 0x4DBF28: 0})
        for va in targets:
            hook(va, lambda va=va: callee(va, numeric.get(va, 4), va not in numeric))
        for i, (_, _, target) in enumerate(CSTAGE_FANOUT):
            hook(target, lambda i=i, target=target: fanout(target, dispatchers + 0x20*i))
        gacha_stub = hooks[-1]
        hook(clock, lambda: ret(eax=now))
        hook(0x62132B, lambda: ret(eax=klass))
        hook(0x74C870, external_boundary)
        for va in (0x489817, 0x6F4FD0, 0x47B181):
            hook(va, ret)  # formatting, style lookup, and dialog are cdecl
        set_fanout(31)
        special = {18: st.pack('>II', 900 ^ 0x96CA5395, 0x12345678 ^ 0x96CA5395),
                   322: st.pack('>I', 2 ^ 0x96CA5395) + blob(b'AB') + b'\xEE',
                   362: b'\xA5\x68\x0B\xEE'}
        for op in range(0x10000):
            got = run(op, special[op]) if op in special else run(op)
            assert got == predicted(op, 31), (op, got)
            if op in (53, 317, 381):
                assert get(packet + 28) == 2
        # Probe all combinations of the five receiver pointers and cfg(17).
        for cfg in (0, 1):
            enabled[17] = cfg
            for mask in range(32):
                set_fanout(mask)
                for op in (0xFFFF, 53, 10, 306):
                    assert run(op) == predicted(op, mask), (cfg, mask, op, events)
                if not expected_fanout(mask):
                    assert run(0xFFFF) == [] and get(packet + 28) == 2
        put(0x8D8EB4, 0)
        assert run(306) == expected_fanout(31)
        for va in CSTAGE_PROFILES:
            put(stage, va)
            assert run(260, b'\xF1\xEE') == [(0x4E1816, 3)]
            assert args_seen == [(get(va + 0x144), (0xAB,))] and get(packet + 28) == 3
            assert run(18, special[18]) == predicted(18, 31)
            assert args_seen == [(get(va + 0xC4), (0x12345678, 900))]
        # Verify the real timing accumulator and local writes, not only their call boundaries.
        put(stage, CSTAGE_BASE_VTABLE)
        u.mem_write(loop + 32, bytes(36))
        for i, (delta, average) in enumerate(((50, 50), (100, 75), (150, 100), (200, 150))):
            now = 2000 + delta
            assert run(18, st.pack('>II', 2000 ^ 0x96CA5395, 0x12345678 ^ 0x96CA5395)) == predicted(18, 31)
            assert (get(loop + 44), get(loop + 52), get(loop + 60)) == (i+1, average, now)
        assert run(263) == predicted(263, 31) and (get(loop + 156), get(packet + 28)) == (1, 7)
        assert args_seen == [(0x618615, (1,))]
        for op, klass, value in ((365, 80, 2), (366, 80, 1), (367, 80, 3), (367, 81, 0)):
            put(session + 1516, 0xCCCCCCCC)
            assert run(op) == predicted(op, 31)
            assert get(session + 1516) == value and get(packet + 28) == 2
        for cfg in (0, 1):
            enabled[25] = cfg
            assert run(326, b'\x58\xEE') == predicted(326, 31)
            assert args_seen == ([(0x5CAF16, (2,))] if cfg else []) and get(packet + 28) == 2 + cfg
        assert run(362, special[362]) == predicted(362, 31) and get(packet + 28) == 5
        # Live Chat -> CStage chain: 53 returns in CStage, 30 has both a Chat handler and the CStage fanout.
        put(stage, 0x807AD4)
        hook(0x4CBCAD, lambda: (mark(0x4CBCAD), callee(0x4CBCAD)))
        assert run(53, entry=0x4D27EA) == [(0x4E1518, 2)]
        assert run(30, entry=0x4D27EA) == [(0x4CBCAD, 2)] + expected_fanout(31)
        # Fifth receiver is itself a real raw dispatcher. A CStage miss can
        # still select a concrete handler here; the other four are modeled.
        u.hook_del(gacha_stub)
        hooks.remove(gacha_stub)
        hook(0x646DB8, lambda: mark(0x646DB8))
        gacha = {200: 0x642AAA, 257: 0x6469F7, 258: 0x646C3A, 259: 0x64436D}
        for va in gacha.values():
            hook(va, lambda va=va: (mark(va), callee(va)))
        for op in (*gacha, 199, 0xFFFF):
            want = expected_fanout(31) + ([(gacha[op], 2)] if op in gacha else [])
            assert run(op) == want
        enabled[17] = 0
        assert run(200) == expected_fanout(31)
        enabled[17] = 1
        set_fanout(15)
        assert run(200) == expected_fanout(15)
    finally:
        for handle in hooks:
            u.hook_del(handle)
        for va, value in saved.items():
            put(va, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(stage, 0xE000)
    print('native CStage raw dispatch passed (65536 opcodes; 256 fanout gate cases; 5 vtables; clock/state writes; 8 fifth-receiver probes)')


verify_cstage_dispatch()


def verify_game_raw_dispatch():
    """Replay the Game comparison chains and real sync selector, without a live Game."""
    from audit_packet_inventory import GAME_RAW_VIRTUAL, GAME_RAW_VTABLE, game_raw_routes

    game, packet, data, manager, state, app, node, obj, table, stubs = (
        0x11000000 + x for x in (0, 0xB000, 0xB100, 0xC000, 0xD000, 0xE000, 0xE200, 0xE400, 0xE600, 0xE800)
    )
    head = game + 0x3B58
    routes, sync = game_raw_routes()
    events, args_seen, hooks = [], [], []
    gate, mode = 0, 0
    read_117_end = []

    def get(va):
        return st.unpack('<I', u.mem_read(va, 4))[0]

    def put(va, value):
        u.mem_write(va, st.pack('<I', value))

    def arg(i=0):
        return get(u.reg_read(UC_X86_REG_ESP) + 4 + 4*i)

    def ret(pop=0, eax=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, eax)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(va, fn):
        handle = u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=va, end=va)
        hooks.append(handle)
        return handle

    def mark(va):
        events.append((va, get(packet + 28)))

    def packet_stub(va, owner=game):
        assert arg() == packet and u.reg_read(UC_X86_REG_ECX) == owner, hex(va)
        mark(va)
        put(packet + 28, get(packet + 28) + 1)
        ret(4, 1)

    def sync_stub(va, n):
        assert u.reg_read(UC_X86_REG_ECX) == manager
        mark(va)
        values = tuple(arg(i) for i in range(n))
        if n == 4:
            values = (*values[:3], bytes(u.mem_read(values[3], 24)))
        args_seen.append((va, values))
        ret(4*n)

    def expected(op, objects=(stubs, stubs + 4)):
        want = []
        if op in routes:
            site, target, policy = routes[op]
            if op == 156:
                want = [(site, 2), (0x518501 if mode else 0x51F7AE, 2)]
            elif op == 16:
                want = [(site, 2)]
            elif op != 22 or not gate:
                va = get(GAME_RAW_VTABLE + int(target[1:], 16)) if target.startswith('+') else int(target, 16)
                pos = 3 if op == 127 else 2
                want = [(site, pos), (va, pos)]
            if policy == '返':
                return want
        want.append((0x5FD97C, 0))
        if op == 178:
            want.append((0x5FDA1A, 31))
        if op in sync:
            site, va = sync[op]
            if op != 178 or (get(manager + 72) + get(manager + 120)) < 50:
                pos = {178: 31, 179: 5, 180: 8}[op]
                want += [(site, pos), (va, pos)]
        return want + [(va, 0) for va in (*objects, 0x4D9538)]

    def run(op, suffix=None):
        events.clear()
        args_seen.clear()
        if suffix is None:
            suffix = bytes([0x5A]) * 40
        raw_packet = st.pack('>H', op ^ 0xA569) + suffix
        u.mem_write(data, raw_packet)
        u.mem_write(packet + 12, st.pack('<6I', data, 0, 0, len(raw_packet), 0, 2))
        call(0x524A9A, packet, this=game)
        assert get(0) == 0xFFFFFFFF
        return events[:]

    def note_ret(va):
        mark(va)
        ret()

    def read_app_flag():
        assert u.reg_read(UC_X86_REG_ECX) == app + 36
        ret(eax=gate)

    saved = {va: get(va) for va in (0x9195CC, 0x8D8EA8, 0x8D1ACC, 0x7F45CC)}
    u.mem_map(game, 0xF000)
    u.mem_map(0, 0x1000)
    try:
        put(0, 0xFFFFFFFF)
        for va, value in zip(saved, (manager, state, app, stubs + 8)):
            put(va, value)
        put(game, GAME_RAW_VTABLE)
        assert get(GAME_RAW_VTABLE + 184) == 0x524A9A
        for offset, dest in GAME_RAW_VIRTUAL.items():
            assert get(GAME_RAW_VTABLE + offset) == dest
        put(manager + 72, 24)
        put(manager + 120, 26)
        put(head, node)
        for i, child in enumerate((obj, 0, obj + 0x20)):
            entry = node + 0x20*i
            put(entry, entry + 0x20 if i < 2 else head)
            put(entry + 8, child)
        for i in range(2):
            put(obj + i*0x20, table + i*0x40)
            put(table + i*0x40 + 36, stubs + 4*i)
            hook(stubs + 4*i, lambda i=i: packet_stub(stubs + 4*i, obj + 0x20*i))
        u.mem_write(stubs, b'\xCC' * 12)
        hook(stubs + 8, lambda: ret(eax=0x12345678))
        hook(0x438F32, read_app_flag)
        hook(0x6214E5, lambda: ret(eax=mode))
        hook(0x518501, lambda: note_ret(0x518501))
        special_targets = {'返回', '6214E5', '676292', '51686F', '+180'}
        targets = {GAME_RAW_VIRTUAL[int(t[1:], 16)] if t.startswith('+') else int(t, 16)
                   for _, t, _ in routes.values() if t not in special_targets}
        for va in targets | {0x51F7AE}:
            hook(va, lambda va=va: packet_stub(va))
        parent_stub = hook(0x4D9538, lambda: packet_stub(0x4D9538))
        for va in (0x676292, 0x51686F, 0x5167EE, 0x5FD97C):
            hook(va, lambda va=va: mark(va))  # native body follows
        hook(0x51686C, lambda: read_117_end.append(get(packet + 28)))
        hook(0x52F253, lambda: ret(4))  # no player object in the Game 117 fixture
        for op, (site, _, _) in routes.items():
            if op == 16:
                hook(site, lambda site=site: mark(site) if u.reg_read(UC_X86_REG_EAX) == 0 else None)
            else:
                hook(site, lambda site=site: mark(site))
        for op, (site, target) in sync.items():
            hook(site, lambda site=site: mark(site))
            hook(target, lambda target=target, n=4 if op == 178 else 2: sync_stub(target, n))
        hook(0x5FDA1A, lambda: mark(0x5FDA1A))  # native sum check follows
        hook(0x5FC432, lambda: ret(4))
        hook(0x6B244F, ret)
        hook(0x5FB405, ret)

        for op in range(0x10000):
            assert run(op) == expected(op), (op, events)
        for op in (16, 20, 22, 117, 156, 174, 178, 184, 186, 0xFFFF):
            put(head, head)
            assert run(op) == expected(op, ())
            put(head, node + 0x20)
            assert run(op) == expected(op, (stubs + 4,))
        put(head, node)
        gate = mode = 1
        for op in (22, 156):
            assert run(op) == expected(op)
        for idx in (0, 11, 12):
            for extra in (0, 1):
                put(state + 1936, extra)
                record = state + 140*idx
                for field in (204, 220, 232):
                    put(record + field, 0xCCCCCCCC)
                assert run(127, bytes((idx ^ 0x5A, 0xEE))) == expected(127) and get(packet + 28) == 3
                assert [get(record + field) for field in (204, 220, 232)] == (
                    [1 if extra else 0xCCCCCCCC, 0x12345678, 1] if idx <= 11 else [0xCCCCCCCC]*3)
        for idx in (0, 7):
            put(game + (2625 + idx)*4, 0xCCCCCCCC)
            assert run(138, bytes((idx ^ 0x5A, 0xEE))) == expected(138)
            assert get(game + (2625 + idx)*4) == 1 and get(packet + 28) == 3
        for idx, n in ((0, 9), (7, 9), (8, 8)):
            assert run(117, bytes(v ^ 0x5A for v in (idx, 2, 3, 4)) + b'\xA5\x6A\x3F\xEE') == expected(117)
            assert read_117_end[-1] == n and (0x5FD97C, 0) in events
        suffix = st.pack('>HBH', 0x1234 ^ 0xA569, 5 ^ 0x5A, 0xB127 ^ 0xA569) + blob(bytes(range(24)))
        for count in (49, 50, 51):
            put(manager + 120, count - 24)
            assert run(178, suffix + b'\xEE') == expected(178)
            assert args_seen == ([(0x5FD5B8, (0x1234, 0xB127, 5, bytes(range(24))))] if count < 50 else [])
        assert run(179, st.pack('>HB', 0x2748 ^ 0xA569, 7 ^ 0x5A) + b'\xEE') == expected(179)
        assert args_seen == [(0x5FCC57, (0x2748, 7))]
        assert run(180, st.pack('>HI', 0x5413 ^ 0xA569, 0xAABBCCDD ^ 0x96CA5395) + b'\xEE') == expected(180)
        assert args_seen == [(0x5FCBA1, (0x5413, 0xAABBCCDD))]

        u.hook_del(parent_stub)
        hooks.remove(parent_stub)
        hook(0x4D9538, lambda: mark(0x4D9538))
        hook(0x4D1115, lambda: packet_stub(0x4D1115))
        assert run(20) == expected(20) + [(0x4D1115, 2)]
        assert run(16) == expected(16)
    finally:
        for h in hooks:
            u.hook_del(h)
        for va, value in saved.items():
            put(va, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(game, 0xF000)
    print('native Game raw dispatch passed (65536 opcodes; list/branch probes; RX 117/127/138/178/179/180)')


verify_game_raw_dispatch()


def verify_typed_registry_boundary():
    """Real registries and known creators, with an explicitly synthetic General creator probe."""
    mem = 0x11200000
    gen, game, main, stage, stage_vt, packet, frame, decoded, synth, synth_vt, object_vt, stubs, nodes = (
        mem + x for x in (0, 0x100, 0x200, 0x400, 0x500, 0x700, 0x800, 0x1000, 0x2000,
                          0x2100, 0x2200, 0x2400, 0x4000)
    )
    general_base, game_base = 0x9222A8, 0x8D8EC8
    gen_global, game_global = 0x92177C, 0x8D8EC4
    types = {73: (0x4E0CBB, 0x4DEC80, 0x8088A8, 0x4DC14E, 0x4DB0BC, 0x25C),
             186: (0x542A80, 0x54295A, 0x80D378, 0x542857, 0x542762, 0x24)}
    handlers = {73: (mem + 0x6000, mem + 0x6100), 186: (mem + 0x6200, mem + 0x6300)}
    hooks, trace, live_nodes = [], [], set()
    alloc_fail = False
    synthetic_nonnull = True
    decoded_live = False
    op = 0

    def get(va):
        return st.unpack('<I', u.mem_read(va, 4))[0]

    def put(va, value):
        u.mem_write(va, st.pack('<I', value))

    def arg(i=0):
        return get(u.reg_read(UC_X86_REG_ESP) + 4 + 4*i)

    def ret(pop=0, eax=0):
        sp = u.reg_read(UC_X86_REG_ESP)
        u.reg_write(UC_X86_REG_EAX, eax)
        u.reg_write(UC_X86_REG_ESP, sp + 4 + pop)
        u.reg_write(UC_X86_REG_EIP, get(sp))

    def hook(va, fn):
        hooks.append(u.hook_add(UC_HOOK_CODE, lambda *_: fn(), begin=va, end=va))

    def start_lookup(which):
        assert arg() == packet and get(packet + 28) == 0
        trace.append(which)

    def raw():
        assert arg() == packet and get(packet + 28) == 0 and u.reg_read(UC_X86_REG_ECX) == stage
        trace.append('raw')
        put(packet + 28, 3)
        ret(4, 0x1234)

    def node_alloc():
        assert get(arg()) in (24, 28)
        slot = next(nodes + 0x40*i for i in range(32) if nodes + 0x40*i not in live_nodes)
        live_nodes.add(slot)
        ret(eax=slot)

    def node_free():
        live_nodes.remove(arg())
        ret()

    def packet_alloc():
        nonlocal decoded_live
        assert not decoded_live and arg() == types[op][-1]
        trace.append('alloc')
        decoded_live = not alloc_fail
        ret(eax=decoded if decoded_live else 0)

    def packet_free():
        nonlocal decoded_live
        assert decoded_live and arg() == decoded and get(decoded + 20) == 0
        trace.append('free')
        decoded_live = False
        ret()

    def game_callback():
        handler, object_ = arg(), arg(1)
        assert handler in handlers[op] and object_ == decoded and decoded_live
        assert get(object_ + 12) == op and get(object_ + 20) == 0
        assert get(object_ + 24) == 2 and get(packet + 28) == 6
        trace.append(('callback', handler))
        ret(eax=0)  # Callback return is not the acceptance condition.

    def synthetic_factory():
        assert u.reg_read(UC_X86_REG_ECX) == synth and get(packet + 28) == 2
        trace.append('synthetic factory')
        ret(eax=decoded if synthetic_nonnull else 0)

    def synthetic_decoder():
        assert u.reg_read(UC_X86_REG_ECX) == decoded
        assert get(decoded + 20) == packet and get(decoded + 24) == 2 and get(packet + 28) == 2
        trace.append('synthetic decoder returns 0')
        put(packet + 28, 4)
        ret(eax=0)

    def synthetic_drop():
        assert u.reg_read(UC_X86_REG_ECX) == decoded and arg() == 1 and get(decoded + 20) == 0
        trace.append('synthetic destructor')
        ret(4)

    def feed(opcode, cursor=0):
        nonlocal op
        op = opcode
        trace.clear()
        u.mem_write(frame, st.pack('>HI', op ^ 0xA569, 0x96CA5395) + b'\xee')
        u.mem_write(packet + 12, st.pack('<6I', frame, 0, 0, 7, cursor, 2))
        value = call(0x6341F4, packet, this=main)[0]
        assert not decoded_live and get(packet + 28) == 0 and get(0) == 0xFFFFFFFF
        return value, trace[:]

    def known(which):
        return (1, ['general', 'game', 'alloc', *(('callback', h) for h in which), 'free'])

    edits = (gen_global, game_global, *(base + 4*op for base in (general_base, game_base) for op in (0, 73, 186)))
    saved = {addr: get(addr) for addr in edits}
    u.mem_map(mem, 0x10000)
    u.mem_map(0, 0x1000)
    try:
        put(0, 0xFFFFFFFF)
        # The existing suite restores edits in these image ranges; start at the zero-filled table state.
        for base in (general_base, game_base):
            assert bytes(u.mem_read(base, 0x40000)) == bytes(0x40000)
        assert call(0x6287D2, this=game)[0] == game and get(game_global) == game
        assert call(0x62896C, this=gen)[0] == gen and get(gen_global) == gen
        assert get(0x81B084 + 160) == 0x6341F4
        put(main + 180, stage)
        put(stage, stage_vt)
        put(stage_vt + 184, stubs)
        u.mem_write(stubs, b'\xCC' * 16)
        for va, fn in ((0x401589, node_alloc), (0x4015A6, node_free), (0x7255F0, packet_alloc),
                       (0x725610, packet_free), (stubs, raw), (0x6341C2, lambda: start_lookup('general')),
                       (0x634190, lambda: start_lookup('game')), (stubs+4, synthetic_factory),
                       (stubs+8, synthetic_decoder), (stubs+12, synthetic_drop)):
            hook(va, fn)
        for opcode, (ctor, _, creator_vt, create, callback, _) in types.items():
            first, _ = handlers[opcode]
            assert call(ctor, this=first)[0] == first
            assert get(game_base + 4*opcode) == first + 8 and get(first + 8) == creator_vt
            assert get(creator_vt + 12) == create
            hook(callback, game_callback)
        for opcode in range(0x10000):
            want = known(handlers[opcode][:1]) if opcode in types else (0x1234, ['general', 'game', 'raw'])
            assert feed(opcode) == want, (opcode, trace)
        # Both known types: add same tuple again, add a second receiver, remove one
        # and then both. The native registry, not the fixture, traverses the nodes.
        for opcode, (ctor, dtor, _, _, callback, _) in types.items():
            first, second = handlers[opcode]
            n = len(live_nodes)
            assert call(0x4E0C46, first, opcode, callback, this=game)[0] == 1
            assert len(live_nodes) == n and feed(opcode) == known([first])
            assert call(ctor, this=second)[0] == second
            assert get(game_base + 4*opcode) == second + 8 and len(live_nodes) == n + 1
            assert feed(opcode) == known([first, second])
            call(dtor, this=first)
            assert get(game_base + 4*opcode) == second + 8 and feed(opcode) == known([second])
            # Removing the final callback does not remove its still-live creator.
            assert call(0x4DD184, second, opcode, callback, this=game)[0] == 0
            assert feed(opcode) == known([])
            alloc_fail = True
            assert feed(opcode, cursor=2) == (0x1234, ['general', 'game', 'alloc', 'raw'])
            alloc_fail = False
            call(dtor, this=second)
            # Observe the slot only; restore before any further lookup of this opcode.
            assert get(game_base + 4*opcode) == second + 8 and get(second + 8) == 0x7FDCCC
            put(game_base + 4*opcode, 0)
            assert feed(opcode) == (0x1234, ['general', 'game', 'raw'])
        assert not live_nodes
        # Synthetic General creator, with the actual native empty General callback map.
        # The game side is a real 73 creator. No real General creator is claimed here.
        first, _ = handlers[73]
        assert call(types[73][0], this=first)[0] == first
        put(synth, synth_vt)
        put(synth_vt + 12, stubs+4)
        put(object_vt, stubs+12)
        put(object_vt + 12, stubs+8)
        put(decoded, object_vt)
        put(decoded + 12, 73)
        put(general_base + 4*73, synth)
        put(game_base, synth)
        put(general_base, synth)
        assert feed(0) == (0x1234, ['general', 'game', 'raw'])  # zero is skipped even with entries
        assert feed(73, cursor=2) == (1, ['general', 'synthetic factory', 'synthetic decoder returns 0',
                                       'synthetic destructor'])
        synthetic_nonnull = False
        assert feed(73) == (1, ['general', 'synthetic factory', 'game', 'alloc', ('callback', first), 'free'])
        put(main + 180, 0)
        assert feed(0xFFFF) == (main + 180, ['general', 'game'])  # not a boolean acceptance result
        put(main + 180, stage)
        call(types[73][1], this=first)
        put(game_base + 4*73, 0)
        assert not live_nodes
        call(0x6289C0, this=gen)
        call(0x628902, this=game)
        assert get(gen_global) == get(game_global) == 0
    finally:
        for h in hooks:
            u.hook_del(h)
        for va, value in saved.items():
            put(va, value)
        u.mem_unmap(0, 0x1000)
        u.mem_unmap(mem, 0x10000)
    print('native TCP typed registry boundary passed (65536 opcodes, creator/callback lifetimes, General priority probes)')


verify_typed_registry_boundary()
