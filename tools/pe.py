import struct, functools

class PE:
    def __init__(self, path='CA.exe'):
        self.d = open(path,'rb').read()
        d=self.d
        pe=struct.unpack_from('<I',d,0x3c)[0]
        self.imagebase=struct.unpack_from('<I',d,pe+24+28)[0]
        nsec=struct.unpack_from('<H',d,pe+6)[0]
        opt=pe+24
        sec=opt+struct.unpack_from('<H',d,pe+20)[0]
        self.secs=[]
        for i in range(nsec):
            o=sec+40*i
            name=d[o:o+8].rstrip(b'\0').decode()
            vs,va,rs,ra=struct.unpack_from('<IIII',d,o+8)
            self.secs.append((name,va,vs,ra,rs))
    def va2off(self,va):
        rva=va-self.imagebase
        for name,vsa,vs,ra,rs in self.secs:
            if vsa<=rva<vsa+max(vs,rs):
                o=ra+(rva-vsa)
                if 0<=o<len(self.d): return o
        return None
    def off2va(self,off):
        for name,vsa,vs,ra,rs in self.secs:
            if ra<=off<ra+rs:
                return self.imagebase+vsa+(off-ra)
        return None
    def u32(self,va):
        o=self.va2off(va)
        return struct.unpack_from('<I',self.d,o)[0] if o is not None else None
    def u16(self,va):
        o=self.va2off(va); return struct.unpack_from('<H',self.d,o)[0]
    def u8(self,va):
        o=self.va2off(va); return self.d[o]
    def cstr(self,va):
        o=self.va2off(va)
        if o is None: return None
        e=self.d.index(b'\0',o)
        return self.d[o:e].decode('latin1')
    def find_u32(self,val):
        """all file offsets containing little-endian val; returns VAs"""
        b=struct.pack('<I',val); out=[]; i=0
        while True:
            i=self.d.find(b,i)
            if i<0: break
            out.append(i); i+=1
        return [ (o,self.off2va(o)) for o in out ]
    def vtable(self,va,n=64):
        return [ (i, self.u32(va+4*i)) for i in range(n) ]
