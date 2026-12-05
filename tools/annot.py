import re, sys, struct
sys.path.insert(0,'tools')
from pe import PE
P=PE()
TXT=open('CA.exe.c',encoding='latin1').read()
LINES=TXT.split('\n')
# map address -> (line index, signature, pyclass)
FUNCS={}
idx=[i for i,l in enumerate(LINES) if l.startswith('//----- (')]
for k,i in enumerate(idx):
    a=int(LINES[i][9:17],16)
    end=idx[k+1] if k+1<len(idx) else len(LINES)
    sig=None; pc=None
    for j in range(i+1,min(i+4,end)):
        l=LINES[j]
        if l.startswith('// ['): pc=l
        elif l and not l.startswith('//'):
            sig=l; break
    FUNCS[a]=(i,end,sig or '',pc or '')
def sig(a):
    f=FUNCS.get(a)
    return f[2] if f else None
def vtdump(va,n=40,base=0):
    out=[]
    for i in range(n):
        f=P.u32(va+4*i)
        if not f: 
            out.append((base+i,None,'')); continue
        out.append((base+i,f, sig(f) or ''))
    return out
def vtfind(name):
    m=re.search(r'// ([0-9A-F]{6}): using guessed type void \*'+re.escape(name)+r'::`vftable\'',TXT)
    return int(m.group(1),16) if m else None
if __name__=='__main__':
    for name in sys.argv[1:]:
        va=vtfind(name)
        print('=====',name,hex(va) if va else None)
        if va:
            for i,f,s in vtdump(va,45):
                print('  [%2d] +%3d %s  %s'%(i,i*4,hex(f) if f else '-',s[:150]))

def show(addr, maxlines=400):
    f=FUNCS.get(addr)
    if not f: return 'NOT FOUND %x'%addr
    i,e=f[0],f[1]
    return '\n'.join(LINES[i:min(e,i+maxlines)])
