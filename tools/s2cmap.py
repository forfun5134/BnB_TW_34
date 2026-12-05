import sys,re,json
sys.path.insert(0,'tools')
from annot import FUNCS,LINES

def block(a):
    i,e,_,_=FUNCS[a]
    return LINES[i:e]

# Manual re-derivation of sub_4E1393 dispatch tree, following the if-chain exactly.
# We simulate the comparisons to enumerate (opcode, action) pairs.
def derive():
    b=block(0x4E1393)
    txt='\n'.join(b)
    return txt

def scan_quick():
    """Extract comparison chain: patterns  vN = (unsigned __int16)v3 - K; if ( vN != 0 ){ vM = vN - K2; ... }"""
    b=block(0x4E1393)
    ops=[]
    # Strategy: collect all "sub_722920(a2)" dispatch targets in textual order along with
    # the chain of constants that precede them.
    cur=[]
    acc=None
    for ln in b:
        m=re.search(r'v(\d+) = \(unsigned __int16\)v3 - (0x[0-9A-Fa-f]+|\d+);',ln)
        if m: cur.append(int(m.group(2),0)); acc=cur[-1]
        m2=re.search(r'v(\d+) = v(\d+) - (0x[0-9A-Fa-f]+|\d+);',ln)
        if m2: cur.append(int(m2.group(3),0))
        m3=re.search(r'if \( \(unsigned __int16\)v3 == (0x[0-9A-Fa-f]+|\d+) \)',ln)
        if m3: cur=[int(m3.group(1),0)]
        m4=re.search(r'if \( v3 == (0x[0-9A-Fa-f]+|\d+) \)',ln)
        if m4: cur=[int(m4.group(1),0)]
        m5=re.search(r'switch \( \(__int16\)v3 \)',ln)
        m6=re.search(r'switch \( \(unsigned __int16\)v3 \)',ln)
        if m5 or m6: cur=None
        m7=re.search(r'case (.+?):$',ln.strip())
    return ops

if __name__=='__main__':
    print(derive()[:200])
