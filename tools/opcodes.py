import sys, re, json
sys.path.insert(0,'tools')
from annot import FUNCS, LINES, sig
from pe import PE
P=PE()

# Build function blocks
BLOCKS={}
ks=sorted(FUNCS)
for k,a in enumerate(ks):
    i,e=FUNCS[a][0],FUNCS[a][1]
    BLOCKS[a]=LINES[i:e]

def fnname(a):
    s=FUNCS[a][2]
    m=re.search(r'([A-Za-z_][\w:<>]*)\s*\(', s)
    n=s.split('(')[0].split()[-1] if s else ''
    return n

# find opcodes referenced per function
op_re=re.compile(r'sub_722920\(\s*([A-Za-z_0-9\+\*\(\)\s\.\->]+?)\s*\)')
def scan_function(a):
    body=BLOCKS[a]
    txt='\n'.join(body)
    res=[]
    # switch(... sub_722920
    for m in re.finditer(r'switch\s*\(\s*sub_722920\(', txt):
        rest=txt[m.end():]
        # collect case labels until matching close of switch: approximate by first "default:" or end
        cs=re.match(r'[^\n]*\n?\s*\)?\s*\{', rest)
        cases=[]
        for cm in re.finditer(r'case\s+(\d+)\s*:', rest[:4000]):
            cases.append(int(cm.group(1)))
        if cases: res.append(('switch',cases))
    for m in re.finditer(r'sub_722920\([^)]*\)\s*==\s*(\d+)', txt):
        res.append(('eq',[int(m.group(1))]))
    return res

out={}
for a in ks:
    r=scan_function(a)
    if r: out[a]=r
print('functions with opcode discriminator:',len(out))
tot=set()
for a,r in out.items():
    for kind,cases in r:
        if kind=='switch': tot|=set(cases)
print('distinct opcodes in switches:',len(tot), min(tot),max(tot))
json.dump({hex(a):r for a,r in out.items()}, open('tools/opcode_sites.json','w'), indent=0)
for a,r in sorted(out.items()):
    print(hex(a), fnname(a)[:60], r)
