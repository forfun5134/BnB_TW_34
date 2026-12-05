import sys,re,json,bisect
sys.path.insert(0,'tools')
from annot import FUNCS,LINES,sig
ks=sorted(FUNCS)
def owner(va):
    i=bisect.bisect_right(ks,va)-1
    return ks[i]
# map line -> address: need line offsets. Build line->func using FUNCS spans.
spans=[]
for a,(i,e,s,p) in FUNCS.items():
    spans.append((i,e,a))
spans.sort()
starts=[s[0] for s in spans]
def lowner(ln):
    i=bisect.bisect_right(starts,ln)-1
    return spans[i][2] if i>=0 else None
pat=re.compile(r'(CSendPacket(?:Base)?::(?:possible_ctor_or_dtor\w*|sub_72[0-9A-Fa-f]+))\s*\(\s*&?([A-Za-z_0-9]+)\s*(?:,\s*(0x[0-9A-Fa-f]+|\d+))?')
res={}
for ln,line in enumerate(LINES,1):
    for m in pat.finditer(line):
        oid=m.group(3)
        if oid is None: continue
        oid=int(oid,0)
        if not (0<oid<0x400): continue
        a=lowner(ln)
        res.setdefault(oid,[]).append((hex(a) if a else '?', line.strip()[:120]))
print('distinct outgoing ids:',len(res))
for k in sorted(res): print(k, res[k][0])
json.dump({str(k):v for k,v in res.items()}, open('tools/send_ids.json','w'), indent=0)
