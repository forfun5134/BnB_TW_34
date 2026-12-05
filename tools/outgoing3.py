"""Exact extraction: for each CSendPacket construction, attribute ONLY the writer
calls that target the same packet variable, in source order."""
import sys,re,json,bisect
sys.path.insert(0,'tools')
from annot import FUNCS,LINES

# CSendPacketBase vtable (0x8279B4): the *indirect* helpers forward to the real
# writer at a higher slot.  Verified slot-by-slot, see docs/02 §1.2.
SLOT={'720A40':'u8','720A60':'u16','720A80':'u32','720AA0':'u64',
      '720AD0':'str16','720AF0':'str16c','720B20':'bytes','720B50':'blob32',
      '7213F0':'u8','721480':'u16','721510':'u32','7215A0':'u64','721620':'bytes',
      '7216B0':'blob32','722DC0':'str16','722EE0':'str16c'}
spans=sorted((v[0],v[1],k) for k,v in FUNCS.items())
starts=[s[0] for s in spans]
def owner(ln):
    i=bisect.bisect_right(starts,ln)-1
    return spans[i][2] if i>=0 else None

ctor=re.compile(r'CSendPacket(?:::\w+)?\s*\(\s*&?(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\)')
wre=re.compile(r'(?:CSendPacketBase::)?(sub_72(?:0A40|0A60|0A80|0AA0|0AD0|0AF0|0B20|0B50|213F0|21480|21510|215A0|21620|216B0|22DC0|22EE0))\s*\(\s*&?(\w+)\s*,\s*(.*)\)\s*;')

# per function: list of (line, kind, var, id/type)
events={}
for ln,line in enumerate(LINES,1):
    a=owner(ln)
    if a is None: continue
    for m in ctor.finditer(line):
        events.setdefault(a,[]).append((ln,'ctor',m.group(1),int(m.group(2),0)))
    for m in wre.finditer(line):
        events.setdefault(a,[]).append((ln,'write',m.group(2),SLOT.get(m.group(1)[4:],'?')))

out={}
for a,evs in events.items():
    evs.sort()
    # track live packets: var -> current id, invalidated when the var is destructed
    live={}
    for ln,kind,var,val in evs:
        if kind=='ctor':
            live[var]=val
        else:
            pid=live.get(var)
            if pid is None or pid==0 or pid>0x400: continue
            cur=out.setdefault(pid,{'at':hex(a),'writes':[]})
            cur['writes'].append((val,ln))
json.dump({str(k):{'at':v['at'],'writes':[w[0] for w in v['writes']]}
           for k,v in sorted(out.items())},open('tools/outgoing3.json','w'),indent=0)
print('ids:',len(out))
for k in sorted(out)[:40]:
    print(k,out[k]['at'],' '.join(w[0] for w in out[k]['writes']))
