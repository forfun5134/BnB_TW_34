"""Extract ordered writer calls + argument expressions for each outgoing packet id."""
import sys,re,json,bisect
sys.path.insert(0,'tools')
from annot import FUNCS,LINES

SLOT={'720A40':'u8','720A60':'u16','720A80':'u32','720AA0':'u32','720AD0':'u64',
      '720AF0':'u32,u32','720B20':'bytes','720B50':'?',
      '7213F0':'u8','721480':'u16','721510':'u32','7215A0':'u64','721620':'bytes',
      '7216B0':'blob','722DC0':'str16','722EE0':'blob16'}
spans=sorted((v[0],v[1],k) for k,v in FUNCS.items())
starts=[s[0] for s in spans]
def owner(ln):
    i=bisect.bisect_right(starts,ln)-1
    return spans[i][2] if i>=0 else None

ctor=re.compile(r'CSendPacket(?:::\w+)?\s*\(\s*&?(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\)')
wre=re.compile(r'(?:CSendPacketBase::)?(sub_72(?:0A40|0A60|0A80|0AA0|0AD0|0AF0|0B20|0B50|213F0|21480|21510|215A0|21620|216B0|22DC0|22EE0))\s*\(\s*(\w+)\s*,\s*(.*)\)\s*;')
rec={}
for ln,line in enumerate(LINES,1):
    a=owner(ln)
    if a is None: continue
    for m in ctor.finditer(line):
        rec.setdefault(a,{'ids':[],'writes':[],'var':m.group(1)})['ids'].append(int(m.group(2),0))
    for m in wre.finditer(line):
        rec.setdefault(a,{'ids':[],'writes':[],'var':m.group(2)})['writes'].append(
            (SLOT.get(m.group(1)[4:],'?'), m.group(3).strip()))

out={}
for a,e in rec.items():
    if not e['ids']: continue
    for i in e['ids']:
        if i==0 or i>0x400: continue
        cur=out.get(i)
        if cur is None or len(e['writes'])>len(cur['writes']):
            out[i]={'at':hex(a),'writes':e['writes']}
json.dump({str(k):v for k,v in sorted(out.items())},open('tools/outgoing2.json','w'),indent=0)
print('ids:',len(out))
for k in sorted(out)[:25]:
    print(k, out[k]['at'], [w[0] for w in out[k]['writes']])
