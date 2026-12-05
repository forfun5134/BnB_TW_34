"""Recover, for every outgoing (client->server) packet id, the ordered list of
writer calls that build its payload.  Writers are CSendPacketBase vtable slots:
  64 u8, 68 u16, 72 u32, 76 u32x2, 80 u64, 88 bytes(len,u8-prefixed? no: raw len),
  84 str16, 92 blob16
Detected either as `CSendPacketBase::sub_72xxxx(pkt, val)` (inlined vtable call)
or `(*(...)(*pkt + OFF))(pkt, ...)`.
"""
import sys,re,json,bisect
sys.path.insert(0,'tools')
from annot import FUNCS,LINES,sig

SLOT = {
 'sub_720A40':('u8','A'),   # slot 64
 'sub_720A60':('u16','A'),
 'sub_720A80':('u32','A'),
 'sub_720AA0':('u32x2','A'),
 'sub_720AD0':('u64','A'),
 'sub_720AF0':('u32,u32','A'),
 'sub_720B20':('bytes','A'),
 'sub_720B50':('?','A'),
 'sub_7213F0':('u8','B'),
 'sub_721480':('u16','B'),
 'sub_721510':('u32','B'),
 'sub_7215A0':('u64','B'),
 'sub_721620':('bytes','B'),
 'sub_7216B0':('blob','B'),
 'sub_722DC0':('str16','B'),
 'sub_722EE0':('blob16','B'),
}

spans=sorted((v[0],v[1],k) for k,v in FUNCS.items())
starts=[s[0] for s in spans]
def lowner(ln):
    i=bisect.bisect_right(starts,ln)-1
    return spans[i][2] if i>=0 else None

# collect per-function ordered writer calls, keyed by function
calls={}
ctor_re=re.compile(r'(?:CSendPacket::possible_ctor_or_dtor_[0-9]|CSendPacket::possible_ctor_or_dtor)\s*\(\s*&?([A-Za-z_0-9]+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)')
writer_re=re.compile(r'(?:CSendPacketBase::|CSendConnection|)(sub_72(?:0A40|0A60|0A80|0AA0|0AD0|0AF0|0B20|0B50|213F0|21480|21510|215A0|21620|216B0|22DC0|22EE0)|sub_72(?:0A40|0A60|0A80|0AA0|0AD0|0AF0|0B20|0B50|213F0|21480|21510|215A0|21620|216B0|22DC0|22EE0))\s*\(\s*([A-Za-z_0-9]+)')
for ln,line in enumerate(LINES,1):
    for m in ctor_re.finditer(line):
        a=lowner(ln)
        if a is None: continue
        e=calls.setdefault(a,{'id':int(m.group(2),0),'var':m.group(1),'writes':[]})
    for m in writer_re.finditer(line):
        a=lowner(ln)
        if a is None: continue
        e=calls.setdefault(a,{'id':None,'var':m.group(2),'writes':[]})
        e['writes'].append(SLOT.get(m.group(1),('?',))[0])

out={}
for a,e in calls.items():
    if e['id'] is None: continue
    key=e['id']
    # keep the longest writer list seen for this id
    if key not in out or len(e['writes'])>len(out[key]['writes']):
        out[key]={'at':hex(a),'var':e['var'],'writes':e['writes']}
json.dump({str(k):v for k,v in sorted(out.items())}, open('tools/outgoing.json','w'), indent=0)
print('ids with writers:',len(out))
for k in sorted(out)[:40]:
    print(k, out[k]['at'], ' '.join(out[k]['writes']))
