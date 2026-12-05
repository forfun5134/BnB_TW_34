"""Exact extraction: for each CSendPacket construction, attribute ONLY the writer
calls that target the same packet variable, in source order."""
import sys,re,json,bisect
sys.path.insert(0,'tools')
from annot import FUNCS,LINES

# CSendPacketBase vtable (0x8279B4): the *indirect* helpers forward to the real
# writer at a higher slot.  Verified slot-by-slot, see docs/02 §1.2.
SLOT={'720A40':'u8','720A60':'u16','720A80':'u32','720AA0':'u64',
      # +80 and +84 are two DIFFERENT writers - the second takes an extra arg
      # (a source encoding: 0 = UTF-8, 1 = Big5, 2 = 7-bit).  On the wire both
      # emit a u16 length followed by that many bytes, so they are the same
      # FieldType; 'str16c' only existed in this table and never in the server.
      '720AD0':'str16','720AF0':'str16','720B20':'bytes','720B50':'blob32',
      '7213F0':'u8','721480':'u16','721510':'u32','7215A0':'u64','721620':'bytes',
      '7216B0':'blob32','722DC0':'str16','722EE0':'str16c'}
spans=sorted((v[0],v[1],k) for k,v in FUNCS.items())
starts=[s[0] for s in spans]
def owner(ln):
    i=bisect.bisect_right(starts,ln)-1
    return spans[i][2] if i>=0 else None

# The id is the first integer argument.  An optional THIRD argument must be
# allowed: CSendPacket::possible_ctor_or_dtor_1(v, id, degree) is the
# connect-packet form, and requiring `)` straight after the id dropped every
# packet built that way - ids 33 82 151 158 311 314 321 368 388 were absent
# from the outbound table entirely.
ctor=re.compile(r'CSendPacket(?:::\w+)?\s*\(\s*&?(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*(?:,\s*[^();]*)?\)')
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
            # Register the id as soon as the packet is built, even if nothing is
            # ever written to it.  Eight ids are built and sent with an EMPTY
            # payload (82 151 158 311 314 321 368 388) and were absent from the
            # table entirely, because an id only got an entry once a write
            # followed.  A server has to accept those, so their writes[] is [].
            if 0<val<0x400:
                out.setdefault(val,{'at':hex(a),'writes':[]})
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
