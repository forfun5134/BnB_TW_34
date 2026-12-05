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

# Collect every construction site separately, then choose one.
#
# This used to write straight into a global `out`, so the same id built in two
# different functions had the writers of BOTH concatenated into one entry.  That
# is not a small bookkeeping error: id 113 is written as `u8,u32,u32,u8,u16` in
# sub_453F3B but the table claimed 66 fields, and 69 of 208 ids are constructed
# in more than one function.  Any server that trusted those lengths would send
# garbage for every id with two sites.
#
# A site is identified by (function, construction line), and its `writes` are
# only the writers that target the SAME packet variable between that ctor and
# that variable's flush/dtor.
sites=[]   # dicts: id, at, line, writes
for a,evs in events.items():
    evs.sort()
    live={}
    per_var={}   # var -> site dict for the packet currently stored there
    for ln,kind,var,val in evs:
        if kind=='ctor':
            if not (0<val<0x400):
                live[var]=val
                per_var[var]=None
                continue
            # Register the id as soon as the packet is built, even if nothing is
            # ever written to it: eight ids are built and sent with an EMPTY
            # payload (82 151 158 311 314 321 368 388).  A server must accept
            # those, so their writes[] is [].
            site={'id':val,'at':hex(a),'line':ln,'writes':[]}
            sites.append(site)
            live[var]=val
            per_var[var]=site
        else:
            pid=live.get(var)
            if pid is None or pid==0 or pid>0x400: continue
            site=per_var.get(var)
            if site is None: continue
            site['writes'].append((val,ln))

# One record per id, chosen from its sites.  Prefer the site with writes over an
# empty one, then the earliest.  When several sites disagree the id genuinely has
# more than one shape and `variants` records how many - see docs/02 §4-B1.
by_id={}
for s in sites:
    by_id.setdefault(s['id'],[]).append(s)
out={}
for pid,ss in by_id.items():
    ss.sort(key=lambda s:(not s['writes'], s['line']))
    best=ss[0]
    shapes={tuple(w[0] for w in s['writes']) for s in ss}
    out[pid]={
        'at':best['at'],
        'writes':[w[0] for w in best['writes']],
        'sites':len(ss),
        **({'variants':len(shapes)} if len(shapes)>1 else {}),
    }
json.dump({str(k):v for k,v in sorted(out.items())},
          open('tools/outgoing3.json','w'),indent=0)
print('ids:',len(out))
for k in sorted(out)[:40]:
    print(k,out[k]['at'],' '.join(w[0] for w in out[k]['writes']))
