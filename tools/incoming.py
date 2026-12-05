"""For every server->client opcode, recover the ordered read-call sequence
(= wire field layout) of its handler, following one level of helper calls
that also take the packet pointer."""
import sys,re,json
sys.path.insert(0,'tools')
from annot import FUNCS,LINES,sig

READ={'7228C0':'u8','722920':'u16','722990':'u32','7229F0':'u64','722A50':'bytes',
      '722A70':'stream','722A90':'u16x8','722B00':'u16x6+u32','721B80':'raw','721BE0':'blob'}

DISPATCH={9:'4DAA8D',10:'65D2A1',12:'65D0EF',13:None,14:None,16:'4DD3B1',18:None,
 19:None,21:None,31:None,48:'4BF108',53:None,58:'6631B1',61:'4DB638',64:'4DB638',
 65:'4DB594',66:'4DB677',68:'4C50F2',72:'4C5051',73:'4374A5',78:'4DB48D',79:'4DB449',
 81:'4DB987',91:'4DB9A9',100:'4DBE0A',124:'4DCE4B',125:'4DB54F',186:'43852F',
 188:None,189:'4DB3E7',191:'4DBE57',192:'4BBE30',196:'4DB622',198:'4DB62D',
 201:'4DB5DB',204:'4DB643',206:'50BED9',207:'5515D9',208:'4DEF00',211:'4DB8F5',
 213:None,224:'4DB992',232:None,235:'4DBDE4',237:'4DC567',240:'4C5168',248:'4DBE62',
 250:'63FA88',251:'63DD3F',252:'63FD1D',253:'63FC3C',254:'63FCE9',256:'4DB778',
 260:None,263:None,267:'4DBF1D',268:'4DD5B0',269:'4DAAA7',280:'4DE88D',294:'5B735C',
 295:'5BDDF3',297:'5BBBC3',298:'4DFC86',299:'5BC339',300:'5BBBB8',301:'5BBC12',
 302:'5B5A54',303:'5B5A5F',305:'5BE8B7',306:'5B78E7',309:'5BC7C1',311:'4E0571',
 312:'5BD11B',314:'5AF54A',315:'4E092D',316:None,317:'4DBF28',318:'4DC913',
 319:'4E11B6',320:'4DC9E8',322:None,326:None,362:None,363:'4DBFD2',364:'4DF80E',
 365:'4DC058',366:'4DC046',367:'4DC06A',374:None,381:'630792'}
VSLOT={'13':192,'14':200,'19':220,'21':212,'31':224,'188':304,'213':236,'232':244,
       '260':324,'18':196,'374':216}
# vtable byte-offset -> function, from the CStage sub-vtable at 0x808A70
VSLOT_FN={192:0x4DAA5A,196:0x4DEEFB,200:0x4D0AEC,204:0x4E1393,212:0x4DB6BE,
          216:0x4D0AF1,220:0x4DAAC6,224:0x4D0AF4,236:0x4DAAC3,244:0x4DD50A,
          304:0x4D8BAC,324:0x4E0405,184:0x4DCD28}

def reads(a, depth=0, seen=None):
    seen=seen or set()
    if a in seen or depth>1 or a not in FUNCS: return [], []
    seen.add(a)
    i,e,_,_=FUNCS[a]
    seq=[]; strs=[]
    for ln in LINES[i:e]:
        for m in re.finditer(r'\bsub_(7[0-9A-F]{5})\s*\(', ln):
            t=READ.get(m.group(1))
            if t and (not seq or seq[-1]!=t): seq.append(t)
        for m in re.finditer(r'"([^"\\]{4,48})"',ln):
            if m.group(1) not in strs: strs.append(m.group(1))
    return seq,strs

out={}
for oid,h in DISPATCH.items():
    if h: name='sub_'+h
    else: name='inline'
    seq=strs=[]
    if h:
        seq,strs=reads(int(h,16))
    elif str(oid) in VSLOT:
        off=VSLOT[str(oid)]
        name='vtable+%d = sub_%X'%(off,VSLOT_FN[off])
        seq,strs=reads(VSLOT_FN[off])
    out[oid]={'handler':name,'fields':seq,'strs':strs[:4]}
json.dump({str(k):v for k,v in sorted(out.items())},open('tools/incoming.json','w'),
          indent=0,ensure_ascii=False)
print('opcodes:',len(out))
for k in sorted(out):
    print(k, out[k]['handler'], '|', ' '.join(out[k]['fields']), '|', out[k]['strs'][:2])
