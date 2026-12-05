"""For each packet handler, extract the ordered read-call sequence (= wire field layout)
and the string literals it touches (hint at purpose)."""
import sys,re,json
sys.path.insert(0,'tools')
from annot import FUNCS,LINES,sig

READERS={
 'sub_7228C0':'u8','sub_722920':'u16','sub_722990':'u32','sub_722A50':'bytes',
 'sub_723680':'str','sub_7236A0':'str2','sub_7229F0':'u64','sub_722A90':'8xu16',
 'sub_722B00':'6xu16+u32','sub_721B80':'raw','sub_721BE0':'blob',
}
def fields(a, depth=0, seen=None):
    if a not in FUNCS: return [],[]
    seen=seen or set()
    if a in seen or depth>2: return [],[]
    seen.add(a)
    i,e,_,_=FUNCS[a]
    seq=[]; strs=[]
    for ln in LINES[i:e]:
        for m in re.finditer(r'\b(sub_7228C0|sub_722920|sub_722990|sub_722A50|sub_723680|sub_7236A0|sub_7229F0|sub_722A90|sub_722B00|sub_721B80|sub_721BE0)\s*\(',ln):
            seq.append(READERS[m.group(1)])
        for m in re.finditer(r'"([^"\\]{3,60})"',ln):
            strs.append(m.group(1))
        # recursion into one-level helpers named sub_XXXXXXXX that take a2
        m=re.match(r'\s*([A-Za-z_][\w:]*\w)\(.*\ba2\b',ln)
    return seq,strs

def summarize(a):
    seq,strs=fields(a)
    outs=[]
    # detect calls to other handlers that receive a2
    i,e,_,_=FUNCS[a] if a in FUNCS else (0,0,'',0)
    calls=set()
    for ln in LINES[i:e]:
        for m in re.finditer(r'\b(sub_[0-9A-F]{6})\((?![^)]*\))[^;]*\ba2\b',ln):
            calls.add(m.group(1))
    return seq,strs,sorted(calls)

if __name__=='__main__':
    for a in sys.argv[1:]:
        a=int(a,16)
        seq,strs,calls=summarize(a)
        print(hex(a), sig(a)[:80])
        print('  reads:',' '.join(seq) or '-')
        print('  strs :',strs[:12])
        print('  calls:',calls[:12])
