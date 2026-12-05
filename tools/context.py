import sys,re,json,bisect
sys.path.insert(0,'tools')
from annot import FUNCS,LINES
out=json.load(open('tools/outgoing2.json'))
def ctx(a):
    if a not in FUNCS: return '',''
    i,e,s,_=FUNCS[a]
    classes=set(re.findall(r'(C[A-Z]\w+)(?=[,):])', s))
    strs=[]
    for ln in LINES[i:e]:
        for m in re.finditer(r'"([^"\\]{3,48})"',ln):
            t=m.group(1)
            if t not in strs: strs.append(t)
    return ','.join(sorted(classes))[:80], strs[:8]
res={}
for k,v in out.items():
    a=int(v['at'],16)
    c,s=ctx(a)
    res[k]={'at':v['at'],'cls':c,'strs':s,'w':[x[0] for x in v['writes']]}
json.dump(res,open('tools/context.json','w'),indent=0,ensure_ascii=False)
for k in sorted(res,key=int)[:60]:
    r=res[k]
    print(k, r['at'], '|', r['cls'], '|', r['strs'][:4])
