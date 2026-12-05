"""Recover exact (opcode -> statements) mapping from a Hex-Rays if/else-chain dispatcher.

Works by symbolically executing the C control flow for every candidate opcode value.
Only handles the restricted shapes Hex-Rays emits for these dispatchers.
"""
import sys,re,json
sys.path.insert(0,'tools')
from annot import FUNCS,LINES

def body(a):
    i,e,_,_=FUNCS[a]; return LINES[i:e]

LINEAR=re.compile(r'^\s*(?:v(\d+) = )?\(?unsigned __int16\)?\s*\)?v3\s*(?:-\s*(0x[0-9A-Fa-f]+|\d+))?;')

class Interp:
    def __init__(self, lines):
        self.L=lines; self.out=[]
    def run(self, opcode):
        self.v3=opcode; self.env={}; self.res=[]; self.goto=None
        self.exec_range(0, len(self.L))
        return self.res
    # evaluate a condition text -> bool
    def ev(self,cond):
        c=cond.strip()
        c=c.replace('(unsigned __int16)','').replace('(__int16)','').replace('(unsigned int)','')
        c=re.sub(r'\b(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b',r'\1',c)
        c=c.replace('i64','')
        c=re.sub(r'\bv3\b','(%d)'%self.v3,c)
        # substitute temporaries
        for _ in range(6):
            changed=False
            for k,v in self.env.items():
                if re.search(r'\b%s\b'%k,c) and not re.search(r'%s\s*='%k,c):
                    c=re.sub(r'\b%s\b'%k,'(%s)'%v,c); changed=True
            if not changed: break
        try:
            return bool(eval(c,{'__builtins__':{}},{}))
        except Exception:
            return None
    def exec_range(self,i,end):
        while i<end:
            if self.goto: return i
            ln=self.L[i]; s=ln.strip()
            if not s or s.startswith('//') or s in('{','}') :
                i+=1; continue
            if s.startswith('goto '):
                self.goto=s.split()[1].rstrip(';'); return i+1
            if s=='return;' or s.startswith('return '):
                i+=1; self.res.append(('return',s)); return end
            m=re.match(r'^(v(\d+)) = (.*);$',s)
            if m and m.group(1)!='v3':
                # record linear expr for temporaries
                expr=m.group(3).replace('(unsigned __int16)','').replace('(__int16)','')
                expr=re.sub(r'\b(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b',r'\1',expr)
                self.env[m.group(1)]=expr
                # also value for const eval
                i+=1; continue
            # if / else chain
            if s.startswith('if') or s.startswith('else if') or s=='else':
                i=self.do_if(i,end)
                continue
            if s.startswith('switch'):
                i=self.do_switch(i,end)
                continue
            if re.match(r'^[A-Za-z_]\w*:$',s):
                i+=1; continue
            self.res.append(('stmt',s)); i+=1
        return i
    def do_if(self,i,end):
        # gather header lines until '{'
        j=i; head=''
        while j<end and '{' not in self.L[j]:
            head+=self.L[j].strip()+' '; j+=1
        head+=self.L[j].strip()
        cond=re.match(r'.*?if\s*\((.*)\)\s*\{?',head,re.S)
        ctxt=cond.group(1) if cond else '?'
        # find matching close brace
        k=j+1; depth=1
        while k<end:
            depth+=self.L[k].count('{')-self.L[k].count('}')
            if depth==0: break
            k+=1
        val=self.ev(ctxt)
        if val is None:
            self.res.append(('UNKNOWN_COND',ctxt))
            # take then branch conservatively
            self.exec_range(j+1,k); return k+1
        if val:
            self.exec_range(j+1,k); return k+1
        # skip then; check for else
        m=k+1
        while m<end and self.L[m].strip()=='': m+=1
        if m<end and self.L[m].strip().startswith('else'):
            return self.do_if(m,end) if self.L[m].strip()!='else' else self.do_else(m,end)
        return k+1
    def do_else(self,i,end):
        j=i
        while j<end and '{' not in self.L[j]: j+=1
        k=j+1; depth=1
        while k<end:
            depth+=self.L[k].count('{')-self.L[k].count('}')
            if depth==0: break
            k+=1
        self.exec_range(j+1,k); return k+1
    def do_switch(self,i,end):
        j=i; head=''
        while j<end and '{' not in self.L[j]:
            head+=self.L[j].strip()+' '; j+=1
        head+=self.L[j].strip()
        k=j+1; depth=1
        while k<end:
            depth+=self.L[k].count('{')-self.L[k].count('}')
            if depth==0: break
            k+=1
        # collect case labels and bodies
        cur=None; bodies={}; order=[]
        t=j+1
        while t<k:
            s=self.L[t].strip()
            cm=re.match(r'^case (.+?):$',s)
            if cm:
                lbl=cm.group(1)
                try: cur=int(lbl,0)
                except ValueError: cur=ord(lbl.strip("'")) if lbl.startswith("'") else None
                if cur is None: cur=hash(lbl)
                elif isinstance(lbl,str) and lbl.startswith("'"): pass
                if isinstance(lbl,str) and lbl.startswith("'") and len(lbl)==3: cur=ord(lbl[1])
                bodies[cur]=[]; order.append(cur)
            elif s.startswith('default:'):
                cur='default'; bodies[cur]=[]; order.append(cur)
            else:
                if cur is not None: bodies[cur].append(self.L[t])
            t+=1
        key=self.v3
        if key in bodies: blk=bodies[key]
        elif 'default' in bodies: blk=bodies['default']
        else: blk=[]
        sub=Interp(blk); sub.env=self.env; sub.v3=self.v3
        sub.exec_range(0,len(blk))
        self.res+=sub.res
        if sub.goto: self.goto=sub.goto
        return k+1

def recover(fn, label_offsets=None):
    it=Interp(body(fn))
    out={}
    for op in range(0,700):
        r=it.run(op)
        stmts=[x[1] for x in r if x[0]=='stmt' and 'sub_722920' not in x[1]]
        unk=[x for x in r if x[0].startswith('UNKNOWN')]
        if unk: print('opcode',op,'UNKNOWN',unk)
        if stmts: out[op]=stmts
    return out

if __name__=='__main__':
    fn=int(sys.argv[1],16)
    out=recover(fn)
    for k in sorted(out):
        print(k, '; '.join(out[k])[:160])
    json.dump({str(k):v for k,v in out.items()}, open('tools/dispatch_%X.json'%fn,'w'), indent=0)
