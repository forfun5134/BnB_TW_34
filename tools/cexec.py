"""Indentation-based parser + partial evaluator for Hex-Rays C, used to recover
exact opcode -> handler maps from the huge if/else dispatch chains."""
import re,sys

def clean(lines):
    out=[]
    for l in lines:
        if not l.strip(): continue
        if l.strip().startswith('//'): continue
        out.append(l.rstrip('\n'))
    return out

def indent(l): return len(l)-len(l.lstrip(' '))

class Node:
    __slots__=('kind','text','body','els','line')
    def __init__(self,k,t): self.kind=k; self.text=t; self.body=[]; self.els=None; self.line=0
    def __repr__(self): return '<%s %s>'%(self.kind,self.text[:50])

def parse(lines, i=0, ind=None, stop_brace=False):
    """returns (nodes, index)"""
    nodes=[]
    if ind is None:
        ind=indent(lines[i])
    n=len(lines)
    while i<n:
        l=lines[i]; s=l.strip(); ci=indent(l)
        if s=='}' or s.startswith('} '):
            if stop_brace: return nodes,i
            i+=1; continue
        if ci<ind: return nodes,i
        if ci>ind:  # continuation of previous statement (multi-line expr)
            if nodes: nodes[-1].text+=' '+s
            i+=1; continue
        if s=='{':
            i+=1; continue
        # if / else chain
        m=re.match(r'^(else\s+)?if\s*\((.*)$',s)
        if m:
            node=Node('if',s)
            # collect condition text possibly spanning lines
            txt=s; j=i
            while ')' not in txt or txt.count('(')>txt.count(')'):
                j+=1
                if j>=n: break
                txt+=' '+lines[j].strip()
            node.text=txt
            cm=re.match(r'^(?:else\s+)?if\s*\((.*)\)\s*\{?\s*$',txt)
            if cm: node.text=cm.group(1)
            # body
            j+=1
            if j<n and lines[j].strip()=='{':
                node.body,_=parse(lines,j+1,indent(lines[j+1]),True)
                # skip to closing brace
                k=j+1; depth=0
                while k<n:
                    depth+=lines[k].count('{')-lines[k].count('}')
                    if depth<=0 and lines[k].strip().startswith('}'): break
                    k+=1
                i=k+1
            else:
                if j<n:
                    node.body,_=parse(lines,j,indent(lines[j]))
                    # advance past body
                    k=j
                    while k<n and (indent(lines[k])>ind or (indent(lines[k])==indent(lines[j]) and k==j)):
                        k+=1
                    i=k
            # else?
            if i<n and lines[i].strip().startswith('else'):
                es=lines[i].strip()
                if es=='else' or es.startswith('else {'):
                    j=i+1
                    if j<n and lines[j].strip()=='{':
                        node.els,_=parse(lines,j+1,indent(lines[j+1]),True)
                        k=j+1; depth=0
                        while k<n:
                            depth+=lines[k].count('{')-lines[k].count('}')
                            if depth<=0 and lines[k].strip().startswith('}'): break
                            k+=1
                        i=k+1
                    else:
                        node.els,_=parse(lines,j,indent(lines[j]))
                        k=j
                        while k<n and indent(lines[k])>ind: k+=1
                        i=k
                elif es.startswith('else if'):
                    sub,_=parse(lines,i,ind)
                    node.els=sub
                    return_nodes=sub
                    nodes.append(node)
                    return nodes+sub,i
            nodes.append(node)
            continue
        if s.startswith('switch'):
            node=Node('switch',s); j=i
            while '{' not in lines[j]: j+=1
            k=j+1; depth=0
            while k<n:
                depth+=lines[k].count('{')-lines[k].count('}')
                if depth<=0 and lines[k].strip().startswith('}'): break
                k+=1
            # cases at indent of body
            bodyind=indent(lines[j+1])
            cases=[]
            t=j+1; cur=None
            while t<k:
                st=lines[t].strip()
                cm=re.match(r'^case\s+(.+?):\s*$',st)
                if cm:
                    cur=Node('case',cm.group(1)); cases.append(cur)
                elif st.startswith('default:'):
                    cur=Node('case','default'); cases.append(cur)
                else:
                    if cur is None:
                        cur=Node('case','?'); cases.append(cur)
                    cur.body.append(Node('stmt',st))
                t+=1
            node.body=cases
            nodes.append(node); i=k+1
            continue
        if s.startswith('goto'):
            nodes.append(Node('goto',s)); i+=1; continue
        if s.startswith('return'):
            nodes.append(Node('return',s)); i+=1; continue
        if s.startswith('case ') or s.startswith('default:'):
            i+=1; continue
        nodes.append(Node('stmt',s)); i+=1
    return nodes,i

# ---------- evaluation ----------
def tonum(e):
    e=e.strip()
    m=re.match(r'^-?(0x[0-9A-Fa-f]+|\d+)$',e)
    if m: return int(m.group(1),0) if not e.startswith('-') else -int(m.group(1),0)
    return None

class Ev:
    def __init__(self, op):
        self.op=op; self.env={}; self.out=[]; self.done=False; self.gotos=set()
    def subst(self,c):
        c=c.replace('(unsigned __int16)','').replace('(__int16)','').replace('(unsigned int)','').replace('(int)','')
        c=re.sub(r'\b(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b',r'\1',c)
        c=re.sub(r'\bv3\b','(%d)'%self.op,c)
        for _ in range(8):
            ch=False
            for k,v in self.env.items():
                if re.search(r'\b%s\b'%k,c):
                    c=re.sub(r'\b%s\b'%k,'(%s)'%v,c); ch=True
            if not ch: break
        return c
    def cond(self,c):
        c=self.subst(c).strip()
        if c in ('1',): return True
        if c in ('0',): return False
        try: return bool(eval(c,{'__builtins__':{}},{}))
        except Exception: return None
    def run(self,nodes):
        for nd in nodes:
            if self.done: return
            if nd.kind=='stmt':
                t=nd.text
                m=re.match(r'^(v\d+)\s*=\s*(.*);$',t)
                if m and m.group(1)!='v3':
                    rhs=self.subst(m.group(2)).strip()
                    # keep literal when computable
                    try: val=eval(rhs,{'__builtins__':{}},{}); rhs=str(val)
                    except Exception: pass
                    self.env[m.group(1)]=rhs
                    continue
                if t.startswith('v3 ='): continue
                self.out.append(t)
            elif nd.kind=='if':
                v=self.cond(nd.text)
                if v is True: self.run(nd.body)
                elif v is False:
                    if nd.els: self.run(nd.els)
                else:
                    self.out.append('<?COND %s>'%nd.text.strip())
                    self.run(nd.body)
            elif nd.kind=='switch':
                m=re.search(r'switch\s*\(\s*(?:\([^)]*\))?\s*(.+?)\s*\)',nd.text)
                sel=self.subst(m.group(1)) if m else None
                try: val=eval(sel,{'__builtins__':{}},{})
                except Exception: val=None
                got=None
                for c in nd.body:
                    lab=c.text
                    if lab=='default': continue
                    lv=tonum(self.subst(lab).strip())
                    if lv is None and lab.startswith("'"): lv=ord(lab[1])
                    if val is not None and lv==val: got=c; break
                if got is None:
                    for c in nd.body:
                        if c.text=='default': got=c; break
                if got is not None:
                    for st in got.body:
                        if st.kind=='stmt':
                            self.out.append(st.text)
            elif nd.kind=='goto':
                self.out.append(nd.text); self.done=True
            elif nd.kind=='return':
                self.out.append(nd.text); self.done=True
        return

def recover(path_lines_fn, fname, lo=0, hi=700):
    L=clean(path_lines_fn())
    nodes,_=parse(L)
    res={}
    for op in range(lo,hi):
        e=Ev(op); e.run(nodes)
        res[op]=[x for x in e.out if 'sub_722920' not in x]
    return res
