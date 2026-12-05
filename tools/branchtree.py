"""Interpret the Hex-Rays if-chain of a packet-id dispatch function and recover
exact (opcode -> action) pairs."""
import sys,re
sys.path.insert(0,'tools')
from annot import FUNCS,LINES

def get(fn):
    i,e,_,_=FUNCS[fn]
    return LINES[i:e]

def strip_comment(l):
    l=l.rstrip()
    if l.strip().startswith('//'): return None
    return l

def parse_block(lines, start, end):
    """parse statements into list of nodes: ('if',cond,thenbody,elsebody) ('stmt',text)"""
    i=start; out=[]
    while i<end:
        l=lines[i]
        s=l.strip()
        if not s: i+=1; continue
        if s=='{' or s=='}' or s.startswith('//'): i+=1; continue
        m=re.match(r'\}?\s*else\b',s)
        if m: break
        if s.startswith('if') or s.startswith('else if'):
            # find condition and brace
            j=i
            buf=s
            while '{' not in buf and j+1<end:
                j+=1; buf+=' '+lines[j].strip()
            cond=re.match(r'(?:else\s+)?if\s*\((.*)\)\s*\{',buf,re.S)
            condtxt=cond.group(1) if cond else '??'
            # then-body: from j+1 to matching }
            k=j+1; depth=1
            while k<end and depth>0:
                depth+=lines[k].count('{')-lines[k].count('}')
                if depth==0: break
                k+=1
            then=parse_block(lines,j+1,k)
            # else
            e=k+1; els=[]
            if e<end and lines[e].strip().startswith('}') and e<end:
                pass
            # look ahead for 'else'
            while e<end and (lines[e].strip()=='' ): e+=1
            if e<end and lines[e].strip().startswith('} else') or (e<end and lines[e].strip()=='}' and False):
                pass
            # simpler: re-scan from k for "else"
            m=e
            while m<end and lines[m].strip()=='': m+=1
            if m<end and lines[m].strip().startswith('} else') is False and m<end and lines[m].strip().split()[:1]==['else']:
                pass
            i=k+1
            out.append(('if',condtxt,then,None,k+1,e))
            continue
        out.append(('stmt',s))
        i+=1
    return out
