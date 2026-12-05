#!/usr/bin/env python3
"""Address-resolution evidence only; never a payload or dispatch-attribution proof."""
import re
from reach_reads import FUNCS, resolve


def function_at(value, pattern, prefix):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        return False
    return resolve(int(value[len(prefix):], 16)) in FUNCS


def classify(outgoing=None, incoming=None):
    outgoing, incoming = outgoing or {}, incoming or {}
    out = ('function' if function_at(outgoing.get('at'), r'0x[0-9a-fA-F]+', '0x')
           else 'unresolved' if outgoing else 'absent')
    handler = incoming.get('handler')
    if function_at(handler, r'sub_[0-9a-fA-F]+', 'sub_'):
        inc = 'function'
    elif (isinstance(handler, str)
          and (handler == 'inline' or re.fullmatch(r'vtbl\+\d+', handler))
          and function_at(incoming.get('dispatcher'), r'0x[0-9a-fA-F]+', '0x')):
        inc = 'dispatcher-only'
    else:
        inc = 'unresolved' if incoming else 'absent'
    return {'out': out, 'in': inc}
