#!/usr/bin/env python3
"""Count, per packet id, how much we actually know - and say what is missing.

Coverage numbers are easy to inflate: a schema can be recorded while the id's
purpose, its gates, and the situations that trigger it are all unknown.  This
script grades each id on four independent axes and prints the ids that fail
each one, so "we know everything about X" is a checkable claim rather than a
feeling.

Axes
  1. schema    - a payload shape is recorded (client->server or server->client)
  2. site      - an address resolves to a function or an explicit dispatcher route
  3. purpose   - purpose.json has at least one string/state/gate for it
  4. handled   - the server has a handler (client->server) or a sender
                 (server->client)

Deliberately NOT graded: "is the schema correct".  That is the atlas audit and
verify_schema.py, which compare against the binary rather than against the
table.  Conflating the two is how the 63-id bug survived.
"""
import json, os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
os.chdir(ROOT)

out = json.load(open('tools/outgoing3.json'))
inc = json.load(open('tools/incoming2.json'))
pur = json.load(open('tools/purpose.json'))
from site_evidence import classify

# The live handler registry: the server is the source of truth for "handled".
js = ("import {registry} from './src/handlers/index.ts';"
      "import './src/handlers/login.ts';import './src/handlers/misc.ts';"
      "import './src/handlers/market.ts';import './src/handlers/guild.ts';"
      "console.log(JSON.stringify([...registry.keys()]))")
BUN = next((c for c in ('bun', '/tmp/node_modules/.bin/bun',
                        os.path.expanduser('~/.bun/bin/bun'))
           if shutil.which(c)), None)
if BUN is None:
    sys.exit('inventory.py: bun not found; install bun 1.4.5 or pass it on PATH')
r = subprocess.run([BUN, '-e', js], cwd='server', capture_output=True, text=True)
if r.returncode != 0:
    sys.exit(f'inventory.py: could not read the handler registry\n{r.stderr[-800:]}')
handled = {int(x) for x in json.loads(r.stdout.strip().splitlines()[-1])}

ids = sorted({int(k) for k in out} | {int(k) for k in inc})
rows = []
for pid in ids:
    k = str(pid)
    o, i = out.get(k), inc.get(k)
    p = pur.get(k) or {}
    # Any of: a literal string, a config/nation gate, a server state gate, a
    # stage vtable slot, or a callee that contributed one of those.  Empty
    # `via` entries are dropped by purpose.py, so their presence means real
    # evidence was inherited from a callee.
    purpose = any((p.get(d) or {}).get('strs') or (p.get(d) or {}).get('state')
                  or (p.get(d) or {}).get('slots') or (p.get(d) or {}).get('ver')
                  or (p.get(d) or {}).get('via') for d in ('in', 'out'))
    evidence = classify(o, i)
    direct = 'function' in evidence.values()
    routed = 'dispatcher-only' in evidence.values()
    rows.append({
        'id': pid,
        'dir': ('both' if o and i else 'out' if o else 'in'),
        'schema': bool(o or i),
        'site': direct or routed,
        'direct_site': direct,
        'site_evidence': evidence,
        'purpose': purpose,
        'handled': pid in handled,
    })

total = len(rows)
def count(key, **where):
    return sum(1 for r in rows
               if r[key] and all(r[w] == v for w, v in where.items()))

print(f'ids with any recovered data: {total}')
print(f'  direction: both {count("schema", dir="both")}, '
      f'out only {count("schema", dir="out")}, in only {count("schema", dir="in")}')
print(f'  has schema          {sum(r["schema"] for r in rows)}')
print(f'  site resolves       {sum(r["site"] for r in rows)} (includes dispatcher-only routes)')
print(f'  concrete function   {sum(r["direct_site"] for r in rows)}')
print('  dispatcher-only ids ' + ', '.join(str(r['id']) for r in rows
      if r['site'] and not r['direct_site']))
print(f'  has any purpose     {sum(r["purpose"] for r in rows)}')
print(f'  server handles it   {sum(r["handled"] for r in rows)}')
print()
print(f'id, schema, purpose and handler all present: '
      f'{sum(1 for r in rows if r["schema"] and r["purpose"] and r["handled"])}')

missing = [r['id'] for r in rows if not r['purpose']]
print(f'\nno purpose evidence at all ({len(missing)}):')
print(' ', ' '.join(map(str, missing)))

noinc = sorted({int(k) for k in out} - {int(k) for k in inc})
print(f'\nsent by the client but never observed as an incoming id ({len(noinc)}):')
print(' ', ' '.join(map(str, noinc)))

if '--json' in sys.argv:
    json.dump(rows, open('tools/inventory.json', 'w'), indent=0)
    print('\nwrote tools/inventory.json')
