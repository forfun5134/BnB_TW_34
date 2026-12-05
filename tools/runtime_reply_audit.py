#!/usr/bin/env python3
"""Probe current handler defaults without sockets/DB; report risks, not approvals.

Only fields=[] with a mock session is exercised. No real-client state machine,
login success, persistent mutation or arbitrary input-path coverage is claimed.
--write records the snapshot; --check detects snapshot drift, NOT protocol safety.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT = ROOT / 'tools/runtime_reply_audit.json'
PROBE = r"""
import {registry} from './src/handlers/index.ts';
import './src/handlers/login.ts'; import './src/handlers/misc.ts';
import './src/handlers/market.ts'; import './src/handlers/guild.ts';
import {SIGNAL_ONLY} from './src/protocol/outgoing.ts';
const rows = [];
for (const [pid, handler] of [...registry].sort((a,b)=>a[0]-b[0])) {
  const sent = []; let closed = false; let error = null;
  const quiet = () => {};
  const ctx = { id:1, accountName:'', remote:'audit',
    send:(id, payload=new Uint8Array(0))=>sent.push({id, bytes:payload.length, hex:Buffer.from(payload).toString('hex')}),
    close:()=>{closed=true}, obs:{trace:quiet,info:quiet,warn:quiet,error:quiet,record:quiet} };
  try { handler([], ctx); } catch (e) { error = String(e); }
  rows.push({request:pid, sent, closed, error});
}
console.log(JSON.stringify({signalOnly:SIGNAL_ONLY, rows}));
"""


def audit():
    bun = next((p for p in ('bun', '/tmp/node_modules/.bin/bun',
                            os.path.expanduser('~/.bun/bin/bun')) if shutil.which(p)), None)
    if not bun:
        raise SystemExit('runtime_reply_audit.py: bun not found')
    result = subprocess.run([bun, '-e', PROBE], cwd=ROOT / 'server',
                            capture_output=True, text=True, check=True)
    probe = json.loads(result.stdout)
    inc = json.loads((ROOT / 'tools/incoming2.json').read_text())
    for row in probe['rows']:
        for reply in row['sent']:
            schema = inc.get(str(reply['id']))
            reply['recorded_fields'] = schema.get('fields') if schema else None
            flags = []
            if schema is None:
                flags.append('no-recovered-incoming-row')
            if reply['bytes'] == 0 and reply['id'] not in probe['signalOnly']:
                flags.append('empty-not-verified-signal')
            if schema and schema.get('fields') == ['stream'] and reply['bytes'] < 10:
                flags.append('too-short-for-smart-stream')
            reply['flags'] = flags
    return {'scope': 'mock session; empty decoded fields only; no protocol approval',
            'rows': probe['rows']}


def main():
    report = audit()
    errors = [r['request'] for r in report['rows'] if r['error']]
    flagged = [r for r in report['rows'] if any(s['flags'] for s in r['sent'])]
    print(f"default handler probes: {len(report['rows'])}; exceptions: {len(errors)}")
    print(f'flagged request ids: {len(flagged)}')
    for row in flagged:
        print(f"  {row['request']}: " + '; '.join(
            f"{s['id']} ({s['bytes']} bytes) {','.join(s['flags'])}" for s in row['sent'] if s['flags']))
    if '--write' in sys.argv:
        SNAPSHOT.write_text(json.dumps(report, indent=1, ensure_ascii=False) + '\n')
    if '--check' in sys.argv:
        if not SNAPSHOT.exists() or json.loads(SNAPSHOT.read_text()) != report:
            print('runtime reply snapshot changed; review before --write')
            return 1
        print('snapshot up to date (known risks remain; not a safety pass)')
    return bool(errors)


if __name__ == '__main__':
    raise SystemExit(main())
