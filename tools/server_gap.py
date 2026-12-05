#!/usr/bin/env python3
"""Compare what the client can send against what the server actually handles.

The server rewrite needs a target, not a feeling.  For every id the client is
known to send (outgoing3.json), ask whether handlers register it.  The registry
is read from the running Bun server packages, so this cannot drift from the
code the way a hand-written list would.

Usage: python3 tools/server_gap.py [--json]
"""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVER = os.path.join(ROOT, 'server')


def registered() -> list[int]:
    code = (
        "import { sendableIds } from './src/handlers/index.ts';"
        "import './src/handlers/login.ts';"
        "import './src/handlers/misc.ts';"
        "import './src/handlers/market.ts';"
        "import './src/handlers/guild.ts';"
        "console.log(JSON.stringify(sendableIds()));"
    )
    bun = os.environ.get('BUN', '/tmp/node_modules/.bin/bun')
    r = subprocess.run([bun, '-e', code], cwd=SERVER, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f'bun failed:\n{r.stdout}\n{r.stderr}')
    return json.loads(r.stdout.strip().splitlines()[-1])


def main():
    out = json.load(open(os.path.join(ROOT, 'tools/outgoing3.json')))
    inc = json.load(open(os.path.join(ROOT, 'tools/incoming2.json')))
    reg = set(registered())
    # an id only needs a handler if the CLIENT sends it
    client_sends = sorted(int(k) for k in out)
    missing = [p for p in client_sends if p not in reg]
    handled = [p for p in client_sends if p in reg]
    # server-initiated ids: the server must be able to *send* them, not handle
    pushes = sorted(int(k) for k in inc)
    print(f'client can send : {len(client_sends)}')
    print(f'  handled by server: {len(handled)}')
    print(f'  NOT handled      : {len(missing)}')
    print()
    print('server can push (inbound ids), handled or not:')
    print(f'  inbound ids: {len(pushes)}')
    empty = [p for p in missing if not out[str(p)]['writes']]
    print()
    print(f'of the {len(missing)} unhandled, {len(empty)} are EMPTY-payload '
          f'(safe to answer with a bare ack):')
    print(' ', empty)
    if '--json' in sys.argv:
        json.dump({'missing': missing, 'empty': empty, 'handled': handled},
                  open(os.path.join(ROOT, 'tools/server_gap.json'), 'w'), indent=1)
        print('\nwrote tools/server_gap.json')
    return 0


if __name__ == '__main__':
    sys.exit(main())
