import { config } from './config.ts';
import { Store } from './db/store.ts';
import { Observers } from './obs/log.ts';
import { Session } from './session.ts';
import './handlers/login.ts';
import './handlers/misc.ts';
import { registry } from './handlers/index.ts';
import { INCOMING } from './protocol/opcodes.ts';

const obs = new Observers();
const store = new Store(config.dbPath);

const sessions = new Set<Session>();
let totalConnections = 0;
let totalLogins = 0;

const server = Bun.listen<{ session?: Session }>({
  hostname: config.hostname,
  port: config.port,
  socket: {
    open(socket) {
      socket.data = {};
      const remote = `${socket.remoteAddress}:${socket.remotePort}`;
      const session = new Session(socket as never, store, obs, remote);
      socket.data.session = session;
      sessions.add(session);
      totalConnections++;
      obs.info(`#${session.id} connected from ${remote}`);
    },
    data(socket, chunk) {
      const session = socket.data?.session;
      if (!session) return;
      const before = session.state;
      session.socket.push(new Uint8Array(chunk));
      if (session.state !== before && session.state === 'authed') totalLogins++;
    },
    close(socket) {
      const session = socket.data?.session;
      if (!session) return;
      obs.info(`#${session.id} disconnected (${session.stats.received} in / ${session.stats.sent} out)`);
      session.close();
      sessions.delete(session);
    },
    error(socket, err) {
      const session = socket.data?.session;
      obs.warn(`#${session?.id ?? '?'} socket error: ${err.message}`);
    },
  },
});

/** Tiny HTTP status endpoint on port+1 so the sandbox preview has something to show. */
const http = Bun.serve({
  hostname: config.hostname,
  port: config.port + 1,
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === '/api/stats') {
      return Response.json({
        port: config.port,
        sessions: [...sessions].map((s) => ({
          id: s.id,
          remote: s.remote,
          state: s.state,
          account: s.accountName,
          ...s.stats,
        })),
        totalConnections,
        totalLogins,
        accounts: store.countAccounts(),
        packets: obs.counts(),
        unhandled: obs.unhandledIds(),
        unrouted: obs.unroutedByReason(),
        // Ids the receive table describes but we have no handler for: each one
        // is a possible "client waits forever" spot, so listing them beats
        // discovering them one at a time from a capture.
        pushGaps: Object.keys(INCOMING)
          .map(Number)
          .filter((p) => !registry.has(p))
          .sort((a, b) => a - b),
      });
    }
    if (url.pathname === '/api/events') {
      return Response.json({ events: obs.recent(Number(url.searchParams.get('n') ?? 100)) });
    }
    return new Response(PAGE, { headers: { 'content-type': 'text/html; charset=utf-8' } });
  },
});

const PAGE = `<!doctype html>
<meta charset="utf-8">
<title>BnB TW 3.4 dev server</title>
<style>
  body{font:14px/1.5 ui-monospace,monospace;background:#14161a;color:#d7dae0;margin:0;padding:24px}
  h1{font-size:18px;margin:0 0 16px}
  .row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
  .card{background:#1c1f26;border:1px solid #2a2f3a;border-radius:8px;padding:10px 14px}
  pre{background:#1c1f26;border:1px solid #2a2f3a;border-radius:8px;padding:12px;overflow:auto;max-height:60vh}
  b{color:#7fd1ff}
</style>
<h1>BnB TW 3.4 dev server</h1>
<div class="row" id="cards"></div>
<pre id="log">loading…</pre>
<script>
async function tick(){
  const s = await (await fetch('/api/stats')).json();
  document.getElementById('cards').innerHTML =
    '<div class="card">game port <b>'+s.port+'</b></div>'+
    '<div class="card">online <b>'+s.sessions.length+'</b></div>'+
    '<div class="card">accepted <b>'+s.totalConnections+'</b></div>'+
    '<div class="card">logins <b>'+s.totalLogins+'</b></div>'+
    '<div class="card">accounts <b>'+s.accounts+'</b></div>';
  const e = await (await fetch('/api/events?n=80')).json();
  document.getElementById('log').textContent = e.events.map(function(ev){
    return ev.at.slice(11,23)+' '+ev.direction.padEnd(6)+' '+(ev.pid!==undefined?'id='+ev.pid+' ':'')+
      (ev.message||'')+ (ev.fields&&ev.fields.length?' '+ev.fields.join(' '):'');
  }).join('\\n');
}
tick(); setInterval(tick, 1500);
</script>`;

obs.info(`BnB TW 3.4 server listening on ${config.hostname}:${config.port}`);
obs.info(`status page: http://${config.hostname}:${config.port + 1}/`);

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => {
    obs.info('shutting down');
    server.stop(true);
    http.stop(true);
    store.close();
    process.exit(0);
  });
}
