// UDP server (TCP port+1 — evidence F09/F21/F20: server-peer endpoint = TCP server port+1).
// Handles: aux probe echo, peer control/update, direct gameplay, timestamp, F10 state.
// 【Server 決定】responses not evidenced stay un-answered: peer control (U02 external),
// gameplay authority (U04 external), relay envelope (U01). Probe response value `00 05` is
// structurally evidenced (F19/F24 consumer); login continuation `00 02` value/source evidenced
// (F20), timing external (U11) — sent only once the client's UDP endpoint is known AND its
// TCP session logged in.
import dgram from 'node:dgram';
import { parseDatagram, buildSegment } from '../net/udpFraming';
import {
  buildLoginContinue,
  buildProbeResponse,
  gameplayOpcode,
  parseUdpSegment,
} from '../protocol/udp';

export interface UdpState {
  socket: dgram.Socket;
  /** last seen UDP endpoint per source IP (for the login-continue decision). */
  endpoints: Map<string, { address: string; port: number }>;
  /** IPs whose TCP session logged in but `00 02` not yet sent. */
  pendingContinue: Set<string>;
  /** IPs already sent `00 02`. */
  continued: Set<string>;
}

export function startUdp(port: number): UdpState {
  const socket = dgram.createSocket('udp4');
  const state: UdpState = {
    socket,
    endpoints: new Map(),
    pendingContinue: new Set(),
    continued: new Set(),
  };
  socket.on('message', (msg, rinfo) => {
    const { segments, error } = parseDatagram(msg);
    state.endpoints.set(rinfo.address, { address: rinfo.address, port: rinfo.port });
    for (const body of segments) {
      const parsed = parseUdpSegment(body);
      switch (parsed.kind) {
        case 'probe':
          console.log(`[udp] probe from ${rinfo.address}:${rinfo.port} → echo 00 05`);
          socket.send(buildSegment(buildProbeResponse()), rinfo.port, rinfo.address);
          break;
        case 'peer-control':
          console.log(`[udp] peer-control sel=${parsed.selector} idx=${parsed.peerIndex} (no evidenced reply, U02)`);
          break;
        case 'peer-update':
          console.log(`[udp] peer-update slot=${parsed.slot}`);
          break;
        case 'direct':
          console.log(`[udp] direct slot=${parsed.slot} gameOp=${gameplayOpcode(parsed.gameBody)} (authority=U04, no reply)`);
          break;
        case 'timestamp':
          console.log('[udp] timestamp [04]');
          break;
        case 'state':
          console.log(
            `[udp] state36 player=${parsed.body.player} mode=${parsed.body.mode} attr=0x${parsed.body.attr.toString(16)} keys=${parsed.body.keys.join(',')}`,
          );
          break;
        default:
          console.log(`[udp] unknown segment len=${parsed.bytes.length} head=${Buffer.from(parsed.bytes.subarray(0, 8)).toString('hex')}`);
      }
    }
    if (error) console.log(`[udp] parse stop: ${error}`);
    // login continuation: TCP logged in AND endpoint known → send `00 02` once.
    maybeContinue(state, rinfo.address);
  });
  socket.bind(port, '0.0.0.0', () => {
    console.log(`[udp] listening 0.0.0.0:${port} (TCP port+1)`);
  });
  return state;
}

/** 【Server 決定】TCP login success for source IP: send `00 02` now if endpoint known, else defer. */
export function notifyLogin(state: UdpState, ip: string): void {
  if (state.continued.has(ip)) return;
  if (state.endpoints.has(ip)) {
    sendContinue(state, ip);
  } else {
    state.pendingContinue.add(ip);
    console.log(`[udp] login ok for ${ip} — no UDP endpoint yet, will send 00 02 on first datagram`);
  }
}

function maybeContinue(state: UdpState, ip: string): void {
  if (state.pendingContinue.has(ip) && !state.continued.has(ip)) sendContinue(state, ip);
}

function sendContinue(state: UdpState, ip: string): void {
  const ep = state.endpoints.get(ip);
  if (!ep) return;
  state.socket.send(buildSegment(buildLoginContinue()), ep.port, ep.address);
  state.continued.add(ip);
  state.pendingContinue.delete(ip);
  console.log(`[udp] sent login-continue 00 02 to ${ep.address}:${ep.port}`);
}
