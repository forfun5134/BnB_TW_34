// Full-chain smoke using the server's own codec modules:
// Connect → login(2) → status0(4) → channel list(10) → cache9 (no reply) →
// select5(5) → redirect7(7) ⟶ reconnect → handshake → select6(6) → enter13(13)
import net from 'node:net';
import dgram from 'node:dgram';
import { buildSegment } from './src/net/udpFraming';
import { buildLoginContinue, buildProbeResponse } from './src/protocol/udp';
import { buildFrame, parseFrame } from './src/net/framing';
import {
  Reader,
  concat,
  decodeBlob,
  decodeString,
  encodeBlob,
  encodeKeyedString,
  encodeString,
  readScalar,
  writeScalar,
} from './src/net/fieldCodec';

const HOST = '127.0.0.1';
const PORT = 3838;

interface Seen {
  opcodes: number[]; notes: string[];
  roomKey?: number; roomValue?: number;
  snapshotSlots: number[];
  /** slot → playerKey seen in S→C 103 (stable per membership, r90). */
  keysBySlot: Map<number, number>;
}

function makeConnectReply(): Uint8Array {
  const parts = [
    writeScalar(0, 1, 0), writeScalar(34, 2, 0), writeScalar(34, 2, 0),
    writeScalar(0x12, 4, 0), encodeString('CA', 0), writeScalar(0, 1, 0),
    writeScalar(0, 4, 0), writeScalar(0, 1, 0), encodeString('CA', 0),
    writeScalar(1, 4, 0),
  ];
  return concat(parts);
}
const ACCOUNT = `smoke${Date.now() % 1000000}`;
const ACCOUNT2 = `smoke2${Date.now() % 1000000}`;
function makeLogin2(): Uint8Array {
  return concat([
    writeScalar(2, 2, 2), writeScalar(1, 1, 2),
    encodeKeyedString(ACCOUNT2, 0x11223344, 2), encodeKeyedString('pw2', 0x44332211, 2),
    writeScalar(0, 16, 2), writeScalar(0x1020304, 4, 2), writeScalar(0, 4, 2),
  ]);
}
function makeCreate80(): Uint8Array {
  return concat([writeScalar(80, 2, 2), writeScalar(1, 1, 2), writeScalar(12, 1, 2), writeScalar(0x1234, 4, 2)]);
}
function makePrepare83(password: string = 'roompw'): Uint8Array {
  return concat([writeScalar(83, 2, 2), encodeString('My Room', 2), encodeString(password, 2), writeScalar(2, 1, 2), writeScalar(5, 1, 2)]);
}
function makeDetail86(key: number): Uint8Array {
  // C→S 86 room-detail request: u16 roomListKey only (4D3BA3 single-flight form)
  return concat([writeScalar(86, 2, 2), writeScalar(key, 2, 2)]);
}
function makeAutoJoin77(): Uint8Array {
  // C→S 77 auto-join: u8 count, count×u8 choice, u8 joinType (4E86E4, flag 8 variant)
  return concat([writeScalar(77, 2, 2), writeScalar(1, 1, 2), writeScalar(3, 1, 2), writeScalar(8, 1, 2)]);
}
function makeReady85(ready: number): Uint8Array {
  return concat([writeScalar(85, 2, 2), writeScalar(ready, 1, 2), writeScalar(0x12345678, 4, 2)]);
}
function makeStart93(): Uint8Array {
  return concat([
    writeScalar(93, 2, 2),
    writeScalar(0, 4, 2), writeScalar(0, 4, 2), writeScalar(0, 1, 2),
    writeScalar(0, 4, 2), writeScalar(1, 1, 2),
    writeScalar(0xabcdef, 4, 2), // stamp (no conditional tail)
  ]);
}
function makeSpawn126(a: number, b: number, slot: number, c: number): Uint8Array {
  // C→S Game spawn notice — 4×u8 (720A40); sent only after 137 set +14708≠0 (C37)
  return concat([
    writeScalar(126, 2, 2),
    writeScalar(a, 1, 2), writeScalar(b, 1, 2), writeScalar(slot, 1, 2), writeScalar(c, 1, 2),
  ]);
}
function makeCharSel87(nibble: number): Uint8Array {
  return concat([writeScalar(87, 2, 2), writeScalar((0 << 4) | (nibble & 0xf), 1, 2)]);
}
function makeCharSel88(selection: number): Uint8Array {
  return concat([writeScalar(88, 2, 2), writeScalar(0, 1, 2), writeScalar(selection, 1, 2)]);
}
function makeSlotToggle90(roomSlot: number, flags: number): Uint8Array {
  return concat([writeScalar(90, 2, 2), writeScalar(((roomSlot & 0xf) << 4) | (flags & 0xf), 1, 2)]);
}
function makeLadder120(): Uint8Array {
  return concat([writeScalar(120, 2, 2)]); // C→S LadderWait request (empty)
}
function makeLadder121(): Uint8Array {
  return concat([writeScalar(121, 2, 2)]); // C→S LadderCancel request (empty)
}
function makeListQuery32(): Uint8Array {
  // C→S 32: u8 count + count×(str,u8,u32) — one entry, sub_5CB203 shape
  return concat([
    writeScalar(32, 2, 2), writeScalar(1, 1, 2),
    encodeString('room-1', 2), writeScalar(1, 1, 2), writeScalar(0x100, 4, 2),
  ]);
}
function makeSettleAck151(): Uint8Array {
  return concat([writeScalar(151, 2, 2)]); // C→S Prepare-entered announce (empty)
}
function makeReturnReq156(): Uint8Array {
  return concat([
    writeScalar(156, 2, 2), writeScalar(1, 2, 2), writeScalar(0, 2, 2), writeScalar(0, 2, 2),
  ]);
}
function makeState326(): Uint8Array {
  return concat([writeScalar(326, 2, 2), writeScalar(1, 1, 2), writeScalar(2, 1, 2)]);
}
function makeListAck363(): Uint8Array {
  // C→S 363: u32 len + blob (empty exchange)
  return concat([writeScalar(363, 2, 2), writeScalar(0, 4, 2)]);
}
function makeBackSquare368(): Uint8Array {
  return concat([writeScalar(368, 2, 2)]); // C→S return-to-Square notice (empty)
}
function makeKick91(targetKey: number): Uint8Array {
  return concat([
    writeScalar(91, 2, 2), writeScalar(targetKey >>> 0, 4, 2), writeScalar(0, 1, 2),
  ]);
}
function makeVote92(targetKey: number, agree: number): Uint8Array {
  return concat([
    writeScalar(92, 2, 2), writeScalar(targetKey >>> 0, 4, 2), writeScalar(agree, 1, 2),
  ]);
}
function makeLeave78(): Uint8Array {
  return concat([writeScalar(78, 2, 2)]);
}
function makeMapChange86(): Uint8Array {
  return concat([writeScalar(86, 2, 2), writeScalar(0x55, 2, 2), writeScalar(3, 4, 2)]);
}
function makeJoin76(key: number, value: number): Uint8Array {
  return concat([
    writeScalar(76, 2, 2), writeScalar(key, 2, 2), writeScalar(value, 4, 2),
    encodeString('roompw', 2), writeScalar(1, 1, 2), writeScalar(3, 1, 2),
  ]);
} // fresh account → status 0 (first-login creates)
function makeLogin(): Uint8Array {
  return concat([
    writeScalar(2, 2, 2), writeScalar(1, 1, 2),
    encodeKeyedString(ACCOUNT, 0x11223344, 2), encodeKeyedString('pw', 0x44332211, 2),
    writeScalar(0, 16, 2), writeScalar(0x1020304, 4, 2), writeScalar(0, 4, 2),
  ]);
}
function makeCache9(): Uint8Array {
  return concat([writeScalar(9, 2, 2), writeScalar(0xcafebabe, 4, 2)]);
}
function makeSelect5(): Uint8Array {
  return concat([writeScalar(5, 2, 2), writeScalar(1, 1, 2), writeScalar(0, 4, 2)]);
}
function makeSelect6(account: string = ACCOUNT): Uint8Array {
  return concat([
    writeScalar(6, 2, 2), writeScalar(1, 1, 2), encodeString(account, 2),
    writeScalar(0x11223344, 4, 2), writeScalar(0, 4, 2),
    writeScalar(0, 1, 2), writeScalar(0, 4, 2), writeScalar(0, 4, 2),
  ]);
}

class Peer {
  buf = new Uint8Array(0);
  kind: 'connect' | 'base' = 'connect';
  seen: Seen = { opcodes: [], notes: [], snapshotSlots: [], keysBySlot: new Map() };
  /** our TX counter (client T, init 40) and our RX counter (client R, init 40). */
  T = 40;
  R = 40;
  static readonly S = 0x12;

  feed(d: Uint8Array): void {
    const b = new Uint8Array(this.buf.length + d.length);
    b.set(this.buf, 0); b.set(d, this.buf.length); this.buf = b;
    for (;;) {
      let parsed;
      try {
        parsed = parseFrame(this.kind, this.kind === 'connect' ? 0 : 3, this.buf, this.R);
      } catch (err) {
        this.seen.notes.push(`FRAME ERROR ${err}`);
        return;
      }
      if (!parsed) return;
      const { bodyFieldCoded, total } = parsed.frame;
      this.buf = this.buf.subarray(total);
      const r = new Reader(bodyFieldCoded);
      const opcode = readScalar(r, this.kind === 'connect' ? 1 : 2, this.kind === 'connect' ? 0 : 3);
      this.seen.opcodes.push(opcode);
      if (this.kind === 'connect') {
        this.seen.notes.push(`connect reply opcode=${opcode}`);
        // stay in connect for TX until we send our reply; RX flips in send()
      } else if (opcode === 4) {
        this.seen.notes.push(`login status=${readScalar(r, 1, 3)}`);
      } else if (opcode === 10) {
        const updated = readScalar(r, 1, 3);
        const envSize = readScalar(r, 4, 3);
        const blob = bodyFieldCoded.subarray(r.pos);
        const env = decodeBlob(blob, 3);
        const n = env[1] | (env[2] << 8) | (env[3] << 16) | (env[4] << 24);
        const count = env[6] | (env[7] << 8);
        const r2 = new Reader(env);
        r2.pos = 8; // after 0x18 | u32le n | mode | u16le count
        const names: string[] = [];
        for (let i = 0; i < count; i++) {
          const nl = r2.pos;
          const nameLen = env[nl] | (env[nl + 1] << 8) | (env[nl + 2] << 16) | ((env[nl + 3] << 24) >>> 0); // str32 = u32le
          r2.pos += 4;
          const bytes = r2.take(nameLen);
          names.push(new TextDecoder().decode(bytes));
          r2.pos += 2 + 1 + 1 + 2 + 4 + 2 + 2 + 2; // v0..v11 = 16 bytes
        }
        this.seen.notes.push(`channel10 updated=${updated} envSize=${envSize} magic=0x${env[0].toString(16)} mode=${env[5]} count=${count} names=[${names.join(',')}]`);
      } else if (opcode === 7) {
        const result = readScalar(r, 1, 3);
        const sel = readScalar(r, 1, 3);
        const ord = readScalar(r, 4, 3);
        const ip = readScalar(r, 4, 3);
        const port = readScalar(r, 2, 3);
        this.seen.notes.push(`redirect7 result=${result} selector=${sel} ordinal=${ord} ip=${(ip >>> 24) & 0xff}.${(ip >>> 16) & 0xff}.${(ip >>> 8) & 0xff}.${ip & 0xff} port=${port} rem=${r.remaining}`);
      } else if (opcode === 13) {
        this.seen.notes.push(`enter13 packed=${readScalar(r, 1, 3)} option=${readScalar(r, 1, 3)} a=${readScalar(r, 1, 3)} b=${readScalar(r, 1, 3)} rem=${r.remaining}`);
      } else if (opcode === 82) {
        const result = readScalar(r, 1, 3);
        if (result === 0) {
          this.seen.roomKey = readScalar(r, 2, 3);
          this.seen.roomValue = readScalar(r, 4, 3);
          const a = readScalar(r, 1, 3), b = readScalar(r, 1, 3), fi = readScalar(r, 1, 3);
          this.seen.notes.push(`create82 result=0 key=${this.seen.roomKey} value=0x${(this.seen.roomValue ?? 0).toString(16)} attrs=${a},${b},${fi} rem=${r.remaining}`);
        } else this.seen.notes.push(`create82 result=${result}`);
      } else if (opcode === 83) {
        const result = readScalar(r, 1, 3);
        if (result === 0) {
          const fi = readScalar(r, 1, 3), key = readScalar(r, 2, 3), b = readScalar(r, 1, 3), a = readScalar(r, 1, 3);
          this.seen.notes.push(`join83 result=0 fireIcon=${fi} key=${key} attrs=${b},${a} rem=${r.remaining}`);
        } else this.seen.notes.push(`join83 result=${result}`);
      } else if (opcode === 103) {
        const slot = readScalar(r, 1, 3);
        const pkey = readScalar(r, 4, 3);
        this.seen.keysBySlot.set(slot, pkey);
        const ji = readScalar(r, 1, 3);
        readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3); // attrA attrB unassigned
        if (ji !== 0) readScalar(r, 1, 3);
        readScalar(r, 2, 3); readScalar(r, 1, 3); // slotBits blob[3]
        const nameLen = readScalar(r, 2, 3);
        const nameBytes = r.take(nameLen);
        // content blob-decode (degree 3)
        const dec = new Uint8Array(nameBytes.length);
        { let src = 0, dst = 0;
          while (src < nameBytes.length) {
            const chunk = nameBytes.length - src >= 4 ? 4 : nameBytes.length - src >= 2 ? 2 : 1;
            let be = 0;
            for (let i = 0; i < chunk; i++) be = ((be << 8) | nameBytes[src + i]) >>> 0;
            const mask = chunk === 4 ? 0x96ca5395 : chunk === 2 ? 0xa569 : 0x5a;
            const x = (be ^ mask) >>> 0;
            for (let i = chunk - 1; i >= 0; i--) dec[dst + i] = (x >>> (8 * i)) & 0xff;
            src += chunk; dst += chunk;
          } }
        const name = new TextDecoder().decode(dec);
        this.seen.snapshotSlots.push(slot);
        this.seen.notes.push(`setplayer103 slot=${slot} key=0x${pkey.toString(16)} joinInd=${ji} name="${name}"`);
      } else if (opcode === 112) {
        const pkey = readScalar(r, 4, 3);
        const text = decodeString(r, 3);
        this.seen.notes.push(`banprompt112 key=0x${pkey.toString(16)} text="${text}" rem=${r.remaining}`);
      } else if (opcode === 113) {
        const subtype = readScalar(r, 1, 3);
        const text = subtype === 2 || subtype === 3 || subtype === 5 ? decodeString(r, 3) : '';
        this.seen.notes.push(`banresult113 subtype=${subtype} text="${text}" rem=${r.remaining}`);
      } else if (opcode === 104) {
        const slot = readScalar(r, 1, 3);
        const pkey = readScalar(r, 4, 3);
        const kicked = readScalar(r, 1, 3);
        this.seen.notes.push(`remove104 slot=${slot} key=0x${pkey.toString(16)} kicked=${kicked} rem=${r.remaining}`);
      } else if (opcode === 107) {
        const b1 = readScalar(r, 1, 3), attrB = readScalar(r, 1, 3), b3 = readScalar(r, 1, 3);
        this.seen.notes.push(`charsel107 slot=${b1 >> 4} nibble=${b1 & 0xf} attrB=${attrB} other=${b3 >> 4} rem=${r.remaining}`);
      } else if (opcode === 108) {
        const slot = readScalar(r, 1, 3), sel = readScalar(r, 1, 3), tr = readScalar(r, 1, 3);
        this.seen.notes.push(`charsel108 slot=${slot} selection=${sel} trailing=${tr} rem=${r.remaining}`);
      } else if (opcode === 109) {
        const b = readScalar(r, 1, 3);
        this.seen.notes.push(`slottoggle109 slot=${b >> 4} flags=0x${(b & 0xf).toString(16)} rem=${r.remaining}`);
      } else if (opcode === 105) {
        const slot = readScalar(r, 1, 3);
        const bits01 = readScalar(r, 2, 3);
        const bits2 = readScalar(r, 1, 3);
        const attrB = readScalar(r, 1, 3);
        this.seen.notes.push(`slotupd105 slot=${slot} bits0=${(bits01 & 0xff).toString(16)} bits2=${bits2} attrB=${attrB} rem=${r.remaining}`);
      } else if (opcode === 114) {
        this.seen.notes.push(`startack114 result=${readScalar(r, 1, 3)} rem=${r.remaining}`);
      } else if (opcode === 231) {
        const law = readScalar(r, 1, 3), x = readScalar(r, 2, 3), tail = readScalar(r, 1, 3);
        this.seen.notes.push(`pwdresult231 law=${law} x=${x} tail=${tail} rem=${r.remaining}`);
      } else if (opcode === 120) {
        this.seen.notes.push(`ladderwait120 rem=${r.remaining}`);
      } else if (opcode === 121) {
        this.seen.notes.push(`laddercancel121 rem=${r.remaining}`);
      } else if (opcode === 322) {
        const len = readScalar(r, 4, 3);
        r.take(len);
        this.seen.notes.push(`listdata322 len=${len} rem=${r.remaining}`);
      } else if (opcode === 151) {
        const prefix: number[] = [];
        for (let i = 0; i < 5; i++) prefix.push(readScalar(r, 1, 3));
        const kinds: number[] = [];
        for (let i = 0; i < 8; i++) {
          const kind = readScalar(r, 1, 3);
          kinds.push(kind);
          if (kind === 1) {
            readScalar(r, 4, 3); // skipped u32
            readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3);
            readScalar(r, 4, 3); readScalar(r, 1, 3); readScalar(r, 4, 3);
            readScalar(r, 2, 3); readScalar(r, 2, 3); readScalar(r, 2, 3);
            readScalar(r, 1, 3); readScalar(r, 1, 3); // f108, f112 (cfg8)
            readScalar(r, 2, 3); readScalar(r, 2, 3); readScalar(r, 4, 3);
            readScalar(r, 1, 3); // f128 (cfg30); cfg58=0 → absent
          } else if (kind === 2) {
            readScalar(r, 4, 3);
            readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3);
            readScalar(r, 2, 3);
          } else if (kind !== 0) {
            this.seen.notes.push(`settle151 BAD kind=${kind}`);
            break;
          }
        }
        const tails: number[] = [];
        for (let i = 0; i < 8; i++) {
          if (kinds[i] === 1) tails.push(readScalar(r, 1, 3));
          else tails.push(-1);
        }
        this.seen.notes.push(
          `settle151 prefix=[${prefix.join(',')}] kinds=[${kinds.join(',')}] tails=[${tails.join(',')}] rem=${r.remaining}`,
        );
      } else if (opcode === 156) {
        const attr = readScalar(r, 1, 3);
        this.seen.notes.push(`return156 attr=${attr} rem=${r.remaining}`);
      } else if (opcode === 111) {
        const prop = readScalar(r, 2, 3);
        const idx = readScalar(r, 4, 3);
        this.seen.notes.push(`mapupd111 prop=0x${prop.toString(16)} idx=${idx} rem=${r.remaining}`);
      } else if (opcode === 115) {
        const rc = readScalar(r, 4, 3);
        const mni = readScalar(r, 2, 3);
        const mapText = decodeString(r, 3);
        const ms = readScalar(r, 4, 3);
        const a = readScalar(r, 1, 3), b = readScalar(r, 1, 3);
        const count = readScalar(r, 1, 3);
        const slots: number[] = [];
        for (let i = 0; i < count; i++) {
          slots.push(readScalar(r, 1, 3));
          readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3); readScalar(r, 1, 3);
          readScalar(r, 4, 3);
        }
        const hasEv = readScalar(r, 1, 3);
        this.seen.notes.push(`mapsync115 rc=0x${rc.toString(16)} nameIdx=${mni} text="${mapText}" sel=${ms} attrs=${a},${b} count=${count} slots=[${slots.join(',')}] hasEvent=${hasEv} rem=${r.remaining}`);
      } else if (opcode === 137) {
        readScalar(r, 4, 3); // clockArgument
        const token = readScalar(r, 4, 3);
        const timerA = readScalar(r, 4, 3), timerB = readScalar(r, 4, 3);
        const tick = readScalar(r, 1, 3);
        const ip = readScalar(r, 4, 3), port = readScalar(r, 2, 3);
        const attr = readScalar(r, 1, 3);
        let presentCount = 0;
        for (let i = 0; i < 10; i++) {
          const present = readScalar(r, 1, 3);
          if (present) {
            presentCount++;
            readScalar(r, 4, 3); readScalar(r, 2, 3);
            readScalar(r, 4, 3); readScalar(r, 2, 3);
            readScalar(r, 4, 3); readScalar(r, 2, 3);
          }
        }
        this.seen.notes.push(`start137 token=0x${token.toString(16)} timer=${timerA}/${timerB} tick=${tick} udp=${(ip >>> 24) & 0xff}.${(ip >>> 16) & 0xff}.${(ip >>> 8) & 0xff}.${ip & 0xff}:${port} attr=${attr} present=${presentCount}/10 rem=${r.remaining}`);
      } else if (opcode === 94) {
        const title = decodeString(r, 3);
        const pass = decodeString(r, 3);
        const opt = readScalar(r, 1, 3);
        const typ = readScalar(r, 1, 3);
        this.seen.notes.push(`roominfo94 title="${title}" password="${pass}" option=${opt} type=${typ} rem=${r.remaining}`);
      } else if (opcode === 84) {
        const result = readScalar(r, 1, 3);
        if (result === 0) {
          const k = readScalar(r, 2, 3);
          readScalar(r, 4, 3); // value (client reads but does not use)
          const attrB = readScalar(r, 1, 3), attrA = readScalar(r, 1, 3);
          this.seen.notes.push(`findempty84 result=0 key=${k} attrs=${attrB},${attrA} rem=${r.remaining}`);
        } else {
          this.seen.notes.push(`findempty84 result=${result} rem=${r.remaining}`);
        }
      } else if (opcode === 86) {
        const valid = readScalar(r, 1, 3);
        if (valid !== 0) {
          const slots: number[] = [];
          for (let i = 0; i < 8; i++) {
            if (readScalar(r, 1, 3)) {
              readScalar(r, 1, 3); // attr
              decodeString(r, 3); // playerText
              readScalar(r, 2, 3); readScalar(r, 1, 3); readScalar(r, 1, 3);
              slots.push(i);
            }
          }
          const tail = readScalar(r, 4, 3);
          this.seen.notes.push(`detail86 valid=1 slots=[${slots.join(',')}] tail=${tail} rem=${r.remaining}`);
        } else {
          this.seen.notes.push(`detail86 valid=0 rem=${r.remaining}`);
        }
      } else if (opcode === 118) {
        const subtype = readScalar(r, 1, 3);
        const wv = subtype === 0 || subtype === 1 ? readScalar(r, 2, 3) : -1;
        this.seen.notes.push(`banchief118 subtype=${subtype} warning=${wv} rem=${r.remaining}`);
      } else if (opcode === 119) {
        this.seen.notes.push(`bancause119 reason=${readScalar(r, 1, 3)} rem=${r.remaining}`);
      } else {
        this.seen.notes.push(`opcode ${opcode} rem=${r.remaining}`);
      }
      this.R = (this.R + 3) >>> 0;
    }
  }

  send(sock: net.Socket, body: Uint8Array): void {
    const kind = this.kind;
    const degree = kind === 'connect' ? 0 : 2;
    const prefixByte = kind === 'connect'
      ? 0x11 // first C→S byte (T=40): ((s+231)^(192+40)) = 0x11
      : (((Peer.S + 231) ^ (192 + this.T)) & 0xff);
    const wire = buildFrame(kind, degree, body, prefixByte, this.T);
    sock.write(wire);
    this.T = (this.T + 3) >>> 0;
    // server flips to Base framing upon consuming our Connect reply — switch too
    if (kind === 'connect') this.kind = 'base';
  }
}



function dial(): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ port: PORT, host: HOST });
    sock.once('connect', () => resolve(sock));
    sock.once('error', reject);
  });
}

// --- r102 (C132–C135): title / chat / slot / market -----------------------------
function makeTitle94(title: string): Uint8Array {
  // C→S 94 title-only change (chat cmd 27 "/rt"+"/방제"): str title
  return concat([writeScalar(94, 2, 2), encodeString(title, 2)]);
}
function makeChat97(text: string): Uint8Array {
  // C→S 97 chat message: str text (rate limit is client-side)
  return concat([writeScalar(97, 2, 2), encodeString(text, 2)]);
}
function makeSlotCfg89(): Uint8Array {
  // C→S 89 Prepare slot config: u8×4 (roomValue, param, flag, slotValue)
  return concat([writeScalar(89, 2, 2), writeScalar(1, 1, 2), writeScalar(4, 1, 2), writeScalar(1, 1, 2), writeScalar(3, 1, 2)]);
}
function makePractice96(): Uint8Array {
  // C→S 96 Practice slot toggle: u8 slot, u8 flag
  return concat([writeScalar(96, 2, 2), writeScalar(3, 1, 2), writeScalar(1, 1, 2)]);
}
function makeMarket98(state: number): Uint8Array {
  // C→S 98 UserMarket state announce: u8 0/1
  return concat([writeScalar(98, 2, 2), writeScalar(state, 1, 2)]);
}

// --- r103 (C136–C139): user page / item state / exchange / dialogs --------------
function makeUserPage64(index: number): Uint8Array {
  // C→S 64 CUserMap list-A page request: u16 index
  return concat([writeScalar(64, 2, 2), writeScalar(index, 2, 2)]);
}
function makeUserPage79(index: number): Uint8Array {
  // C→S 79 CUserMap list-B page request: u16 index
  return concat([writeScalar(79, 2, 2), writeScalar(index, 2, 2)]);
}
function makeItemState99(): Uint8Array {
  // C→S 99 slot item-state list: u8 slot, u16 n, n×(u32×3)
  return concat([
    writeScalar(99, 2, 2), writeScalar(2, 1, 2), writeScalar(1, 2, 2),
    writeScalar(7, 4, 2), writeScalar(8, 4, 2), writeScalar(9, 4, 2),
  ]);
}
function makeExchange100(kind: number): Uint8Array {
  // C→S 100 CExchangeStage action: u8 kind
  return concat([writeScalar(100, 2, 2), writeScalar(kind, 1, 2)]);
}
function makeShopPass101(text: string): Uint8Array {
  // C→S 101 shop pass-check submission: str
  return concat([writeScalar(101, 2, 2), encodeString(text, 2)]);
}
function makeMyPage103(): Uint8Array {
  // C→S 103 CMyPageDialog command: u8×2
  return concat([writeScalar(103, 2, 2), writeScalar(1, 1, 2), writeScalar(2, 1, 2)]);
}
function makeAdminPopup104(): Uint8Array {
  // C→S 104 CAdminPopupDlg option: u16 seq, u32 value, u8 option
  return concat([
    writeScalar(104, 2, 2), writeScalar(3, 2, 2),
    writeScalar(0x11223344, 4, 2), writeScalar(1, 1, 2),
  ]);
}
function makeUserRestrict105(): Uint8Array {
  // C→S 105 CUserRestrictDlg Enter/OK: str, u16, u8, str, u8
  return concat([
    writeScalar(105, 2, 2), encodeString('restrict-a', 2),
    writeScalar(5, 2, 2), writeScalar(1, 1, 2),
    encodeString('restrict-b', 2), writeScalar(0, 1, 2),
  ]);
}
// --- r104 builders (C140–C143): chat variants / registration / low-freq -------
function makeChatBatch16(): Uint8Array {
  // C→S 16 batch/submit: u8 n + n×str
  return concat([
    writeScalar(16, 2, 2), writeScalar(1, 1, 2), encodeString('batch item', 2),
  ]);
}
function makeChatChannel47(): Uint8Array {
  // C→S 47 channel-mode submit: u32 channel + u8 n + n×str
  return concat([
    writeScalar(47, 2, 2), writeScalar(3, 4, 2),
    writeScalar(1, 1, 2), encodeString('channel text', 2),
  ]);
}
function makeDirected20(): Uint8Array {
  // C→S 20 directed submit: str target + str text
  return concat([
    writeScalar(20, 2, 2), encodeString('bob', 2), encodeString('psst', 2),
  ]);
}
function makeAsk22(): Uint8Array {
  // C→S 22 AskExchange row button: u8 code + str name
  return concat([
    writeScalar(22, 2, 2), writeScalar(1, 1, 2), encodeString('carol', 2),
  ]);
}
function makeStageReq68(): Uint8Array {
  // C→S 68 one-shot pending request: str
  return concat([writeScalar(68, 2, 2), encodeString('where-is-bob', 2)]);
}
function makeStageCode71(): Uint8Array {
  // C→S 71: u8
  return concat([writeScalar(71, 2, 2), writeScalar(4, 1, 2)]);
}
function makeRegister4(): Uint8Array {
  // C→S 4 registration submit (mode-led TW shape): u8 mode + str id + u8 flag
  return concat([
    writeScalar(4, 2, 2), writeScalar(0, 1, 2),
    encodeString('newbie', 2), writeScalar(0, 1, 2),
  ]);
}
function makeIdCheck34(): Uint8Array {
  // C→S 34 id pre-check: u8 which + str id
  return concat([
    writeScalar(34, 2, 2), writeScalar(1, 1, 2), encodeString('newbie', 2),
  ]);
}
function makeRegister35(): Uint8Array {
  // C→S 35 PTW submit: str×5 + u8 + str×2
  return concat([
    writeScalar(35, 2, 2),
    ...['a', 'b', 'c', 'd', 'e'].map((s) => encodeString(s, 2)),
    writeScalar(0, 1, 2), encodeString('srv-1', 2), encodeString('srv-2', 2),
  ]);
}
function makeRegister36(): Uint8Array {
  // C→S 36: str + str + u8
  return concat([
    writeScalar(36, 2, 2), encodeString('u', 2), encodeString('v', 2),
    writeScalar(1, 1, 2),
  ]);
}
function makeFindPassword45(): Uint8Array {
  // C→S 45 find-password: str×3 (TW flag(64)=0 → plain middle str)
  return concat([
    writeScalar(45, 2, 2), encodeString('acct', 2),
    encodeString('pw', 2), encodeString('hint', 2),
  ]);
}
function makePermission39(): Uint8Array {
  // C→S 39: u8(0)
  return concat([writeScalar(39, 2, 2), writeScalar(0, 1, 2)]);
}
function makeJump12(): Uint8Array {
  // C→S 12 empty jump confirm
  return writeScalar(12, 2, 2);
}
function makeTimeSync13(): Uint8Array {
  // C→S 13 time sync: u32×3 (cfg(53)=0 TW → no 4th u32)
  return concat([
    writeScalar(13, 2, 2), writeScalar(111, 4, 2),
    writeScalar(222, 4, 2), writeScalar(333, 4, 2),
  ]);
}
function makeLane74(): Uint8Array {
  // C→S 74: u8 + u8
  return concat([
    writeScalar(74, 2, 2), writeScalar(5, 1, 2), writeScalar(6, 1, 2),
  ]);
}
// --- r105 builders (C144–C146): crash/profile/lobby/cache commands -----------
function makeCrashInfo7(): Uint8Array {
  return concat([writeScalar(7, 2, 2), encodeString('CA_Crash_info', 2)]);
}
function makeCrashChunk8(): Uint8Array {
  // kind=1 data chunk: u8 + u32 + blob
  return concat([
    writeScalar(8, 2, 2), writeScalar(1, 1, 2),
    writeScalar(4, 4, 2), encodeBlob(new Uint8Array([9, 8, 7, 6]), 2),
  ]);
}
function makeSystemInfo11(): Uint8Array {
  return concat([
    writeScalar(11, 2, 2), writeScalar(1, 1, 2),
    ...['os', 'cpu', 'gpu', 'mem', 'net'].map((s) => encodeString(s, 2)),
    writeScalar(100, 4, 2), writeScalar(250, 4, 2),
  ]);
}
function makeNexonClub29(): Uint8Array {
  return concat([writeScalar(29, 2, 2), encodeString('club-id', 2), encodeString('pw', 2)]);
}
function makeServerList37(): Uint8Array {
  return concat([
    writeScalar(37, 2, 2), writeScalar(1, 1, 2), writeScalar(1, 1, 2),
    encodeString('tw-server', 2), writeScalar(7, 4, 2),
    writeScalar(1, 1, 2), writeScalar(34, 4, 2),
  ]);
}
function makeQuest43(): Uint8Array {
  return concat([
    writeScalar(43, 2, 2), writeScalar(1, 1, 2),
    writeScalar(501, 4, 2), writeScalar(2, 4, 2),
  ]);
}
function makeQuest44(): Uint8Array {
  return concat([
    writeScalar(44, 2, 2), writeScalar(0, 1, 2),
    writeScalar(501, 4, 2), writeScalar(1, 4, 2),
  ]);
}
function makeProfile65(): Uint8Array {
  return concat([
    writeScalar(65, 2, 2), writeScalar(5, 1, 2),
    encodeString('s1', 2), encodeString('s2', 2), writeScalar(1, 1, 2),
    encodeString('s3', 2), writeScalar(0, 1, 2),
    encodeString('s4', 2), encodeString('s5', 2), writeScalar(9, 1, 2),
  ]);
}
function makeProfileMisc(): Uint8Array[] {
  return [
    concat([writeScalar(292, 2, 2), encodeString('field', 2)]),
    concat([writeScalar(293, 2, 2), encodeString('page-a', 2)]),
    concat([writeScalar(295, 2, 2), writeScalar(1, 1, 2), encodeString('tail', 2)]),
    concat([writeScalar(296, 2, 2), encodeString('page-a', 2)]),
    concat([writeScalar(320, 2, 2), writeScalar(3, 1, 2)]),
    writeScalar(321, 2, 2),
  ];
}
function makeLobby67(): Uint8Array {
  return concat([writeScalar(67, 2, 2), writeScalar(2, 2, 2), writeScalar(55, 4, 2)]);
}
function makeSelect81(): Uint8Array {
  return concat([writeScalar(81, 2, 2), writeScalar(4, 2, 2), writeScalar(66, 4, 2)]);
}
function makeStageMisc(): Uint8Array[] {
  return [
    writeScalar(264, 2, 2),
    concat([writeScalar(306, 2, 2), writeScalar(0, 1, 2)]),
    concat([writeScalar(325, 2, 2), encodeString('list0', 2), encodeString('input', 2)]),
    concat([writeScalar(364, 2, 2), encodeString('cmd-a', 2), encodeString('cmd-b', 2)]),
  ];
}
function makeCache108(): Uint8Array {
  return concat([
    writeScalar(108, 2, 2), writeScalar(0x25, 1, 2), writeScalar(1000, 2, 2),
    writeScalar(1, 1, 2), writeScalar(2, 1, 2), writeScalar(3, 1, 2), writeScalar(4, 1, 2),
    writeScalar(500, 2, 2),
  ]);
}
function makeCache135(): Uint8Array {
  return concat([
    writeScalar(135, 2, 2), writeScalar(0x25, 1, 2), writeScalar(9, 1, 2),
    writeScalar(1, 1, 2), writeScalar(2, 1, 2), writeScalar(3, 1, 2), writeScalar(4, 1, 2),
    writeScalar(500, 2, 2),
  ]);
}

async function run(): Promise<void> {
  // UDP side: probe first (establishes endpoint), expect echo; then after TCP login expect 00 02
  const udp = dgram.createSocket('udp4');
  const udpSeen: number[][] = [];
  udp.on('message', (m) => udpSeen.push(Array.from(m)));
  await new Promise<void>((res) => udp.bind(0, '127.0.0.1', res));
  const sendUdp = (body: number[]) =>
    new Promise<void>((res) => udp.send(buildSegment(Uint8Array.from(body)), 3839, '127.0.0.1', res));
  // probe → expect echo 00 05 (F19/F24 value)
  await sendUdp([0x00, 0x05]);
  await Bun.sleep(150);
  // peer control + direct gameplay → no evidenced reply (log only)
  await sendUdp([0x00, 0x00, 0x00]);
  await sendUdp([0x01, 0x00, 0x00, 0x05]); // slot 0, gameBody opcode 5 (known no-op)
  await sendUdp([0x04]);
  await Bun.sleep(150);
  console.log('UDP after probe:', JSON.stringify(udpSeen));

  // connection 1: handshake → login → 10 → 9 (silent) → 5 → 7
  const c1sock = await dial();
  const c1 = new Peer();
  c1sock.on('data', (d) => c1.feed(d));
  await Bun.sleep(120);
  c1.send(c1sock, makeConnectReply());
  await Bun.sleep(150);
  c1.send(c1sock, makeLogin());
  await Bun.sleep(250);
  // login success + known endpoint → server sends aux 00 02 once (F20)
  console.log('UDP after login:', JSON.stringify(udpSeen));
  c1.send(c1sock, makeCache9());
  await Bun.sleep(100);
  c1.send(c1sock, makeSelect5());
  await Bun.sleep(250);
  console.log('C1:', c1.seen.opcodes.join(','), '|', c1.seen.notes.join(' | '));
  c1sock.end();

  // connection 2: handshake → 6 → 13
  const c2sock = await dial();
  const c2 = new Peer();
  c2sock.on('data', (d) => c2.feed(d));
  await Bun.sleep(120);
  c2.send(c2sock, makeConnectReply());
  await Bun.sleep(150);
  c2.send(c2sock, makeSelect6());
  await Bun.sleep(250);
  // room flow: create → 82+103, prepare → 94
  c2.send(c2sock, makeCreate80());
  await Bun.sleep(200);
  c2.send(c2sock, makePrepare83());
  await Bun.sleep(200);
  console.log('C2:', c2.seen.opcodes.join(','), '|', c2.seen.notes.join(' | '));
  // (c2sock stays open until player 2 joins — joiner-notify 103 goes to existing members)

  // player 2 full chain: login → select → redirect → lobby → join with password
  const c3sock = await dial();
  const c3 = new Peer();
  c3sock.on('data', (d) => c3.feed(d));
  await Bun.sleep(120);
  c3.send(c3sock, makeConnectReply());
  await Bun.sleep(150);
  c3.send(c3sock, makeLogin2());
  await Bun.sleep(250);
  c3.send(c3sock, makeSelect5());
  await Bun.sleep(200);
  console.log('C3:', c3.seen.opcodes.join(','), '|', c3.seen.notes.join(' | '));

  const c4sock = await dial();
  const c4 = new Peer();
  c4sock.on('data', (d) => c4.feed(d));
  await Bun.sleep(120);
  c4.send(c4sock, makeConnectReply());
  await Bun.sleep(150);
  c4.send(c4sock, makeSelect6(ACCOUNT2));
  await Bun.sleep(250);
  const key = c2.seen.roomKey;
  const value = c2.seen.roomValue;
  if (key === undefined || value === undefined) {
    console.log('SMOKE FAIL (no room key/value from 82)');
    process.exit(1);
  }
  c4.send(c4sock, makeJoin76(key, value));
  await Bun.sleep(300);
  console.log('C4:', c4.seen.opcodes.join(','), '|', c4.seen.notes.join(' | '));
  // third member C3 enters the room (becomes the vote's second voter)
  c3.send(c3sock, makeSelect6(ACCOUNT2));
  await Bun.sleep(250);
  c3.send(c3sock, makeJoin76(c2.seen.roomKey ?? 0, c2.seen.roomValue ?? 0));
  await Bun.sleep(300);
  console.log('C3 after join:', c3.seen.opcodes.join(','));
  console.log('C2 after members:', c2.seen.opcodes.join(','));
  console.log('C4 after members:', c4.seen.opcodes.join(','));
  await Bun.sleep(150);
  console.log('C2 after join:', c2.seen.opcodes.join(','));
  // owner drives: ready → 105 broadcast; start → 114+115 broadcast; map change → 111 broadcast
  c2.send(c2sock, makeReady85(1));
  await Bun.sleep(200);
  c2.send(c2sock, makeStart93());
  await Bun.sleep(250);
  // post-137 Game spawn notice (4×u8) — record-only, server must stay silent
  c2.send(c2sock, makeSpawn126(0, 1, 3, 0xff));
  await Bun.sleep(150);
  c2.send(c2sock, makeMapChange86());
  await Bun.sleep(250);
  console.log('C2 after control:', c2.seen.opcodes.join(','));
  // host ops: 87 → 107, 88 → 108, 90 (host) → 109 — all broadcast
  c2.send(c2sock, makeCharSel87(5));
  await Bun.sleep(200);
  c2.send(c2sock, makeCharSel88(0x2a));
  await Bun.sleep(200);
  c2.send(c2sock, makeSlotToggle90(2, 0)); // host closes empty slot 2
  await Bun.sleep(250);
  console.log('C2 after hostops:', c2.seen.opcodes.join(','));
  // ban vote: host C2 targets C4 → 112 to voter C3 → C3 agrees via 92 → pass
  // → 113(2) to C2+C3, then 104 (kicked=1) to C2+C3+C4
  const targetKey = c2.seen.keysBySlot.get(1);
  if (targetKey === undefined) {
    console.log('SMOKE FAIL (no key for slot 1)');
    process.exit(1);
  }
  c2.send(c2sock, makeKick91(targetKey));
  await Bun.sleep(250);
  console.log('C3 after 91:', c3.seen.opcodes.join(','), '|', c3.seen.notes.slice(-1).join(''));
  const voterKey = c3.seen.keysBySlot.get(1);
  c3.send(c3sock, makeVote92(voterKey ?? 0, 1));
  await Bun.sleep(250);
  console.log('C2 after vote:', c2.seen.opcodes.join(','));
  console.log('C4 after vote:', c4.seen.opcodes.join(','));
  // C3 leaves with bodyless 78 → S→C 104 to the remaining member (C2 only)
  c3.send(c3sock, makeLeave78());
  await Bun.sleep(250);
  console.log('C2 after leave:', c2.seen.opcodes.join(','));
  console.log('C3 after leave:', c3.seen.opcodes.join(','));
  console.log('C2 ctrl notes:', c2.seen.notes.slice(-4).join(' | '));
  console.log('C3 vote notes:', c3.seen.notes.slice(-3).join(' | '));
  console.log('C4 vote notes:', c4.seen.notes.slice(-2).join(' | '));
  // --- r95 additions: detail86 / rejoin / 118 chief-target / 119 chiefless / 77 auto-join ---
  // C3 (roomless) requests the room detail → valid=1 with only slot 0 occupied
  c3.send(c3sock, makeDetail86(key));
  await Bun.sleep(200);
  console.log('C3 after detail86:', c3.seen.notes.slice(-1).join(''));
  // C3 rejoins (password still roompw) → 83 + 103 snapshots; host C2 is notified
  c3.send(c3sock, makeJoin76(key, value));
  await Bun.sleep(300);
  // C3 targets the chief C2 → 118(2) BanChiefNotStart to C3 only
  c3.send(c3sock, makeKick91(c2.seen.keysBySlot.get(0) ?? 0));
  await Bun.sleep(200);
  console.log('C3 after chief-kick:', c3.seen.notes.slice(-1).join(''));
  // host C2 leaves → room is chiefless with only C3 inside
  c2.send(c2sock, makeLeave78());
  await Bun.sleep(200);
  // C3 sends 91 in the chiefless room → 119(0) BanCauseNoChief to C3 only
  c3.send(c3sock, makeKick91(0x100));
  await Bun.sleep(200);
  console.log('C3 after chiefless91:', c3.seen.notes.slice(-1).join(''));
  // C4 auto-join while the room is still passworded → 84 result=2 (CantFindEmptyRoom)
  c4.send(c4sock, makeAutoJoin77());
  await Bun.sleep(200);
  console.log('C4 after autojoin-denied:', c4.seen.notes.slice(-1).join(''));
  // C3 clears the room password via 83 → 94 back to C3
  c3.send(c3sock, makePrepare83(''));
  await Bun.sleep(200);
  // C4 auto-joins again → 84 result=0 + 103 snapshots (C3 gets the joiner notify)
  c4.send(c4sock, makeAutoJoin77());
  await Bun.sleep(300);
  // --- r101: ladder / room-list / settlement-return family (C123–C131) ---
  // ladder: 120 → S→C 120 to the requester only; 121 → S→C 121
  c3.send(c3sock, makeLadder120());
  await Bun.sleep(150);
  c3.send(c3sock, makeLadder121());
  await Bun.sleep(150);
  // list family: 32 / 363 / 326 all record-only (S→C 322 pairing/content = U09)
  c3.send(c3sock, makeListQuery32());
  await Bun.sleep(150);
  c3.send(c3sock, makeListAck363());
  await Bun.sleep(100);
  c3.send(c3sock, makeState326());
  await Bun.sleep(100);
  // Prepare-entered 151 announce → record-only (no reply)
  c3.send(c3sock, makeSettleAck151());
  await Bun.sleep(100);
  // return request 156 → S→C 151 + 156 broadcast to C3+C4 (結算→回房 order)
  c3.send(c3sock, makeReturnReq156());
  await Bun.sleep(250);
  // return-to-Square 368 → record-only (S→C 368 cfg(56)=0 never sent)
  c3.send(c3sock, makeBackSquare368());
  await Bun.sleep(100);
  // --- r102 (C132–C135): title change / chat / slot+market record-only ---
  // C4 holds slot 0 (host after C2 left) → title 94 echoes S→C 94 to both members
  c4.send(c4sock, makeTitle94('New Title 123'));
  await Bun.sleep(200);
  // non-host C3 attempts94 → dropped (RoomLeaderOnly), no packet
  c3.send(c3sock, makeTitle94('hack'));
  await Bun.sleep(150);
  // C3 chats97 → S→C 20 line to C4 only (sender self-renders locally)
  c3.send(c3sock, makeChat97('hello room'));
  await Bun.sleep(200);
  // record-only family:89 / 96 / 98 → silence
  c3.send(c3sock, makeSlotCfg89());
  await Bun.sleep(100);
  c3.send(c3sock, makePractice96());
  await Bun.sleep(100);
  c3.send(c3sock, makeMarket98(1));
  await Bun.sleep(150);
  // --- r103 (C136–C139): user page / item state / exchange / dialogs → silence ---
  c3.send(c3sock, makeUserPage64(1));
  await Bun.sleep(80);
  c3.send(c3sock, makeUserPage79(0));
  await Bun.sleep(80);
  c3.send(c3sock, makeItemState99());
  await Bun.sleep(80);
  c3.send(c3sock, makeExchange100(5));
  await Bun.sleep(80);
  c3.send(c3sock, makeShopPass101('pass-42'));
  await Bun.sleep(80);
  c3.send(c3sock, makeMyPage103());
  await Bun.sleep(80);
  c3.send(c3sock, makeAdminPopup104());
  await Bun.sleep(80);
  c3.send(c3sock, makeUserRestrict105());
  await Bun.sleep(150);
  // --- r104 (C140–C143): chat variants / registration / low-freq → silence ---
  const before104 = c3.seen.opcodes.length;
  c3.send(c3sock, makeChatBatch16());
  await Bun.sleep(60);
  c3.send(c3sock, makeChatChannel47());
  await Bun.sleep(60);
  c3.send(c3sock, makeDirected20());
  await Bun.sleep(60);
  c3.send(c3sock, makeAsk22());
  await Bun.sleep(60);
  c3.send(c3sock, makeStageReq68());
  await Bun.sleep(60);
  c3.send(c3sock, makeStageCode71());
  await Bun.sleep(60);
  c3.send(c3sock, makeRegister4());
  await Bun.sleep(60);
  c3.send(c3sock, makeIdCheck34());
  await Bun.sleep(60);
  c3.send(c3sock, makeRegister35());
  await Bun.sleep(60);
  c3.send(c3sock, makeRegister36());
  await Bun.sleep(60);
  c3.send(c3sock, makeFindPassword45());
  await Bun.sleep(60);
  c3.send(c3sock, makePermission39());
  await Bun.sleep(60);
  c3.send(c3sock, makeJump12());
  await Bun.sleep(60);
  c3.send(c3sock, makeTimeSync13());
  await Bun.sleep(60);
  c3.send(c3sock, makeLane74());
  await Bun.sleep(200);
  // record-only: all fifteen must produce zero replies
  const okR104 = c3.seen.opcodes.length === before104;
  // --- r105 (C144–C146): crash/profile/lobby/cache commands → silence ---
  const before105 = c3.seen.opcodes.length;
  const r105Pkts = [
    makeCrashInfo7(), makeCrashChunk8(), makeSystemInfo11(),
    makeNexonClub29(), makeServerList37(), makeQuest43(), makeQuest44(),
    makeProfile65(), ...makeProfileMisc(),
    makeLobby67(), makeSelect81(), ...makeStageMisc(),
    makeCache108(), makeCache135(),
  ];
  for (const pkt of r105Pkts) {
    c3.send(c3sock, pkt);
    await Bun.sleep(50);
  }
  await Bun.sleep(250);
  const okR105 = c3.seen.opcodes.length === before105;
  console.log('C3 after r101:', c3.seen.opcodes.join(','));
  console.log('C4 after r101:', c4.seen.opcodes.join(','));
  console.log('C2 final:', c2.seen.opcodes.join(','));
  console.log('C3 final:', c3.seen.opcodes.join(','));
  console.log('C4 final:', c4.seen.opcodes.join(','));
  c2sock.end();
  c3sock.end();
  c4sock.end();

  const expect1 = '0,4,10,7';
  const expect2 = '0,13,82,103,94,231,103,103,105,114,115,137,111,107,108,109,113,104,104,103';
  const expect3 = '0,4,10,7,13,83,103,103,103,105,114,115,137,111,107,108,109,112,113,104,86,83,103,103,118,104,119,94,231,103,120,121,151,156,94';
  const expect4 = '0,13,83,103,103,103,105,114,115,137,111,107,108,109,104,84,84,103,103,151,156,94,20';
  const ok1 = c1.seen.opcodes.join(',') === expect1;
  const ok2 = c2.seen.opcodes.join(',') === expect2;
  const ok3 = c3.seen.opcodes.join(',') === expect3;
  const ok4 = c4.seen.opcodes.join(',') === expect4;
  // 137 content: token/timer/tick set, 3/10 peers present (slots 0,1,2), fully consumed
  const want137 = 'start137 token=0x54570001 timer=60/0 tick=1 udp=127.0.0.1:3839 attr=0 present=3/10 rem=0';
  const ok137 = [c2, c3, c4].every((c) => c.seen.notes.includes(want137));
  // UDP expectations: probe echo `00 05` first, login continuation `00 02` second; no other replies
  const hex = (a: number[]) => a.map((x) => x.toString(16).padStart(2, '0')).join(' ');
  const okUdp =
    udpSeen.length === 2 &&
    hex(udpSeen[0] ?? []) === hex(Array.from(buildSegment(buildProbeResponse()))) &&
    hex(udpSeen[1] ?? []) === hex(Array.from(buildSegment(buildLoginContinue())));
  console.log('UDP replies:', udpSeen.map(hex).join(' | '));
  // r95 note assertions: detail86 / 118 chief-target / 119 chiefless / 84 deny+join
  const okDetail = c3.seen.notes.includes('detail86 valid=1 slots=[0] tail=0 rem=0');
  const ok118 = c3.seen.notes.includes('banchief118 subtype=2 warning=-1 rem=0');
  const ok119 = c3.seen.notes.includes('bancause119 reason=0 rem=0');
  const ok84denied = c4.seen.notes.includes('findempty84 result=2 rem=0');
  const ok84joined = c4.seen.notes.some((n) => n.startsWith('findempty84 result=0 key='));
  // r101 note assertions: 231 pwd result, 322 empty list data, 151 settlement
  // consumption (rem=0), 156 return attr, ladder empties
  const ok231 = [c2, c3].every((c) => c.seen.notes.includes('pwdresult231 law=1 x=0 tail=0 rem=0'));
  const ok32rec = c3.seen.notes.includes('list query 32'); // server-side log only — no reply expected
  const okSettle = [c3, c4].every((c) =>
    c.seen.notes.some((n) => n.startsWith('settle151 prefix=[0,0,1,0,0]') && n.endsWith('rem=0')));
  const okRet156 = [c3, c4].every((c) => c.seen.notes.includes('return156 attr=0 rem=0'));
  const okLadder = c3.seen.notes.includes('ladderwait120 rem=0') && c3.seen.notes.includes('laddercancel121 rem=0');
  const pass = ok1 && ok2 && ok3 && ok4 && okUdp && ok137 && okDetail && ok118 && ok119 && ok84denied && ok84joined
    && ok231 && okSettle && okRet156 && okLadder && okR104 && okR105;
  console.log(pass ? 'SMOKE PASS' : `SMOKE FAIL (c1=${c1.seen.opcodes} want ${expect1}; c2=${c2.seen.opcodes} want ${expect2}; c3=${c3.seen.opcodes} want ${expect3}; c4=${c4.seen.opcodes} want ${expect4}; udp=${udpSeen.map(hex).join('|')}; ok137=${ok137} detail=${okDetail} r118=${ok118} r119=${ok119} deny=${ok84denied} join=${ok84joined}; notes137=[${[c2, c3, c4].map((c) => c.seen.notes.find((n) => n.startsWith('start137')) ?? 'none').join(' | ')}])`);
  udp.close();
  process.exit(pass ? 0 : 1);
}
run();
