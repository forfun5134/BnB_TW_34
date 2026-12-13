import { expect, test } from 'bun:test';
import { Reader, readScalar } from '../src/net/fieldCodec';
import { C2S, S2C } from '../src/protocol/opcodes';
import { registeredOpcodes } from '../src/server/registry';
// side-effect imports: register every Base handler so the registry is populated
import '../src/server/handlers/session';
import '../src/server/handlers/lobby';
import '../src/server/handlers/prepare';
import '../src/server/handlers/room';
import '../src/server/handlers/game';
import '../src/server/handlers/chat';
import '../src/server/handlers/register';
import { buildChannelList } from '../src/protocol/channel';
import { buildChatLine20 } from '../src/protocol/chat';
import { buildLoginReply } from '../src/protocol/login';
import { buildRedirect7, buildSelect13 } from '../src/protocol/select';
import {
  buildCreateResult82,
  buildFindEmpty84,
  buildJoinResult83,
  buildPrepareField94,
  buildRoomDetail86,
  buildSetPlayer103,
  type SetPlayer103,
} from '../src/protocol/room';
import {
  buildBanCause119,
  buildBanNotice118,
  buildBanPrompt112,
  buildBanResult113,
  buildCharSel107,
  buildCharSel108,
  buildMapSync115,
  buildMapUpdate111,
  buildRemovePlayer104,
  buildSlotToggle109,
  buildSlotUpdate105,
  buildStartAck114,
} from '../src/protocol/prepare';

test('C2S table ↔ dispatch registry (both directions) + r83/r92 corrections', () => {
  const table = new Set<number>(Object.values(C2S));
  const registered = registeredOpcodes();
  // every registered Base handler is documented in C2S
  for (const op of registered) expect(table.has(op)).toBe(true);
  // every table entry except the connect/UDP layers has a registered handler
  const layered = new Set<number>([C2S.CONNECT, C2S.UDP_CHECK]);
  for (const v of table) {
    if (!layered.has(v)) expect(registered.includes(v)).toBe(true);
  }
  // stale values pinned (table said 114/115/81/112 before r97)
  expect(C2S.READY).toBe(85);
  expect(C2S.START).toBe(93);
  expect(C2S.JOIN_ROOM).toBe(76);
  expect(C2S.BAN_VOTE).toBe(92);
});

test('S→C builders start with their opcodes.S2C value (degree 2)', () => {
  const p: SetPlayer103 = {
    slot: 0, playerKey: 1, joinIndicator: 0, slotAttrA: 0, slotAttrB: 0,
    unassignedByte: 0, extra: null, slotBits: [3, 0, 0],
    user: { name: 'x', fields: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0], extra30: '', tail16: [0, 0, 0] },
    postUserValue: 0, postUserFlag: 0, extraUserText: '', extraUserValue: 0,
  };
  const cases: [keyof typeof S2C, Uint8Array][] = [
    ['LOGIN_REPLY', buildLoginReply(0, 2)],
    ['REDIRECT', buildRedirect7(0, 1, 0, 0x7f000001, 3838, 2)],
    ['CHANNEL_LIST', buildChannelList([], 2)],
    ['SELECT_RESULT', buildSelect13(0, 0, 0, 0, 2)],
    ['CREATE_RESULT', buildCreateResult82(2, 0, 1, 0x1234)],
    ['JOIN_RESULT', buildJoinResult83(2, 0)],
    ['FIND_EMPTY', buildFindEmpty84(2, 2)],
    ['ROOM_INFO', buildRoomDetail86(2, 0, [])],
    ['PREPARE_FIELD', buildPrepareField94(2, { title: 't', password: '', roomOption: null, roomType: null })],
    ['CHAT_LINE', buildChatLine20(2, 'alice', 'hi')],
    ['SET_PLAYER', buildSetPlayer103(2, p)],
    ['REMOVE_PLAYER', buildRemovePlayer104(2, 0, 1, 0)],
    ['SLOT_UPDATE', buildSlotUpdate105(2, 0, [0, 0, 0], 0)],
    ['CHAR_SEL_RESULT', buildCharSel107(2, 0, 0, 0)],
    ['CHAR_SEL_UPDATE', buildCharSel108(2, 0, 0)],
    ['SLOT_TOGGLE', buildSlotToggle109(2, 0, 0)],
    ['MAP_UPDATE', buildMapUpdate111(2, 0, 0)],
    ['BAN_PROMPT', buildBanPrompt112(2, 0x100, 'x')],
    ['BAN_RESULT', buildBanResult113(2, 0)],
    ['START_ACK', buildStartAck114(2, 0)],
    ['MAP_SYNC', buildMapSync115(2, {
      roundContext: 0, mapNameIndex: 0, mapText: '', mapSelector: 0,
      attrA: 0, attrB: 0, entries: [],
    })],
    ['BAN_NOTICE', buildBanNotice118(2, 0, 0)],
    ['BAN_CAUSE', buildBanCause119(2, 0)],
  ];
  for (const [key, buf] of cases) {
    expect(readScalar(new Reader(buf), 2, 2)).toBe(S2C[key]);
  }
});
