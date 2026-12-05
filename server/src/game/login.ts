// 登录引导（依据 docs/08-登录链路精读.md，全部为「u8 存在标志 + CISmartStream blob」）。
//
// 客户端 sub_626F1D 的阻塞式序列：
//   C2S 0  → S2C 192(degree 0) → S2C 2(degree 0) → [S2C 67(degree 0)]
//          → ★ socket degree 切到 3 → S2C 1(degree 3) → S2C 51(degree 3)
// 每个 S2C 的第一个字节是「存在标志」：非 0 表示后面跟一个 blob，0 表示用客户端本地缓存。

import { readFileSync } from 'node:fs';

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { S2C } from '../proto/s2c.ts';
import type { Session } from '../net/session.ts';
import {
  buildStringPatch,
  encodeAsciiOnly,
  packBlob,
  readServerList,
  readSsd,
  writeServerList,
} from '../codec/ssd.ts';

/** Connect 通道（登录服）阶段 */
export function handleConnectPacket(session: Session, _store: Store, opcode: number, payload: Uint8Array): void {
  switch (opcode) {
    case 0:
      log.info(`sess#${session.id}`, 'connect: login request -> 切到 Game 通道并开始登录序列');
      session.enterGamePhase();
      startLoginSequence(session, _store, { uid: 0 });
      break;
    default:
      log.debug(`sess#${session.id}`, `connect: unhandled op ${opcode} (${payload.length}B)`);
      break;
  }
}

/**
 * 服务器列表 blob 内容（= multisvr.ssd 解压后的格式）：
 *   u8 名称条目数 + N×(str,str,u32) + u16 LE 记录数 + N×7 字节 + u8 尾
 * 本机配置：把仓库里的 multisvr.ssd 读出来，改成本机 IP/端口。
 */
export function buildServerListBlob(host: string, port: number): Uint8Array {
  return writeServerList({
    names: [],
    entries: [
      ...Array.from({ length: 8 }, () => ({ ip: host, port, flag: 0 })),
      ...Array.from({ length: 8 }, () => ({ ip: host, port: port + 10, flag: 0 })),
    ],
    tail: 0,
  });
}

/** 读仓库自带的 fxdynimginfo.ssd（opcode 192 的合法内容），失败则退回空表 */
function loadFxDynImgInfo(root: string): Uint8Array {
  try {
    const ssd = readSsd(`${root}/fxdynimginfo.ssd`);
    log.info('login', `fxdynimginfo.ssd 载入 ${ssd.data.length} 字节`);
    return ssd.data;
  } catch (err) {
    const m = err instanceof Error ? err.message : String(err);
    log.warn('login', `fxdynimginfo.ssd 不可用（${m}），改用空表`);
    return new Uint8Array([0, 0]); // u16 count = 0
  }
}

/** 读仓库自带 multisvr.ssd 并改写成指向本机（保留原始结构） */
export function loadServerListBlob(root: string, host: string, port: number): Uint8Array {
  try {
    const ssd = readSsd(`${root}/multisvr.ssd`);
    const list = readServerList(ssd.data);
    log.info('login', `multisvr.ssd 载入 ${list.entries.length} 条记录（原端口 ${list.entries[0]?.port}）`);
    // 只改 IP/端口，结构保持不变
    list.entries = list.entries.map((e) => ({ ...e, ip: host, port }));
    return writeServerList(list);
  } catch (err) {
    const m = err instanceof Error ? err.message : String(err);
    log.warn('login', `multisvr.ssd 不可用（${m}），改用内置表`);
    return buildServerListBlob(host, port);
  }
}

const ROOT = process.env.BNB_CLIENT_DIR ?? '..';

/** opcode 2 的补丁来源：BNB_STRING_PATCH=文件路径（JSON: [[key,value],…]，值限 ASCII）。 */
function loadStringPatch(): Uint8Array {
  const file = process.env.BNB_STRING_PATCH;
  if (!file) return new Uint8Array([0, 0]);
  try {
    const pairs = JSON.parse(readFileSync(file, 'utf8')) as [string, string][];
    const blob = buildStringPatch(pairs.map(([k, v]) => [k, encodeAsciiOnly(v)] as [string, Uint8Array]));
    log.info('login', `opcode 2 字符串补丁 ${pairs.length} 条 <- ${file}`);
    return blob;
  } catch (e) {
    log.warn('login', `字符串补丁读取失败，回退空表：${(e as Error).message}`);
    return new Uint8Array([0, 0]);
  }
}

export function startLoginSequence(session: Session, _store: Store, fields: any): void {
  const uid = Number(fields.uid ?? fields.accountId ?? 0);
  const host = process.env.BNB_ADVERTISE_HOST ?? '127.0.0.1';
  const port = Number(process.env.BNB_PORT ?? 18000);

  log.info(`sess#${session.id}`, `login uid=${uid} -> 192/2/1/51`);

  // ① opcode 192：fxdynimginfo.ssd（子 4BBD2A 会校验版本号，尽量发真实文件内容）
  session.sendGame(S2C.LoginAccount, { payload: loadFxDynImgInfo(ROOT) }, 0);

  // ② opcode 2：字符串表补丁（CStringMan，见 docs/09）。
  //    blob = u16 LE 条目数 + N × {u32 键长, 键, u32 值长, 值}；大小写不敏感。
  //    默认发空表 → 客户端 UI 沿用本地 csysstr.ssd 的原文。
  session.sendGame(S2C.LoginUserInfo, { payload: loadStringPatch() }, 0);

  // ③（可选）opcode 67：第二账号资料，仅 flag37 开启时发。默认不发。

  // ④ ★ 客户端在此处把入站 degree 切成 3：sub_626F1D 的 socket->vtbl[7](3)
  //    而且**此后不会切回**，所以从这里开始所有下发都用 degree 3。
  session.useDegree3();
  session.sendGame(S2C.LoginServerInfo, { lists: [loadServerListBlob(ROOT, host, port)] });

  // ⑤ opcode 51：登录完成（空 blob）
  session.sendGame(S2C.LoginDone, { payload: new Uint8Array([0, 0]) });
}
