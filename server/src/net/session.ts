// 单个连接的状态机。
//
// 阶段：
//   connect —— Connect 通道（3 字节头 + u8 opcode）；服务端必须**先发**第一帧，客户端据此推导 key36。
//   game    —— Game 通道（4 字节头 + u16 opcode，degree 0 下发 / degree 2 接收）。
//
// 对应 CA.exe：CPacketSocket::sub_7251E0 / sub_7253C0（Connect）、sub_7250D0 / sub_7252F0（Game），
//              CNetworkFacade::sub_661453 / sub_6613E6 / sub_660FCB。

import type { Socket } from 'node:net';

import type { Config } from '../config.ts';
import { log } from '../log.ts';
import type { Store } from '../db.ts';
import { FrameSplitter } from '../codec/frame.ts';
import { buildConnectFrame, buildGameFrame, parseConnectFrame, parseGameFrame, s2cHeaderByte } from '../codec/frame.ts';
import type { Degree } from '../codec/frame.ts';
import { encodeS2C, S2C } from '../proto/s2c.ts';
import { parseC2S } from '../proto/c2s_parse.ts';
import { C2S } from '../proto/c2s_ops.ts';
import { handleConnectPacket } from '../game/login.ts';
import { handleGamePacket } from '../game/game.ts';
import { handleUdpPacket } from '../game/udp_handler.ts';

export type Phase = 'connect' | 'game';

let nextId = 1;

export class Session {
  readonly id = nextId++;
  private phase: Phase;
  private readonly socket: Socket;
  private readonly cfg: Config;
  private readonly store: Store;
  private readonly connectSplitter: FrameSplitter;
  private readonly gameSplitter: FrameSplitter;
  private lastActivity = Date.now();
  private closed = false;

  // 会话数据（登录后填）
  data: {
    accountId?: number;
    accountUid?: number;
    charId?: number;
    charName?: string;
    sessionId?: number;
    channelId?: number;
  } = {};

  constructor(socket: Socket, cfg: Config, store: Store, phase: Phase = 'connect') {
    this.phase = phase;
    this.socket = socket;
    this.cfg = cfg;
    this.store = store;
    this.connectSplitter = new FrameSplitter(0, cfg.key36, 'connect');
    this.gameSplitter = new FrameSplitter(2, cfg.key36);

    socket.setNoDelay(true);
    socket.on('data', (chunk) => this.onData(new Uint8Array(chunk)));
    socket.on('error', (err) => log.warn(`sess#${this.id}`, `socket error: ${err.message}`));
    socket.on('close', () => this.onClose());

    log.info(`sess#${this.id}`, `accepted from ${socket.remoteAddress}:${socket.remotePort}`);

    // 服务端先发第一帧，客户端 sub_724F30 据此推导 key36（值为 0 → 首字节 0x69）。
    // Connect 通道用 u8 opcode 0；Game 通道用 u16 opcode 192（账号概要用 S2C 192 亦可，
    // 这里用 192 保证与 docs/03 §3.2 的登录序列一致：192 → 2 → 1 → 51）。
    if (this.phase === 'connect') {
      this.sendConnectRaw(0, { result: 0, accountId: 0, charId: 0, name: 'BNB' });
    }
  }

  // ---------------------------------------------------------------- 发送

  /** Connect 通道发送（公开给 game/login.ts 使用） */
  sendConnectRaw(opcode: number, payload?: unknown): void {
    const body = encodeS2C(opcode, payload);
    this.write(buildConnectFrame(opcode, body, this.cfg.key36));
  }

  /**
   * 下发 Game 通道包。
   * degree 默认 0，但登录流程在发完 192/2/67 后会把**客户端的入站 degree 切成 3**
   * （sub_626F1D：`socket->vtbl[7](3)`），因此 opcode 1 与 51 必须用 degree 3 发送。
   * 详见 docs/08 §6。
   */
  sendGame(opcode: number, payload?: unknown, degree?: Degree): void {
    const body = encodeS2C(opcode, payload);
    const d = degree ?? this.s2cDegree;
    this.write(buildGameFrame(opcode, body, { degree: d, key36: this.cfg.key36 }));
  }

  /**
   * 客户端入站 degree。登录序列里 `sub_626F1D` 会调用 `socket->vtbl[7](3)` 把它切到 3，
   * **此后不会再切回**（全代码库只有这一处调用 SetDegree）。所以 1/51 之后的所有 S2C 都用 3 发。
   */
  private s2cDegree: Degree = 0;

  /** 进入"degree 3"阶段（发 opcode 1 之前调用，见 docs/08 §6） */
  useDegree3(): void {
    this.s2cDegree = 3;
  }

  private write(buf: Uint8Array): void {
    if (this.closed) return;
    this.socket.write(buf);
    log.debug(`sess#${this.id}`, `>> ${buf.length}B ${log.hex(buf.subarray(0, Math.min(16, buf.length)))}`);
  }

  /** 切换到 Game 通道（登录序列完成后调用） */
  enterGamePhase(): void {
    if (this.phase === 'game') return;
    this.phase = 'game';
    log.info(`sess#${this.id}`, 'phase -> game');
  }

  get currentPhase(): Phase {
    return this.phase;
  }

  // ---------------------------------------------------------------- 接收

  private onData(chunk: Uint8Array): void {
    this.lastActivity = Date.now();
    try {
      if (this.phase === 'connect') {
        for (const frame of this.connectSplitter.push(chunk)) this.handleConnectFrame(frame);
      } else {
        for (const frame of this.gameSplitter.push(chunk)) this.handleGameFrame(frame);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      log.warn(`sess#${this.id}`, `protocol error: ${msg} -> closing`);
      this.destroy();
    }
  }

  private handleConnectFrame(frame: Uint8Array): void {
    const { opcode, payload } = parseConnectFrame(frame, this.cfg.key36);
    log.debug(`sess#${this.id}`, `<< connect op=${opcode} ${payload.length}B`);
    handleConnectPacket(this, this.store, opcode, payload);
  }

  private handleGameFrame(frame: Uint8Array): void {
    // 客户端用 degree 2 发送；首字节必须等于 (key36+231)^232（由 sub_724F30 首帧推导）
    const { opcode, payload } = parseGameFrame(frame, 2, this.cfg.key36);
    log.debug(`sess#${this.id}`, `<< game op=${opcode} ${payload.length}B`);
    const fields = parseC2S(opcode, payload);
    handleGamePacket(this, this.store, opcode, fields, payload);
  }

  // ---------------------------------------------------------------- 生命周期

  touch(): void {
    this.lastActivity = Date.now();
  }

  idleFor(): number {
    return Date.now() - this.lastActivity;
  }

  destroy(): void {
    if (this.closed) return;
    this.closed = true;
    this.socket.destroy();
    log.info(`sess#${this.id}`, 'closed');
  }

  private onClose(): void {
    this.closed = true;
    if (this.data.sessionId !== undefined) {
      try {
        this.store.closeSession(this.data.sessionId);
      } catch {
        /* ignore */
      }
    }
    log.info(`sess#${this.id}`, 'socket closed');
  }

  get remote(): string {
    return `${this.socket.remoteAddress}:${this.socket.remotePort}`;
  }

  get headerByte(): number {
    return s2cHeaderByte(this.cfg.key36);
  }
}

export { C2S, handleUdpPacket };
