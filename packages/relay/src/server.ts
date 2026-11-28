import dgram from 'node:dgram';
import net from 'node:net';
import { EventEmitter } from 'node:events';
import {
  encodeFrame,
  FrameDecoder,
  FrameType,
  normalizeIpAddress,
  type Endpoint,
  type RelayJoinPayload,
  type RelayReadyPayload,
  type StunReflectionResponse,
} from '@vdrop/transport';
import type { PeerRole } from '@vdrop/core';

export interface RelayServerOptions {
  readonly host?: string;
  readonly port?: number;
  readonly enableUdpStun?: boolean;
  readonly signalingTimeoutMs?: number;
  readonly roomTtlMs?: number;
}

interface WaitingPeer {
  readonly socket: net.Socket;
  readonly role: PeerRole;
  readonly remoteAddress: string;
  readonly publicIp: string;
  readonly publicPort: number;
  readonly lanEndpoints: readonly Endpoint[];
  readonly directPort: number;
  readonly udpEndpoint: Endpoint | null;
  readonly joinedAt: number;
  readonly timer: NodeJS.Timeout;
}

interface RoomEntry {
  initiator?: WaitingPeer;
  responder?: WaitingPeer;
}

export interface RelayStats {
  readonly activeWaitingRooms: number;
  readonly activeRelays: number;
  readonly totalBytesRelayed: number;
  readonly totalSessionsPaired: number;
}

const MAX_SIGNALING_PAYLOAD = 64 * 1024;

/**
 * Lightweight Signaling & Zero-Knowledge Blind Relay Server.
 * Never receives pairing secrets or file contents; only matches opaque RoomIDs
 * and splices sockets byte-to-byte after signaling completes.
 */
export class VDropRelayServer extends EventEmitter {
  private readonly host: string;
  private readonly port: number;
  private readonly enableUdpStun: boolean;
  private readonly signalingTimeoutMs: number;
  private readonly roomTtlMs: number;
  private readonly rooms = new Map<string, RoomEntry>();
  private readonly activeSockets = new Set<net.Socket>();
  private server: net.Server | null = null;
  private udpServer: dgram.Socket | null = null;
  private activeRelays = 0;
  private totalBytesRelayed = 0;
  private totalSessionsPaired = 0;

  public constructor(options?: RelayServerOptions) {
    super();
    this.host = options?.host ?? '0.0.0.0';
    this.port = options?.port ?? 8787;
    this.enableUdpStun = options?.enableUdpStun ?? true;
    this.signalingTimeoutMs = options?.signalingTimeoutMs ?? 15_000;
    this.roomTtlMs = options?.roomTtlMs ?? 300_000;
  }

  public getStats(): RelayStats {
    return {
      activeWaitingRooms: this.rooms.size,
      activeRelays: this.activeRelays,
      totalBytesRelayed: this.totalBytesRelayed,
      totalSessionsPaired: this.totalSessionsPaired,
    };
  }

  public address(): { host: string; port: number } {
    if (this.server === null) {
      throw new Error('Relay server is not running');
    }
    const addr = this.server.address();
    if (addr === null || typeof addr === 'string') {
      throw new Error('Unexpected relay server address');
    }
    return { host: addr.address, port: addr.port };
  }

  public async start(): Promise<{ host: string; port: number }> {
    if (this.server !== null) {
      return this.address();
    }

    const server = net.createServer((socket) => this.handleConnection(socket));
    this.server = server;

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.port, this.host, () => {
        server.off('error', reject);
        resolve();
      });
    });

    server.on('error', (err) => {
      this.emit('error', err);
    });

    const bound = this.address();
    if (this.enableUdpStun) {
      await this.startUdpStun(bound.host, bound.port);
    }

    return bound;
  }

  private async startUdpStun(host: string, port: number): Promise<void> {
    const udp = dgram.createSocket('udp4');
    this.udpServer = udp;

    udp.on('message', (msg, rinfo) => {
      const text = msg.toString('utf8');
      if (!text.startsWith('VDROP-STUN:')) {
        return;
      }
      const nonce = text.slice('VDROP-STUN:'.length);
      const reply: StunReflectionResponse = {
        type: 'stun-reflection',
        publicIp: normalizeIpAddress(rinfo.address),
        publicPort: rinfo.port,
        nonce,
      };
      const buf = Buffer.from(JSON.stringify(reply), 'utf8');
      udp.send(buf, rinfo.port, rinfo.address);
    });

    udp.on('error', (err) => {
      this.emit('error', err);
    });

    const bindHost = host === '::' ? '0.0.0.0' : host;
    await new Promise<void>((resolveBind) => {
      udp.once('error', () => {
        // Non-fatal if UDP port cannot bind separately
        this.udpServer = null;
        resolveBind();
      });
      udp.bind(port, bindHost, () => resolveBind());
    });
  }

  public async stop(): Promise<void> {
    if (this.udpServer !== null) {
      const udp = this.udpServer;
      this.udpServer = null;
      await new Promise<void>((resolveUdp) => {
        udp.close(() => resolveUdp());
      });
    }
    for (const room of this.rooms.values()) {
      if (room.initiator !== undefined) {
        clearTimeout(room.initiator.timer);
        room.initiator.socket.destroy();
      }
      if (room.responder !== undefined) {
        clearTimeout(room.responder.timer);
        room.responder.socket.destroy();
      }
    }
    this.rooms.clear();

    for (const socket of this.activeSockets) {
      socket.destroy();
    }
    this.activeSockets.clear();

    if (this.server !== null) {
      const s = this.server;
      this.server = null;
      await new Promise<void>((resolve) => {
        s.close(() => resolve());
      });
    }
  }

  private handleConnection(socket: net.Socket): void {
    socket.setNoDelay(true);
    this.activeSockets.add(socket);
    socket.once('close', () => {
      this.activeSockets.delete(socket);
    });

    const decoder = new FrameDecoder(MAX_SIGNALING_PAYLOAD);
    let paired = false;

    const signalTimer = setTimeout(() => {
      if (!paired && !socket.destroyed) {
        this.sendSignalError(socket, 'Signaling handshake timeout');
        socket.destroy();
      }
    }, this.signalingTimeoutMs);

    const cleanupPrePairListeners = () => {
      clearTimeout(signalTimer);
      socket.off('data', onData);
      socket.off('error', onPrePairError);
    };

    const onPrePairError = () => {
      cleanupPrePairListeners();
      if (!socket.destroyed) {
        socket.destroy();
      }
    };

    const onData = (chunk: Buffer) => {
      if (paired) return;

      let frames;
      try {
        frames = decoder.push(chunk);
      } catch (err) {
        cleanupPrePairListeners();
        this.sendSignalError(
          socket,
          err instanceof Error ? err.message : 'Invalid signaling frame',
        );
        socket.destroy();
        return;
      }

      if (frames.length === 0) return;

      const joinFrame = frames[0]!;
      if (joinFrame.type !== FrameType.SIGNAL_JOIN) {
        cleanupPrePairListeners();
        this.sendSignalError(socket, 'Expected SIGNAL_JOIN as first frame');
        socket.destroy();
        return;
      }

      let joinPayload: RelayJoinPayload;
      try {
        joinPayload = JSON.parse(joinFrame.payload.toString('utf8')) as RelayJoinPayload;
      } catch {
        cleanupPrePairListeners();
        this.sendSignalError(socket, 'Malformed SIGNAL_JOIN JSON');
        socket.destroy();
        return;
      }

      if (
        typeof joinPayload.roomId !== 'string' ||
        !/^[a-f0-9]{16,128}$/i.test(joinPayload.roomId) ||
        (joinPayload.role !== 'initiator' && joinPayload.role !== 'responder')
      ) {
        cleanupPrePairListeners();
        this.sendSignalError(socket, 'Invalid roomId or peer role');
        socket.destroy();
        return;
      }

      paired = true;
      cleanupPrePairListeners();
      this.registerPeerInRoom(joinPayload, socket);
    };

    socket.on('data', onData);
    socket.once('error', onPrePairError);
  }

  private registerPeerInRoom(joinPayload: RelayJoinPayload, socket: net.Socket): void {
    const { roomId, role } = joinPayload;
    const existingRoom = this.rooms.get(roomId) ?? {};
    if (existingRoom[role] !== undefined) {
      this.sendSignalError(socket, `Role "${role}" is already waiting in this room`);
      socket.end();
      return;
    }

    const publicIp = normalizeIpAddress(socket.remoteAddress ?? '127.0.0.1');
    const publicPort = socket.remotePort ?? 0;
    const remoteAddress = `${publicIp}:${publicPort}`;
    const ttlTimer = setTimeout(() => {
      const room = this.rooms.get(roomId);
      if (room?.[role]?.socket === socket) {
        delete room[role];
        if (room.initiator === undefined && room.responder === undefined) {
          this.rooms.delete(roomId);
        }
        this.sendSignalError(socket, 'Room pairing timed out waiting for peer');
        socket.destroy();
      }
    }, this.roomTtlMs);

    const peer: WaitingPeer = {
      socket,
      role,
      remoteAddress,
      publicIp,
      publicPort,
      lanEndpoints: Array.isArray(joinPayload.lanEndpoints) ? joinPayload.lanEndpoints : [],
      directPort: typeof joinPayload.directPort === 'number' ? joinPayload.directPort : 0,
      udpEndpoint: joinPayload.udpEndpoint ?? null,
      joinedAt: Date.now(),
      timer: ttlTimer,
    };

    existingRoom[role] = peer;
    this.rooms.set(roomId, existingRoom);

    const removeIfDisconnected = () => {
      const current = this.rooms.get(roomId);
      if (current?.[role]?.socket === socket) {
        clearTimeout(ttlTimer);
        delete current[role];
        if (current.initiator === undefined && current.responder === undefined) {
          this.rooms.delete(roomId);
        }
      }
    };

    socket.once('close', removeIfDisconnected);
    socket.once('error', removeIfDisconnected);

    this.emit('peer_joined', { roomId, role, remoteAddress });

    if (existingRoom.initiator !== undefined && existingRoom.responder !== undefined) {
      const initiator = existingRoom.initiator;
      const responder = existingRoom.responder;
      this.rooms.delete(roomId);

      clearTimeout(initiator.timer);
      clearTimeout(responder.timer);
      initiator.socket.off('close', removeIfDisconnected);
      initiator.socket.off('error', removeIfDisconnected);
      responder.socket.off('close', removeIfDisconnected);
      responder.socket.off('error', removeIfDisconnected);

      this.bridgePeers(roomId, initiator, responder);
    }
  }

  private bridgePeers(roomId: string, initiator: WaitingPeer, responder: WaitingPeer): void {
    const readyForInitiator: RelayReadyPayload = {
      mode: 'relay',
      peerAddress: responder.remoteAddress,
      peerPublicIp: responder.publicIp,
      peerPublicPort: responder.publicPort,
      peerLanEndpoints: responder.lanEndpoints,
      peerDirectPort: responder.directPort,
      peerUdpEndpoint: responder.udpEndpoint,
    };
    const readyForResponder: RelayReadyPayload = {
      mode: 'relay',
      peerAddress: initiator.remoteAddress,
      peerPublicIp: initiator.publicIp,
      peerPublicPort: initiator.publicPort,
      peerLanEndpoints: initiator.lanEndpoints,
      peerDirectPort: initiator.directPort,
      peerUdpEndpoint: initiator.udpEndpoint,
    };

    const frameA = encodeFrame({
      type: FrameType.SIGNAL_READY,
      sequenceId: 0,
      payload: Buffer.from(JSON.stringify(readyForInitiator), 'utf8'),
    });
    const frameB = encodeFrame({
      type: FrameType.SIGNAL_READY,
      sequenceId: 0,
      payload: Buffer.from(JSON.stringify(readyForResponder), 'utf8'),
    });

    initiator.socket.write(frameA);
    responder.socket.write(frameB);

    this.activeRelays++;
    this.totalSessionsPaired++;
    this.emit('room_paired', {
      roomId,
      initiator: initiator.remoteAddress,
      responder: responder.remoteAddress,
    });

    let closed = false;
    const teardown = () => {
      if (closed) return;
      closed = true;
      this.activeRelays = Math.max(0, this.activeRelays - 1);
      initiator.socket.unpipe(responder.socket);
      responder.socket.unpipe(initiator.socket);
      if (!initiator.socket.destroyed) initiator.socket.destroy();
      if (!responder.socket.destroyed) responder.socket.destroy();
      this.emit('room_closed', { roomId });
    };

    // Blind byte-to-byte relay: server never inspects E2EE ciphertext
    initiator.socket.on('data', (chunk: Buffer) => {
      this.totalBytesRelayed += chunk.byteLength;
    });
    responder.socket.on('data', (chunk: Buffer) => {
      this.totalBytesRelayed += chunk.byteLength;
    });

    initiator.socket.pipe(responder.socket);
    responder.socket.pipe(initiator.socket);

    initiator.socket.once('error', teardown);
    responder.socket.once('error', teardown);
    initiator.socket.once('close', teardown);
    responder.socket.once('close', teardown);
  }

  private sendSignalError(socket: net.Socket, message: string): void {
    if (socket.destroyed || !socket.writable) return;
    const frame = encodeFrame({
      type: FrameType.SIGNAL_ERROR,
      sequenceId: 0,
      payload: Buffer.from(message, 'utf8'),
    });
    socket.write(frame);
  }
}
