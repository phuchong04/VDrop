import type dgram from 'node:dgram';
import net from 'node:net';
import {
  computeKeyConfirmationMac,
  derivePairingSecrets,
  deriveSessionKeys,
  E2eeChannel,
  generateEphemeralIdentity,
  verifyKeyConfirmationMac,
  type PeerRole,
} from '@vdrop/core';
import { SocketFrameReader, writeWithBackpressure } from './framing.js';
import {
  getLocalLanAddresses,
  isLoopbackAddress,
  probePublicUdpEndpoint,
  startUdpHolePunch,
  type Endpoint,
} from './nat.js';
import {
  buildFrameHeader,
  encodeFrame,
  FRAME_FLAG_ENCRYPTED,
  FrameType,
  type WireFrame,
} from './protocol.js';

export type ConnectionMode = 'DIRECT P2P' | 'E2EE RELAY';

export interface RelayJoinPayload {
  readonly roomId: string;
  readonly role: PeerRole;
  readonly lanEndpoints?: readonly Endpoint[];
  readonly directPort?: number;
  readonly udpEndpoint?: Endpoint | null;
}

export interface RelayReadyPayload {
  readonly mode: 'relay';
  readonly peerAddress: string;
  readonly peerPublicIp?: string;
  readonly peerPublicPort?: number;
  readonly peerLanEndpoints?: readonly Endpoint[];
  readonly peerDirectPort?: number;
  readonly peerUdpEndpoint?: Endpoint | null;
}

interface SignalControlPayload {
  readonly action: 'USE_DIRECT' | 'USE_RELAY';
}

export interface EncryptedFrame {
  readonly type: FrameType;
  readonly seq: number;
  readonly payload: Buffer;
}

export interface ParsedRelayEndpoint {
  readonly host: string;
  readonly port: number;
}

export interface ConnectSessionOptions {
  readonly relayHost: string;
  readonly relayPort: number;
  readonly pairingCode: string;
  readonly role: PeerRole;
  readonly pairTimeoutMs?: number;
  /** Enables Tier-1 LAN Direct + Tier-2 NAT Hole Punching before Relay fallback (default: true) */
  readonly preferDirect?: boolean;
  /** Time budget in ms to establish Direct P2P before falling back to Blind Relay (default: 3000) */
  readonly directTimeoutMs?: number;
  /** Optional override for advertised LAN endpoints (useful in tests/custom setups) */
  readonly overrideLanEndpoints?: readonly Endpoint[];
  /** Optional override for advertised direct listen port (useful in tests/NAT simulation) */
  readonly overrideDirectPort?: number;
}

export function parseRelayEndpoint(input?: string): ParsedRelayEndpoint {
  const raw = (input ?? '127.0.0.1:8787').trim();
  const cleaned = raw.replace(/^(vdrop|tcp):\/\//i, '');
  const lastColon = cleaned.lastIndexOf(':');
  if (lastColon === -1) {
    return { host: cleaned || '127.0.0.1', port: 8787 };
  }
  const host = cleaned.slice(0, lastColon) || '127.0.0.1';
  const portStr = cleaned.slice(lastColon + 1);
  const port = Number.parseInt(portStr, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid relay port in "${input}"`);
  }
  return { host, port };
}

function connectTcp(host: string, port: number, timeoutMs = 10_000): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    socket.setNoDelay(true);

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Timed out connecting to ${host}:${port}`));
    }, timeoutMs);

    const cleanup = () => {
      clearTimeout(timer);
      socket.off('error', onError);
    };

    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };

    socket.once('error', onError);
    socket.once('connect', () => {
      cleanup();
      resolve(socket);
    });
  });
}

async function startDirectTcpListener(): Promise<{ server: net.Server; port: number }> {
  const server = net.createServer();
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(0, '0.0.0.0', () => {
      server.off('error', rejectListen);
      resolveListen();
    });
  });
  const addr = server.address();
  if (addr === null || typeof addr === 'string') {
    server.close();
    throw new Error('Failed to obtain direct listener port');
  }
  return { server, port: addr.port };
}

function deduplicateEndpoints(endpoints: readonly Endpoint[]): Endpoint[] {
  const out: Endpoint[] = [];
  const seen = new Set<string>();
  for (const ep of endpoints) {
    if (!ep.host || !Number.isInteger(ep.port) || ep.port <= 0 || ep.port > 65535) {
      continue;
    }
    const key = `${ep.host}:${ep.port}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(ep);
    }
  }
  return out;
}

/**
 * Authenticated, zero-knowledge E2EE transport session over a TCP socket.
 */
export class E2eeTransportSession {
  private constructor(
    private readonly socket: net.Socket,
    private readonly reader: SocketFrameReader,
    private readonly channel: E2eeChannel,
    public readonly role: PeerRole,
    public readonly mode: ConnectionMode,
    public readonly peerAddress: string,
  ) {}

  /**
   * Smart 3-tier connection upgrade:
   * 1. LAN Direct -> 2. NAT Hole Punching (TCP/UDP STUN) -> 3. Zero-Knowledge Blind Relay
   */
  public static async connect(params: ConnectSessionOptions): Promise<E2eeTransportSession> {
    const preferDirect = params.preferDirect ?? true;
    const directTimeoutMs = params.directTimeoutMs ?? 3000;
    const secrets = derivePairingSecrets(params.pairingCode);

    let directListener: { server: net.Server; port: number } | null = null;
    let udpProbe: { socket: dgram.Socket; publicEndpoint: Endpoint | null } | null = null;
    let stopUdpPunch: (() => void) | null = null;

    const cleanupAux = () => {
      stopUdpPunch?.();
      stopUdpPunch = null;
      if (directListener !== null) {
        directListener.server.close();
        directListener = null;
      }
      if (udpProbe !== null) {
        try {
          udpProbe.socket.close();
        } catch {
          // ignore
        }
        udpProbe = null;
      }
    };

    if (preferDirect) {
      directListener = await startDirectTcpListener().catch(() => null);
      udpProbe = await probePublicUdpEndpoint(params.relayHost, params.relayPort, 250).catch(
        () => null,
      );
    }

    const relaySocket = await connectTcp(params.relayHost, params.relayPort);
    const relayReader = new SocketFrameReader(relaySocket);

    try {
      const localLanIps = getLocalLanAddresses(isLoopbackAddress(params.relayHost));
      const lanEndpoints: Endpoint[] =
        params.overrideLanEndpoints !== undefined
          ? [...params.overrideLanEndpoints]
          : directListener !== null
            ? localLanIps.map((host) => ({ host, port: directListener!.port }))
            : [];

      const joinPayload: RelayJoinPayload = {
        roomId: secrets.roomId,
        role: params.role,
        lanEndpoints,
        directPort: params.overrideDirectPort ?? directListener?.port ?? 0,
        udpEndpoint: udpProbe?.publicEndpoint ?? null,
      };

      await writeWithBackpressure(
        relaySocket,
        encodeFrame({
          type: FrameType.SIGNAL_JOIN,
          sequenceId: 0,
          payload: Buffer.from(JSON.stringify(joinPayload), 'utf8'),
        }),
      );

      const readyFrame = await relayReader.nextFrame(params.pairTimeoutMs ?? 120_000);
      if (readyFrame.type === FrameType.SIGNAL_ERROR) {
        throw new Error(`Relay rejected pairing: ${readyFrame.payload.toString('utf8')}`);
      }
      if (readyFrame.type !== FrameType.SIGNAL_READY) {
        throw new Error(`Expected SIGNAL_READY from relay, got 0x${readyFrame.type.toString(16)}`);
      }

      const readyInfo = JSON.parse(readyFrame.payload.toString('utf8')) as RelayReadyPayload;

      if (!preferDirect) {
        cleanupAux();
        const channel = await E2eeTransportSession.performE2eeHandshake(
          relaySocket,
          relayReader,
          params.role,
          secrets.psk,
        );
        return new E2eeTransportSession(
          relaySocket,
          relayReader,
          channel,
          params.role,
          'E2EE RELAY',
          readyInfo.peerAddress,
        );
      }

      // Tier 2: Start best-effort UDP hole punching toward peer's STUN endpoint
      if (udpProbe !== null && readyInfo.peerUdpEndpoint) {
        stopUdpPunch = startUdpHolePunch(
          udpProbe.socket,
          readyInfo.peerUdpEndpoint,
          secrets.roomId,
        );
      }

      if (params.role === 'initiator') {
        const candidates = deduplicateEndpoints([
          ...(readyInfo.peerLanEndpoints ?? []),
          ...(readyInfo.peerPublicIp && readyInfo.peerDirectPort
            ? [{ host: readyInfo.peerPublicIp, port: readyInfo.peerDirectPort }]
            : []),
        ]);

        const directResult = await E2eeTransportSession.tryInitiatorDirectUpgrade(
          candidates,
          secrets.psk,
          directTimeoutMs,
        );

        if (directResult !== null) {
          await writeWithBackpressure(
            relaySocket,
            encodeFrame({
              type: FrameType.SIGNAL_CTRL,
              sequenceId: 0,
              payload: Buffer.from(JSON.stringify({ action: 'USE_DIRECT' } satisfies SignalControlPayload), 'utf8'),
            }),
          ).catch(() => undefined);

          cleanupAux();
          relayReader.abort('Upgraded to DIRECT P2P');
          relaySocket.destroy();

          return new E2eeTransportSession(
            directResult.socket,
            directResult.reader,
            directResult.channel,
            'initiator',
            'DIRECT P2P',
            directResult.remoteAddress,
          );
        }

        // Tier 3: Fallback to Blind Relay
        await writeWithBackpressure(
          relaySocket,
          encodeFrame({
            type: FrameType.SIGNAL_CTRL,
            sequenceId: 0,
            payload: Buffer.from(JSON.stringify({ action: 'USE_RELAY' } satisfies SignalControlPayload), 'utf8'),
          }),
        );

        cleanupAux();
        const channel = await E2eeTransportSession.performE2eeHandshake(
          relaySocket,
          relayReader,
          'initiator',
          secrets.psk,
        );
        return new E2eeTransportSession(
          relaySocket,
          relayReader,
          channel,
          'initiator',
          'E2EE RELAY',
          readyInfo.peerAddress,
        );
      }

      // Responder side: accept authenticated direct connection while listening for Relay control
      let directPromise: Promise<{
        socket: net.Socket;
        reader: SocketFrameReader;
        channel: E2eeChannel;
        remoteAddress: string;
      }> | null = null;
      let directAbort = false;

      if (directListener !== null) {
        const listener = directListener.server;
        directPromise = new Promise((resolveDirect, rejectDirect) => {
          const pendingSockets = new Set<net.Socket>();
          let settled = false;

          const onConnection = (incoming: net.Socket) => {
            if (settled || directAbort) {
              incoming.destroy();
              return;
            }
            incoming.setNoDelay(true);
            pendingSockets.add(incoming);
            const incomingReader = new SocketFrameReader(incoming);

            void E2eeTransportSession.performE2eeHandshake(
              incoming,
              incomingReader,
              'responder',
              secrets.psk,
            )
              .then((channel) => {
                if (settled || directAbort) {
                  incomingReader.abort('Superseded');
                  incoming.destroy();
                  return;
                }
                settled = true;
                pendingSockets.delete(incoming);
                for (const other of pendingSockets) {
                  other.destroy();
                }
                listener.off('connection', onConnection);
                resolveDirect({
                  socket: incoming,
                  reader: incomingReader,
                  channel,
                  remoteAddress: `${incoming.remoteAddress ?? 'peer'}:${incoming.remotePort ?? 0}`,
                });
              })
              .catch(() => {
                pendingSockets.delete(incoming);
                incomingReader.abort('Rejected unauthenticated direct peer');
                incoming.destroy();
              });
          };

          listener.on('connection', onConnection);
          listener.once('close', () => {
            if (!settled) {
              settled = true;
              rejectDirect(new Error('Direct listener closed before connection'));
            }
          });
        });
      }

      const ctrlFrame = await relayReader.nextFrame(directTimeoutMs + 10_000);
      if (ctrlFrame.type !== FrameType.SIGNAL_CTRL) {
        throw new Error(`Expected SIGNAL_CTRL, got frame 0x${ctrlFrame.type.toString(16)}`);
      }
      const ctrl = JSON.parse(ctrlFrame.payload.toString('utf8')) as SignalControlPayload;

      if (ctrl.action === 'USE_DIRECT' && directPromise !== null) {
        const directRes = await directPromise;
        cleanupAux();
        relayReader.abort('Upgraded to DIRECT P2P');
        relaySocket.destroy();

        return new E2eeTransportSession(
          directRes.socket,
          directRes.reader,
          directRes.channel,
          'responder',
          'DIRECT P2P',
          directRes.remoteAddress,
        );
      }

      directAbort = true;
      cleanupAux();
      if (directPromise !== null) {
        void directPromise.then((res) => {
          res.reader.abort('Fallback to relay');
          res.socket.destroy();
        }).catch(() => undefined);
      }

      const channel = await E2eeTransportSession.performE2eeHandshake(
        relaySocket,
        relayReader,
        'responder',
        secrets.psk,
      );
      return new E2eeTransportSession(
        relaySocket,
        relayReader,
        channel,
        'responder',
        'E2EE RELAY',
        readyInfo.peerAddress,
      );
    } catch (err) {
      cleanupAux();
      relayReader.abort('Connection setup failed');
      relaySocket.destroy();
      throw err;
    }
  }

  public static async connectViaRelay(params: {
    readonly relayHost: string;
    readonly relayPort: number;
    readonly pairingCode: string;
    readonly role: PeerRole;
    readonly pairTimeoutMs?: number;
  }): Promise<E2eeTransportSession> {
    return E2eeTransportSession.connect({
      ...params,
      preferDirect: false,
    });
  }

  private static async tryInitiatorDirectUpgrade(
    candidates: readonly Endpoint[],
    psk: Buffer,
    timeoutMs: number,
  ): Promise<{
    socket: net.Socket;
    reader: SocketFrameReader;
    channel: E2eeChannel;
    remoteAddress: string;
  } | null> {
    if (candidates.length === 0) {
      return null;
    }

    const perAttemptTimeout = Math.max(300, Math.min(timeoutMs, 2500));

    // Step 1: Race raw TCP connect only; keep EXACTLY ONE winning socket so
    // only one socket ever initiates the E2EE handshake with the responder.
    const winner = await new Promise<{ socket: net.Socket; endpoint: Endpoint } | null>(
      (resolveRace) => {
        let won = false;
        let remaining = candidates.length;
        const activeSockets = new Set<net.Socket>();
        const timers = new Set<NodeJS.Timeout>();

        const cleanupAllTimers = () => {
          for (const t of timers) clearTimeout(t);
          timers.clear();
        };

        for (const ep of candidates) {
          const sock = net.createConnection({ host: ep.host, port: ep.port });
          sock.setNoDelay(true);
          activeSockets.add(sock);

          const failOne = () => {
            activeSockets.delete(sock);
            if (!sock.destroyed) sock.destroy();
            if (!won) {
              remaining--;
              if (remaining === 0) {
                cleanupAllTimers();
                resolveRace(null);
              }
            }
          };

          const timer = setTimeout(() => {
            timers.delete(timer);
            failOne();
          }, perAttemptTimeout);
          timers.add(timer);

          sock.once('error', () => {
            clearTimeout(timer);
            timers.delete(timer);
            failOne();
          });

          sock.once('connect', () => {
            clearTimeout(timer);
            timers.delete(timer);
            activeSockets.delete(sock);
            if (won) {
              sock.destroy();
              return;
            }
            won = true;
            cleanupAllTimers();
            for (const other of activeSockets) {
              other.destroy();
            }
            activeSockets.clear();
            resolveRace({ socket: sock, endpoint: ep });
          });
        }
      },
    );

    if (winner === null) {
      return null;
    }

    // Step 2: Perform X25519 + PSK E2EE handshake on the single winning TCP socket
    const reader = new SocketFrameReader(winner.socket);
    try {
      const channel = await E2eeTransportSession.performE2eeHandshake(
        winner.socket,
        reader,
        'initiator',
        psk,
      );
      return {
        socket: winner.socket,
        reader,
        channel,
        remoteAddress: `${winner.endpoint.host}:${winner.endpoint.port}`,
      };
    } catch {
      reader.abort('Direct handshake failed');
      winner.socket.destroy();
      return null;
    }
  }

  private static async performE2eeHandshake(
    socket: net.Socket,
    reader: SocketFrameReader,
    role: PeerRole,
    psk: Buffer,
  ): Promise<E2eeChannel> {
    const identity = generateEphemeralIdentity();
    const helloPayload = Buffer.concat([identity.publicKeyRaw, identity.randomNonce]);
    await writeWithBackpressure(
      socket,
      encodeFrame({
        type: FrameType.HANDSHAKE,
        sequenceId: 1,
        payload: helloPayload,
      }),
    );

    const peerHello = await reader.nextFrame(15_000);
    if (peerHello.type !== FrameType.HANDSHAKE || peerHello.payload.byteLength !== 48) {
      throw new Error('Invalid peer X25519 handshake hello frame');
    }

    const remotePublicKeyRaw = peerHello.payload.subarray(0, 32);
    const remoteRandom = peerHello.payload.subarray(32, 48);

    const keys = deriveSessionKeys({
      role,
      localIdentity: identity,
      remotePublicKeyRaw,
      remoteRandom,
      psk,
    });

    const localMac = computeKeyConfirmationMac(keys.authKey, keys.transcriptHash, role);
    await writeWithBackpressure(
      socket,
      encodeFrame({
        type: FrameType.HANDSHAKE,
        sequenceId: 2,
        payload: localMac,
      }),
    );

    const peerConfirm = await reader.nextFrame(15_000);
    if (peerConfirm.type === FrameType.ERROR) {
      throw new Error(`Peer aborted handshake: ${peerConfirm.payload.toString('utf8')}`);
    }
    if (peerConfirm.type !== FrameType.HANDSHAKE || peerConfirm.payload.byteLength !== 32) {
      throw new Error('Invalid peer key-confirmation frame');
    }

    const expectedPeerRole: PeerRole = role === 'initiator' ? 'responder' : 'initiator';
    const valid = verifyKeyConfirmationMac(
      keys.authKey,
      keys.transcriptHash,
      expectedPeerRole,
      peerConfirm.payload,
    );

    keys.authKey.fill(0);

    if (!valid) {
      await writeWithBackpressure(
        socket,
        encodeFrame({
          type: FrameType.ERROR,
          sequenceId: 0,
          payload: Buffer.from('Key confirmation failed (pairing code mismatch or MITM)', 'utf8'),
        }),
      ).catch(() => undefined);
      throw new Error('E2EE handshake failed: pairing code mismatch or MITM detected');
    }

    return new E2eeChannel(keys);
  }

  public async sendEncrypted(type: FrameType, plaintext: Uint8Array): Promise<number> {
    const seq = this.channel.nextTxSequence();
    const headerBytes = buildFrameHeader({
      type,
      sequenceId: seq,
      payloadLength: plaintext.byteLength + 16, // ciphertext + 16B GCM auth tag
      encrypted: true,
    });
    const { sealed } = this.channel.encrypt(plaintext, headerBytes);
    const packet = Buffer.concat([headerBytes, sealed]);
    await writeWithBackpressure(this.socket, packet);
    return seq;
  }

  public async sendJson(type: FrameType, payload: unknown): Promise<number> {
    return this.sendEncrypted(type, Buffer.from(JSON.stringify(payload), 'utf8'));
  }

  public async receiveEncrypted(timeoutMs = 60_000): Promise<EncryptedFrame> {
    while (true) {
      const frame: WireFrame = await this.reader.nextFrame(timeoutMs);
      if (frame.type === FrameType.PING) {
        continue;
      }
      if (frame.type === FrameType.ERROR && (frame.flags[0]! & FRAME_FLAG_ENCRYPTED) === 0) {
        throw new Error(`Remote peer error: ${frame.payload.toString('utf8')}`);
      }
      if ((frame.flags[0]! & FRAME_FLAG_ENCRYPTED) === 0) {
        throw new Error(`Received unencrypted frame 0x${frame.type.toString(16)} after handshake`);
      }

      const plaintext = this.channel.decrypt(frame.sequenceId, frame.payload, frame.headerBytes);
      return {
        type: frame.type,
        seq: frame.sequenceId,
        payload: plaintext,
      };
    }
  }

  public close(): void {
    this.channel.destroy();
    this.reader.abort('Session closed');
    if (!this.socket.destroyed) {
      this.socket.end();
      setTimeout(() => {
        if (!this.socket.destroyed) {
          this.socket.destroy();
        }
      }, 200).unref();
    }
  }

  public destroy(): void {
    this.channel.destroy();
    this.reader.abort('Session destroyed');
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
  }
}
