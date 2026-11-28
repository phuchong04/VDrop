import dgram from 'node:dgram';
import os from 'node:os';
import { normalizeIpAddress, type Endpoint } from './nat.js';

export const LAN_DISCOVERY_PORT = 48787;

function getBroadcastTargets(): string[] {
  const targets = new Set<string>(['127.0.0.1', '255.255.255.255']);
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family !== 'IPv4' || entry.internal) continue;
      if (entry.netmask) {
        const ipParts = entry.address.split('.').map(Number);
        const maskParts = entry.netmask.split('.').map(Number);
        if (ipParts.length === 4 && maskParts.length === 4) {
          const bcast = ipParts
            .map((octet, idx) => (octet | (~maskParts[idx]! & 0xff)) >>> 0)
            .join('.');
          targets.add(bcast);
        }
      }
    }
  }
  return [...targets];
}

/**
 * Listens for LAN UDP discovery probes matching `roomId` and replies with
 * the local signaling/relay port so peers on the same machine or Wi-Fi
 * can connect with zero manual relay setup.
 */
export async function startLanBeacon(
  roomId: string,
  signalingPort: number,
  discoveryPort = LAN_DISCOVERY_PORT,
): Promise<() => void> {
  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });

  socket.on('message', (msg, rinfo) => {
    const text = msg.toString('utf8');
    if (text !== `VDROP-DISCOVER:${roomId}`) {
      return;
    }
    const reply = Buffer.from(
      JSON.stringify({ type: 'vdrop-beacon', roomId, port: signalingPort }),
      'utf8',
    );
    socket.send(reply, rinfo.port, rinfo.address);
  });

  socket.on('error', () => {
    // Non-fatal if another process already bound discovery port
  });

  await new Promise<void>((resolveBind) => {
    socket.once('error', () => resolveBind());
    socket.bind(discoveryPort, '0.0.0.0', () => resolveBind());
  });

  return () => {
    try {
      socket.close();
    } catch {
      // ignore
    }
  };
}

/**
 * Broadcasts a LAN discovery probe for `roomId` and resolves with the sender's
 * signaling endpoint if found on localhost or the local network.
 */
export async function discoverLanPeer(
  roomId: string,
  timeoutMs = 2000,
  discoveryPort = LAN_DISCOVERY_PORT,
): Promise<Endpoint | null> {
  const socket = dgram.createSocket('udp4');

  try {
    await new Promise<void>((resolveBind, rejectBind) => {
      socket.once('error', rejectBind);
      socket.bind(0, '0.0.0.0', () => {
        socket.off('error', rejectBind);
        try {
          socket.setBroadcast(true);
        } catch {
          // ignore
        }
        resolveBind();
      });
    });
  } catch {
    socket.close();
    return null;
  }

  const probe = Buffer.from(`VDROP-DISCOVER:${roomId}`, 'utf8');
  const targets = getBroadcastTargets();

  return new Promise<Endpoint | null>((resolveDiscover) => {
    let settled = false;
    let interval: NodeJS.Timeout | undefined;

    const finish = (result: Endpoint | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (interval !== undefined) clearInterval(interval);
      try {
        socket.close();
      } catch {
        // ignore
      }
      resolveDiscover(result);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);

    socket.on('message', (msg, rinfo) => {
      try {
        const parsed = JSON.parse(msg.toString('utf8')) as {
          type?: string;
          roomId?: string;
          port?: number;
        };
        if (
          parsed.type === 'vdrop-beacon' &&
          parsed.roomId === roomId &&
          typeof parsed.port === 'number' &&
          parsed.port > 0
        ) {
          finish({
            host: normalizeIpAddress(rinfo.address),
            port: parsed.port,
          });
        }
      } catch {
        // ignore
      }
    });

    const sendAll = () => {
      for (const host of targets) {
        socket.send(probe, discoveryPort, host, () => undefined);
      }
    };

    sendAll();
    interval = setInterval(sendAll, 250);
  });
}
