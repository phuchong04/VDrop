import dgram from 'node:dgram';
import os from 'node:os';

export interface Endpoint {
  readonly host: string;
  readonly port: number;
}

export interface StunReflectionResponse {
  readonly type: 'stun-reflection';
  readonly publicIp: string;
  readonly publicPort: number;
  readonly nonce: string;
}

export function normalizeIpAddress(ip: string): string {
  if (ip.startsWith('::ffff:')) {
    return ip.slice(7);
  }
  return ip;
}

export function isLoopbackAddress(host: string): boolean {
  const lower = host.trim().toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '::1';
}

/**
 * Enumerates non-internal IPv4 addresses on this host for Tier-1 LAN Direct discovery.
 * Includes 127.0.0.1 when connecting to a loopback relay for local testing.
 */
export function getLocalLanAddresses(includeLoopback = false): string[] {
  const ifaces = os.networkInterfaces();
  const addresses: string[] = [];
  const seen = new Set<string>();

  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family !== 'IPv4') continue;
      if (entry.internal && !includeLoopback) continue;
      if (!seen.has(entry.address)) {
        seen.add(entry.address);
        addresses.push(entry.address);
      }
    }
  }

  if (includeLoopback && !seen.has('127.0.0.1')) {
    addresses.push('127.0.0.1');
  }
  return addresses;
}

/**
 * Performs a lightweight UDP STUN-like reflection probe against the VDrop Relay's UDP port
 * to discover our NAT-mapped Public IP:Port. Never fails the connection if UDP is blocked.
 */
export async function probePublicUdpEndpoint(
  relayHost: string,
  relayPort: number,
  timeoutMs = 300,
): Promise<{ socket: dgram.Socket; publicEndpoint: Endpoint | null }> {
  const socket = dgram.createSocket('udp4');
  // Prevent any post-probe async UDP socket error from crashing the process
  socket.on('error', () => undefined);

  try {
    await new Promise<void>((resolveBind, rejectBind) => {
      socket.once('error', rejectBind);
      socket.bind(0, '0.0.0.0', () => {
        socket.off('error', rejectBind);
        resolveBind();
      });
    });
  } catch {
    socket.close();
    throw new Error('Failed to bind local UDP socket');
  }

  const nonce = Math.random().toString(36).slice(2, 10);
  const probePayload = Buffer.from(`VDROP-STUN:${nonce}`, 'utf8');

  const publicEndpoint = await new Promise<Endpoint | null>((resolveProbe) => {
    let settled = false;
    const finish = (ep: Endpoint | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.off('message', onMsg);
      socket.off('error', onErr);
      resolveProbe(ep);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);
    const onErr = () => finish(null);
    const onMsg = (msg: Buffer) => {
      try {
        const parsed = JSON.parse(msg.toString('utf8')) as StunReflectionResponse;
        if (parsed.type === 'stun-reflection' && parsed.nonce === nonce) {
          finish({
            host: normalizeIpAddress(parsed.publicIp),
            port: parsed.publicPort,
          });
        }
      } catch {
        // Ignore unrelated UDP packets
      }
    };

    socket.on('message', onMsg);
    socket.once('error', onErr);
    socket.send(probePayload, relayPort, relayHost, (err) => {
      if (err) finish(null);
    });
  });

  return { socket, publicEndpoint };
}

/**
 * Emits UDP hole-punching keepalive packets toward the peer's STUN-reflected endpoint
 * to open symmetric/cone NAT mappings during Tier-2 traversal.
 */
export function startUdpHolePunch(
  socket: dgram.Socket,
  peerEndpoint: Endpoint,
  roomId: string,
): () => void {
  const packet = Buffer.from(`VDROP-PUNCH:${roomId.slice(0, 16)}`, 'utf8');
  const sendPunch = () => {
    try {
      socket.send(packet, peerEndpoint.port, peerEndpoint.host, () => undefined);
    } catch {
      // Best-effort NAT punch
    }
  };

  sendPunch();
  const interval = setInterval(sendPunch, 150);
  return () => clearInterval(interval);
}
