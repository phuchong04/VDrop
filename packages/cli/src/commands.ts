import net from 'node:net';
import { stat } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import {
  derivePairingSecrets,
  generatePairingCode,
  normalizePairingCode,
  type FileManifest,
} from '@vdrop/core';
import { VDropRelayServer } from '@vdrop/relay';
import {
  discoverLanPeer,
  E2eeTransportSession,
  FrameType,
  parseRelayEndpoint,
  receiveSingleManifest,
  sendPath,
  startLanBeacon,
  syncDirectoryReceiver,
  syncDirectorySender,
  type ParsedRelayEndpoint,
} from '@vdrop/transport';
import { formatBytes, formatModeBadge, LiveProgressRenderer } from './tui.js';

interface ParsedArgs {
  readonly command: string | undefined;
  readonly positionals: string[];
  readonly flags: Map<string, string | boolean>;
}

const KNOWN_COMMANDS = new Set(['relay', 'send', 'receive', 'sync', 'help']);

function parseArgs(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags.set(arg.slice(2, eq), arg.slice(eq + 1));
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags.set(key, next);
          i++;
        } else {
          flags.set(key, true);
        }
      }
    } else if (arg === '-h') {
      flags.set('help', true);
    } else if (arg === '-v') {
      flags.set('version', true);
    } else {
      positionals.push(arg);
    }
  }

  const [command, ...rest] = positionals;
  return { command, positionals: rest, flags };
}

function getStringFlag(flags: Map<string, string | boolean>, name: string): string | undefined {
  const val = flags.get(name);
  return typeof val === 'string' ? val : undefined;
}

function stripQuotes(input: string): string {
  const trimmed = input.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isTcpPortReachable(host: string, port: number, timeoutMs = 250): Promise<boolean> {
  return new Promise((resolveReachable) => {
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      resolveReachable(false);
    }, timeoutMs);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.destroy();
      resolveReachable(true);
    });
    socket.once('error', () => {
      clearTimeout(timer);
      socket.destroy();
      resolveReachable(false);
    });
  });
}

interface InitiatorEndpointSetup {
  readonly relay: ParsedRelayEndpoint;
  readonly isEmbedded: boolean;
  readonly cleanup: () => Promise<void>;
}

async function resolveInitiatorSignaling(
  pairingCode: string,
  explicitRelay?: string,
): Promise<InitiatorEndpointSetup> {
  if (explicitRelay !== undefined) {
    return {
      relay: parseRelayEndpoint(explicitRelay),
      isEmbedded: false,
      cleanup: async () => undefined,
    };
  }

  // If a local relay is already running on 127.0.0.1:8787, use it
  if (await isTcpPortReachable('127.0.0.1', 8787, 250)) {
    return {
      relay: { host: '127.0.0.1', port: 8787 },
      isEmbedded: false,
      cleanup: async () => undefined,
    };
  }

  // Zero-config mode: spin up embedded signaling + LAN UDP beacon automatically
  const secrets = derivePairingSecrets(pairingCode);
  const embeddedRelay = new VDropRelayServer({
    host: '0.0.0.0',
    port: 0,
    enableUdpStun: false,
  });
  const bound = await embeddedRelay.start();
  const stopBeacon = await startLanBeacon(secrets.roomId, bound.port);

  return {
    relay: { host: '127.0.0.1', port: bound.port },
    isEmbedded: true,
    cleanup: async () => {
      stopBeacon();
      await embeddedRelay.stop().catch(() => undefined);
    },
  };
}

async function resolveResponderSignaling(
  pairingCode: string,
  explicitRelay?: string,
): Promise<{ relay: ParsedRelayEndpoint; discoveredViaLan: boolean }> {
  if (explicitRelay !== undefined) {
    return {
      relay: parseRelayEndpoint(explicitRelay),
      discoveredViaLan: false,
    };
  }

  const secrets = derivePairingSecrets(pairingCode);
  const lanPeer = await discoverLanPeer(secrets.roomId, 1800);
  if (lanPeer !== null) {
    return {
      relay: lanPeer,
      discoveredViaLan: true,
    };
  }

  if (await isTcpPortReachable('127.0.0.1', 8787, 300)) {
    return {
      relay: { host: '127.0.0.1', port: 8787 },
      discoveredViaLan: false,
    };
  }

  throw new Error(
    `Could not find sender for "${pairingCode}" on local network or relay 127.0.0.1:8787. ` +
      'Make sure sender is running on the same Wi-Fi/LAN, or pass --relay <host:port>.',
  );
}

function printHelp(): void {
  console.log(`
VDrop v0.1.0 — Zero-Knowledge E2EE P2P File Transfer & Delta Sync

Quick Commands:
  vdrop                          Interactive menu (easiest!)
  vdrop send <file|folder>       Send a file or folder (auto-discovers LAN, zero relay setup!)
  vdrop <code>                   Receive using pairing code (shorthand for \`vdrop receive <code>\`)
  vdrop sync <dir> --code <code> [--watch] [--receive]
                                 Real-time directory delta sync
  vdrop relay [--port 8787]      Run a Signaling, STUN & Zero-Knowledge Blind Relay Server

Options:
  --relay <url>   Relay address for cross-internet NAT (or VDROP_RELAY env)
  --code <code>   Custom or shared pairing code
  --out <dir>     Output directory (default: current working directory)
  --watch         Watch directory continuously for real-time delta sync
  --receive       Run \`vdrop sync\` in receiver mode
  --no-direct     Skip LAN/Hole-Punch upgrade and force E2EE Blind Relay
  --port <num>    Relay listen port (default: 8787)
  --host <addr>   Relay bind address (default: 0.0.0.0)
  -h, --help      Show help
  -v, --version   Show version
`);
}

async function runRelayCommand(flags: Map<string, string | boolean>): Promise<number> {
  const portStr = getStringFlag(flags, 'port') ?? process.env['VDROP_PORT'] ?? '8787';
  const port = Number.parseInt(portStr, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port: ${portStr}`);
  }
  const host = getStringFlag(flags, 'host') ?? '0.0.0.0';

  const relay = new VDropRelayServer({ host, port });

  relay.on('peer_joined', (ev: { roomId: string; role: string; remoteAddress: string }) => {
    console.log(
      `[relay] peer joined room=${ev.roomId.slice(0, 8)}... role=${ev.role} from=${ev.remoteAddress}`,
    );
  });
  relay.on('room_paired', (ev: { roomId: string }) => {
    console.log(`[relay] paired room=${ev.roomId.slice(0, 8)}... (blind E2EE pipe ready)`);
  });
  relay.on('room_closed', (ev: { roomId: string }) => {
    console.log(`[relay] closed room=${ev.roomId.slice(0, 8)}...`);
  });
  relay.on('error', (err: Error) => {
    console.error(`[relay] server error: ${err.message}`);
  });

  const bound = await relay.start();
  console.log(`VDrop Signaling, UDP STUN & Blind Relay listening on ${bound.host}:${bound.port}`);
  console.log('Zero-knowledge mode: server only matches RoomID hashes and never sees E2EE keys.');
  console.log('Press Ctrl+C to stop.\n');

  await new Promise<void>((resolveStop) => {
    const shutdown = () => {
      console.log('\nShutting down VDrop relay...');
      void relay.stop().finally(() => resolveStop());
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });

  return 0;
}

async function runSendCommand(
  positionals: readonly string[],
  flags: Map<string, string | boolean>,
): Promise<number> {
  const target = positionals[0];
  if (target === undefined) {
    throw new Error('Missing <file|folder> argument. Usage: vdrop send <file|folder>');
  }

  const targetPath = resolve(stripQuotes(target));
  const info = await stat(targetPath);
  if (!info.isFile() && !info.isDirectory()) {
    throw new Error(`Target must be a file or directory: ${targetPath}`);
  }

  const rawCode = getStringFlag(flags, 'code') ?? generatePairingCode();
  const pairingCode = normalizePairingCode(rawCode);
  const explicitRelay = getStringFlag(flags, 'relay') ?? process.env['VDROP_RELAY'];
  const preferDirect = flags.get('no-direct') !== true;

  const signaling = await resolveInitiatorSignaling(pairingCode, explicitRelay);
  let activeSession: E2eeTransportSession | null = null;
  const onSigInt = () => {
    activeSession?.destroy();
    void signaling.cleanup().finally(() => {
      console.error('\nTransfer aborted by user (SIGINT).');
      process.exit(130);
    });
  };
  process.once('SIGINT', onSigInt);

  console.log(`\nVDrop Send — ${targetPath} (${info.isDirectory() ? 'Folder Tar Stream' : 'File'})`);
  console.log(`Pairing Code : \x1b[1m\x1b[36m${pairingCode}\x1b[0m`);
  if (!signaling.isEmbedded) {
    console.log(`Relay Server : ${signaling.relay.host}:${signaling.relay.port}`);
  } else {
    console.log(`Discovery    : Zero-Config LAN Auto-Discovery (no relay server needed)`);
  }
  console.log(`\nOn the receiving machine, run:`);
  console.log(
    `  \x1b[1mvdrop ${pairingCode}\x1b[0m${explicitRelay ? ` --relay ${signaling.relay.host}:${signaling.relay.port}` : ''}\n`,
  );
  console.log('Waiting for receiver...');

  const renderer = new LiveProgressRenderer();
  try {
    activeSession = await E2eeTransportSession.connect({
      relayHost: signaling.relay.host,
      relayPort: signaling.relay.port,
      pairingCode,
      role: 'initiator',
      preferDirect,
    });

    const summary = await sendPath({
      session: activeSession,
      targetPath,
      onProgress: (p) => renderer.update(p),
    });

    renderer.finish(summary, 'Sent');
    return 0;
  } catch (err) {
    renderer.newline();
    throw err;
  } finally {
    process.off('SIGINT', onSigInt);
    activeSession?.close();
    await signaling.cleanup();
  }
}

async function runReceiveCommand(
  positionals: readonly string[],
  flags: Map<string, string | boolean>,
): Promise<number> {
  const rawCode = positionals[0];
  if (rawCode === undefined) {
    throw new Error('Missing <code> argument. Usage: vdrop <pairing-code> [--out <dir>]');
  }

  const pairingCode = normalizePairingCode(rawCode);
  const outputDir = resolve(stripQuotes(getStringFlag(flags, 'out') ?? process.cwd()));
  const explicitRelay = getStringFlag(flags, 'relay') ?? process.env['VDROP_RELAY'];
  const preferDirect = flags.get('no-direct') !== true;

  console.log(`\nVDrop Receive`);
  console.log(`Pairing Code : \x1b[1m\x1b[36m${pairingCode}\x1b[0m`);
  console.log(`Output Dir   : ${outputDir}`);
  console.log(
    explicitRelay
      ? `Relay Server : ${explicitRelay}\n`
      : `Searching for sender on LAN / local relay...\n`,
  );

  const { relay, discoveredViaLan } = await resolveResponderSignaling(pairingCode, explicitRelay);
  if (discoveredViaLan) {
    console.log(`Found sender on local network (${relay.host}). Verifying X25519 E2EE handshake...`);
  } else {
    console.log(`Connecting via ${relay.host}:${relay.port} and verifying X25519 E2EE handshake...`);
  }

  let activeSession: E2eeTransportSession | null = null;
  const onSigInt = () => {
    activeSession?.destroy();
    console.error('\nReceive aborted by user (SIGINT). Partial progress kept in .vdrop.part.');
    process.exit(130);
  };
  process.once('SIGINT', onSigInt);

  const renderer = new LiveProgressRenderer();
  try {
    activeSession = await E2eeTransportSession.connect({
      relayHost: relay.host,
      relayPort: relay.port,
      pairingCode,
      role: 'responder',
      preferDirect,
    });

    const firstFrame = await activeSession.receiveEncrypted(60_000);
    if (firstFrame.type === FrameType.ACK || flags.get('sync') === true) {
      console.log(`Connected via ${formatModeBadge(activeSession.mode)} — continuous sync active.\n`);
      const summaries = await syncDirectoryReceiver({
        session: activeSession,
        outputDir,
        onProgress: (p) => renderer.update(p),
        onFileSynced: (summary) => {
          renderer.newline();
          console.log(
            `  [synced] ${summary.fileName} (${formatBytes(summary.fileSize)}, Delta Saved: ${(summary.deltaSavedRatio * 100).toFixed(1)}%)`,
          );
        },
      });
      console.log(`\nSync session finished (${summaries.length} files synchronized).`);
      return 0;
    }

    if (firstFrame.type !== FrameType.MANIFEST) {
      throw new Error(`Expected MANIFEST, got 0x${firstFrame.type.toString(16)}`);
    }
    const manifest = JSON.parse(firstFrame.payload.toString('utf8')) as FileManifest;
    const summary = await receiveSingleManifest({
      session: activeSession,
      manifest,
      outputDir,
      onProgress: (p) => renderer.update(p),
    });

    renderer.finish(summary, 'Received');
    return 0;
  } catch (err) {
    renderer.newline();
    throw err;
  } finally {
    process.off('SIGINT', onSigInt);
    activeSession?.close();
  }
}

async function runSyncCommand(
  positionals: readonly string[],
  flags: Map<string, string | boolean>,
): Promise<number> {
  const dirArg = positionals[0];
  if (dirArg === undefined) {
    throw new Error('Missing <dir> argument. Usage: vdrop sync <dir> --code <shared-code> [--watch]');
  }

  const rawCode = getStringFlag(flags, 'code');
  if (rawCode === undefined) {
    throw new Error('Missing --code <shared-code> for sync.');
  }

  const dirPath = resolve(stripQuotes(dirArg));
  const pairingCode = normalizePairingCode(rawCode);
  const explicitRelay = getStringFlag(flags, 'relay') ?? process.env['VDROP_RELAY'];
  const preferDirect = flags.get('no-direct') !== true;
  const isReceiver = flags.get('receive') === true;
  const watchMode = flags.get('watch') === true;

  if (!isReceiver) {
    const info = await stat(dirPath);
    if (!info.isDirectory()) {
      throw new Error(`Sync target must be a directory: ${dirPath}`);
    }
  }

  const abortController = new AbortController();
  let activeSession: E2eeTransportSession | null = null;
  let cleanupInitiator: (() => Promise<void>) | null = null;

  const onSigInt = () => {
    console.log('\nStopping VDrop sync...');
    abortController.abort();
    setTimeout(() => {
      activeSession?.destroy();
      void cleanupInitiator?.().finally(() => process.exit(0));
    }, 500).unref();
  };
  process.once('SIGINT', onSigInt);

  const renderer = new LiveProgressRenderer();
  try {
    let relay: ParsedRelayEndpoint;
    if (isReceiver) {
      const resolved = await resolveResponderSignaling(pairingCode, explicitRelay);
      relay = resolved.relay;
    } else {
      const setup = await resolveInitiatorSignaling(pairingCode, explicitRelay);
      relay = setup.relay;
      cleanupInitiator = setup.cleanup;
    }

    console.log(`\nVDrop Delta Sync (${isReceiver ? 'Receiver' : watchMode ? 'Sender + Watch' : 'Sender'})`);
    console.log(`Directory    : ${dirPath}`);
    console.log(`Shared Code  : \x1b[1m\x1b[36m${pairingCode}\x1b[0m\n`);

    activeSession = await E2eeTransportSession.connect({
      relayHost: relay.host,
      relayPort: relay.port,
      pairingCode,
      role: isReceiver ? 'responder' : 'initiator',
      preferDirect,
    });

    console.log(`Connected via ${formatModeBadge(activeSession.mode)}\n`);

    if (isReceiver) {
      const summaries = await syncDirectoryReceiver({
        session: activeSession,
        outputDir: dirPath,
        onProgress: (p) => renderer.update(p),
        onFileSynced: (summary) => {
          renderer.newline();
          if (summary.fileSize === 0 && summary.fileHash === '') {
            console.log(`  [deleted] ${summary.fileName}`);
          } else {
            console.log(
              `  [received] ${summary.fileName} (${formatBytes(summary.fileSize)}, Delta Saved: ${(summary.deltaSavedRatio * 100).toFixed(1)}%)`,
            );
          }
        },
      });
      console.log(`\nSync completed (${summaries.length} files).`);
      return 0;
    }

    const synced = await syncDirectorySender({
      session: activeSession,
      dirPath,
      watch: watchMode,
      signal: abortController.signal,
      onProgress: (p) => renderer.update(p),
      onFileSynced: (ev) => {
        renderer.newline();
        if (ev.deleted) {
          console.log(`  [deleted] ${ev.relativePath}`);
        } else {
          console.log(
            `  [synced] ${ev.relativePath} (${formatBytes(ev.summary.fileSize)}, Delta Saved: ${(ev.summary.deltaSavedRatio * 100).toFixed(1)}%)`,
          );
        }
      },
      onIdle: () => {
        console.log('\nInitial sync complete. Watching for directory changes (Ctrl+C to stop)...\n');
      },
      onError: (err) => {
        console.error(`[sync] error: ${err.message}`);
      },
    });

    console.log(`\nSync completed (${synced.length} file operations).`);
    return 0;
  } catch (err) {
    renderer.newline();
    throw err;
  } finally {
    process.off('SIGINT', onSigInt);
    activeSession?.close();
    await cleanupInitiator?.();
  }
}

async function runInteractiveWizard(): Promise<number> {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  let exitCode = 0;
  try {
    console.log('\n\x1b[1m\x1b[36mVDrop\x1b[0m — Truyền & Đồng bộ dữ liệu ngang hàng E2EE\n');
    console.log('  [1] Gửi file hoặc thư mục');
    console.log('  [2] Nhận file hoặc thư mục (nhập mã ghép đôi)');
    console.log('  [3] Đồng bộ thư mục tự động (sync --watch)');
    console.log('  [4] Chạy Relay Server');
    console.log('');

    const choice = (await rl.question('Chọn chức năng (1-4): ')).trim();
    if (choice === '1') {
      const target = await rl.question('Kéo thả hoặc nhập đường dẫn file/thư mục: ');
      const relay = (await rl.question('Relay (Enter để tự động qua LAN/Wi-Fi): ')).trim();
      rl.close();
      const flags = new Map<string, string | boolean>();
      if (relay) flags.set('relay', relay);
      exitCode = await runSendCommand([target], flags);
    } else if (choice === '2') {
      const code = await rl.question('Nhập mã ghép đôi (vd: 7-alpha-rocket): ');
      const out = (await rl.question('Lưu vào thư mục (Enter = thư mục hiện tại): ')).trim();
      const relay = (await rl.question('Relay (Enter để tự động qua LAN/Wi-Fi): ')).trim();
      rl.close();
      const flags = new Map<string, string | boolean>();
      if (out) flags.set('out', out);
      if (relay) flags.set('relay', relay);
      exitCode = await runReceiveCommand([code], flags);
    } else if (choice === '3') {
      const mode = (await rl.question('Chế độ [s] Gửi (watch) hay [r] Nhận? (s/r): '))
        .trim()
        .toLowerCase();
      const dir = await rl.question('Đường dẫn thư mục: ');
      const code = await rl.question('Mã đồng bộ dùng chung: ');
      const relay = (await rl.question('Relay (Enter để tự động qua LAN/Wi-Fi): ')).trim();
      rl.close();
      const flags = new Map<string, string | boolean>();
      flags.set('code', code);
      if (mode === 'r') {
        flags.set('receive', true);
      } else {
        flags.set('watch', true);
      }
      if (relay) flags.set('relay', relay);
      exitCode = await runSyncCommand([dir], flags);
    } else if (choice === '4') {
      const port = (await rl.question('Cổng lắng nghe (Enter = 8787): ')).trim();
      rl.close();
      const flags = new Map<string, string | boolean>();
      if (port) flags.set('port', port);
      exitCode = await runRelayCommand(flags);
    } else {
      rl.close();
      printHelp();
      return 0;
    }
  } catch (err) {
    rl.close();
    const message = err instanceof Error ? err.message : String(err);
    console.error(`\x1b[31mError:\x1b[0m ${message}`);
    exitCode = 1;
  }

  // Keep console open if launched by double-clicking the executable
  const pauseRl = createInterface({ input: process.stdin, output: process.stdout });
  await pauseRl.question('\nNhấn Enter để thoát...').catch(() => undefined);
  pauseRl.close();
  return exitCode;
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const { command, positionals, flags } = parseArgs(argv);

  if (flags.get('version') === true) {
    console.log('vdrop 0.1.0');
    return 0;
  }
  if (flags.get('help') === true || command === 'help') {
    printHelp();
    return 0;
  }
  if (command === undefined) {
    if (process.stdin.isTTY && process.stdout.isTTY) {
      return runInteractiveWizard();
    }
    printHelp();
    return 0;
  }

  switch (command) {
    case 'relay':
      return runRelayCommand(flags);
    case 'send':
      return runSendCommand(positionals, flags);
    case 'receive':
      return runReceiveCommand(positionals, flags);
    case 'sync':
      return runSyncCommand(positionals, flags);
    default:
      // Shorthand: `vdrop <pairing-code>` automatically receives!
      if (!KNOWN_COMMANDS.has(command) && /^[a-z0-9._-]+$/i.test(command)) {
        return runReceiveCommand([command, ...positionals], flags);
      }
      console.error(`Unknown command: ${command}`);
      printHelp();
      return 1;
  }
}
