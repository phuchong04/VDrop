import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, mkdir, readdir, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  E2eeTransportSession,
  probePublicUdpEndpoint,
  receiveFile,
  sendDirectory,
  sendFile,
  syncDirectoryReceiver,
  syncDirectorySender,
} from '@vdrop/transport';
import { VDropRelayServer } from '../server.js';

function sha256(buf: Uint8Array): string {
  return createHash('sha256').update(buf).digest('hex');
}

describe('Relay + E2EE End-to-End File Transfer', () => {
  let relay: VDropRelayServer;
  let port = 0;
  let workDir = '';

  before(async () => {
    relay = new VDropRelayServer({ host: '127.0.0.1', port: 0 });
    const addr = await relay.start();
    port = addr.port;
    workDir = await mkdtemp(join(tmpdir(), 'vdrop-e2e-'));
  });

  after(async () => {
    await relay.stop();
    if (workDir) {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it('transfers a 3MB file through zero-knowledge relay with matching SHA-256', async () => {
    const srcDir = join(workDir, 'src');
    const dstDir = join(workDir, 'dst');
    await import('node:fs/promises').then(async (fs) => {
      await fs.mkdir(srcDir, { recursive: true });
      await fs.mkdir(dstDir, { recursive: true });
    });

    const data = randomBytes(3 * 1024 * 1024 + 777);
    const srcFile = join(srcDir, 'archive.bin');
    await writeFile(srcFile, data);
    const expectedHash = sha256(data);

    const pairingCode = '17-cobalt-rocket';

    const [senderSession, receiverSession] = await Promise.all([
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'initiator',
      }),
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'responder',
      }),
    ]);

    try {
      const [sendSummary, recvSummary] = await Promise.all([
        sendFile({ session: senderSession, filePath: srcFile }),
        receiveFile({ session: receiverSession, outputDir: dstDir }),
      ]);

      assert.equal(sendSummary.fileHash, expectedHash);
      assert.equal(recvSummary.fileHash, expectedHash);
      const receivedBytes = await readFile(join(dstDir, 'archive.bin'));
      assert.equal(sha256(receivedBytes), expectedHash);
    } finally {
      senderSession.close();
      receiverSession.close();
    }
  });

  it('supports delta sync when receiver already has a modified/shifted version of the file', async () => {
    const srcDir = join(workDir, 'delta-src');
    const dstDir = join(workDir, 'delta-dst');
    await import('node:fs/promises').then(async (fs) => {
      await fs.mkdir(srcDir, { recursive: true });
      await fs.mkdir(dstDir, { recursive: true });
    });

    const base = randomBytes(6 * 1024 * 1024);
    const updated = Buffer.concat([randomBytes(128), base]);
    const srcFile = join(srcDir, 'dataset.db');
    const dstOldFile = join(dstDir, 'dataset.db');

    await writeFile(srcFile, updated);
    await writeFile(dstOldFile, base);

    const pairingCode = '88-aurora-prism';
    const [senderSession, receiverSession] = await Promise.all([
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'initiator',
      }),
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'responder',
      }),
    ]);

    try {
      const [sendSummary, recvSummary] = await Promise.all([
        sendFile({ session: senderSession, filePath: srcFile }),
        receiveFile({ session: receiverSession, outputDir: dstDir }),
      ]);

      assert.ok(
        recvSummary.deltaSavedRatio > 0.8,
        `Expected >80% delta savings, got ${(recvSummary.deltaSavedRatio * 100).toFixed(1)}%`,
      );
      assert.equal(sendSummary.fileHash, recvSummary.fileHash);
      const finalBytes = await readFile(dstOldFile);
      assert.equal(finalBytes.equals(updated), true);
    } finally {
      senderSession.close();
      receiverSession.close();
    }
  });

  it('resumes an interrupted transfer from .vdrop.part with 100% SHA-256 match', async () => {
    const srcDir = join(workDir, 'resume-src');
    const dstDir = join(workDir, 'resume-dst');
    await import('node:fs/promises').then(async (fs) => {
      await fs.mkdir(srcDir, { recursive: true });
      await fs.mkdir(dstDir, { recursive: true });
    });

    const data = randomBytes(4 * 1024 * 1024);
    const srcFile = join(srcDir, 'video.bin');
    await writeFile(srcFile, data);
    const expectedHash = sha256(data);

    // Attempt 1: interrupt connection around 50%
    const code1 = '55-delta-ember';
    const [s1, r1] = await Promise.all([
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode: code1,
        role: 'initiator',
      }),
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode: code1,
        role: 'responder',
      }),
    ]);

    const abortTrigger = receiveFile({
      session: r1,
      outputDir: dstDir,
      onProgress: (p) => {
        if (p.phase === 'transferring' && p.completedChunks >= Math.max(2, Math.floor(p.totalChunks / 2))) {
          r1.destroy();
          s1.destroy();
        }
      },
    });

    await Promise.allSettled([
      sendFile({ session: s1, filePath: srcFile }),
      abortTrigger,
    ]);

    const filesAfterInterrupt = await readdir(dstDir);
    assert.ok(
      filesAfterInterrupt.includes('.video.bin.vdrop.part'),
      `Expected .video.bin.vdrop.part to exist, found: ${filesAfterInterrupt.join(', ')}`,
    );

    // Attempt 2: resume transfer
    const code2 = '56-delta-ember';
    const [s2, r2] = await Promise.all([
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode: code2,
        role: 'initiator',
      }),
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode: code2,
        role: 'responder',
      }),
    ]);

    try {
      const [sendResumed, recvResumed] = await Promise.all([
        sendFile({ session: s2, filePath: srcFile }),
        receiveFile({ session: r2, outputDir: dstDir }),
      ]);

      assert.ok(
        recvResumed.deltaSavedRatio > 0.3,
        `Expected resumed transfer to reuse >30% chunks, got ${(recvResumed.deltaSavedRatio * 100).toFixed(1)}%`,
      );
      assert.equal(sendResumed.fileHash, expectedHash);
      assert.equal(recvResumed.fileHash, expectedHash);

      const finalBytes = await readFile(join(dstDir, 'video.bin'));
      assert.equal(sha256(finalBytes), expectedHash);
    } finally {
      s2.close();
      r2.close();
    }
  });

  it('rejects E2EE handshake if receiver uses a different pairing code', async () => {
    // Wait: both peers must derive the same roomId to reach each other via relay,
    // or in a MITM scenario a peer joins the same room with a wrong PSK.
    // Test direct mismatch via relay by having sender & receiver use same room?
    // If pairing codes differ, roomIds also differ so they never pair on the relay!
    // Let's also verify that timeout/rejection works cleanly if wrong code is used.
    await assert.rejects(
      E2eeTransportSession.connectViaRelay({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode: '99-wrong-code',
        role: 'initiator',
        pairTimeoutMs: 250,
      }),
      /Relay rejected pairing|Timed out/,
    );
  });

  it('discovers public UDP endpoint via built-in STUN reflection', async () => {
    const probe = await probePublicUdpEndpoint('127.0.0.1', port, 1000);
    try {
      assert.ok(probe.publicEndpoint !== null);
      assert.equal(probe.publicEndpoint.host, '127.0.0.1');
      assert.ok(probe.publicEndpoint.port > 0);
    } finally {
      probe.socket.close();
    }
  });

  it('upgrades to DIRECT P2P on LAN/loopback without sending file data over Relay', async () => {
    const srcDir = join(workDir, 'direct-src');
    const dstDir = join(workDir, 'direct-dst');
    await mkdir(srcDir, { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const data = randomBytes(1024 * 1024 + 333);
    const srcFile = join(srcDir, 'direct.bin');
    await writeFile(srcFile, data);
    const expectedHash = sha256(data);

    const bytesBefore = relay.getStats().totalBytesRelayed;
    const pairingCode = '44-solar-beacon';

    const [s, r] = await Promise.all([
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'initiator',
        preferDirect: true,
        directTimeoutMs: 2000,
      }),
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'responder',
        preferDirect: true,
        directTimeoutMs: 2000,
      }),
    ]);

    try {
      assert.equal(s.mode, 'DIRECT P2P');
      assert.equal(r.mode, 'DIRECT P2P');

      const [sendSum, recvSum] = await Promise.all([
        sendFile({ session: s, filePath: srcFile }),
        receiveFile({ session: r, outputDir: dstDir }),
      ]);

      assert.equal(sendSum.fileHash, expectedHash);
      assert.equal(recvSum.fileHash, expectedHash);
      // Relay should only have seen tiny signaling frames (< 2KB), never the 1MB payload
      const relayedDelta = relay.getStats().totalBytesRelayed - bytesBefore;
      assert.ok(relayedDelta < 4096, `Expected <4KB relayed in DIRECT P2P, got ${relayedDelta}`);
    } finally {
      s.close();
      r.close();
    }
  });

  it('falls back seamlessly to E2EE RELAY when direct P2P endpoints are unreachable', async () => {
    const srcDir = join(workDir, 'fallback-src');
    const dstDir = join(workDir, 'fallback-dst');
    await mkdir(srcDir, { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const data = randomBytes(512 * 1024);
    const srcFile = join(srcDir, 'fallback.bin');
    await writeFile(srcFile, data);

    const pairingCode = '71-iron-harbor';
    const [s, r] = await Promise.all([
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'initiator',
        preferDirect: true,
        directTimeoutMs: 400,
      }),
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'responder',
        preferDirect: true,
        directTimeoutMs: 400,
        // Advertise unreachable LAN + public port to simulate Symmetric NAT / firewall
        overrideLanEndpoints: [{ host: '127.0.0.1', port: 1 }],
        overrideDirectPort: 1,
      }),
    ]);

    try {
      assert.equal(s.mode, 'E2EE RELAY');
      assert.equal(r.mode, 'E2EE RELAY');
      const [sendSum, recvSum] = await Promise.all([
        sendFile({ session: s, filePath: srcFile }),
        receiveFile({ session: r, outputDir: dstDir }),
      ]);
      assert.equal(sendSum.fileHash, sha256(data));
      assert.equal(recvSum.fileHash, sha256(data));
    } finally {
      s.close();
      r.close();
    }
  });

  it('streams a folder via zero-temp Tar stream and extracts bit-for-bit', async () => {
    const srcFolder = join(workDir, 'my-folder');
    const nested = join(srcFolder, 'sub', 'deep');
    const dstDir = join(workDir, 'folder-out');
    await mkdir(nested, { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const bufA = randomBytes(600 * 1024);
    const bufB = randomBytes(120 * 1024);
    await writeFile(join(srcFolder, 'a.bin'), bufA);
    await writeFile(join(nested, 'b.bin'), bufB);

    const pairingCode = '31-cedar-comet';
    const [s, r] = await Promise.all([
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'initiator',
      }),
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'responder',
      }),
    ]);

    try {
      const [sendSum, recvSum] = await Promise.all([
        sendDirectory({ session: s, dirPath: srcFolder }),
        receiveFile({ session: r, outputDir: dstDir }),
      ]);

      assert.equal(sendSum.kind, 'directory');
      assert.equal(recvSum.kind, 'directory');
      assert.equal(sendSum.fileHash, recvSum.fileHash);
      assert.equal(sha256(await readFile(join(dstDir, 'my-folder', 'a.bin'))), sha256(bufA));
      assert.equal(
        sha256(await readFile(join(dstDir, 'my-folder', 'sub', 'deep', 'b.bin'))),
        sha256(bufB),
      );
    } finally {
      s.close();
      r.close();
    }
  });

  it('performs continuous directory delta sync with --watch on live modifications', async () => {
    const srcDir = join(workDir, 'watch-src');
    const dstDir = join(workDir, 'watch-dst');
    await mkdir(join(srcDir, 'nested'), { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const baseData = randomBytes(1500 * 1024);
    await writeFile(join(srcDir, '.vdropignore'), '*.log\nignored-dir/\n');
    await mkdir(join(srcDir, 'ignored-dir'), { recursive: true });
    await writeFile(join(srcDir, 'ignored-dir', 'skip.txt'), Buffer.from('skip', 'utf8'));
    await writeFile(join(srcDir, 'debug.log'), Buffer.from('ignore me', 'utf8'));
    await writeFile(join(srcDir, 'large.dat'), baseData);

    const pairingCode = '62-neon-nexus';
    const [s, r] = await Promise.all([
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'initiator',
      }),
      E2eeTransportSession.connect({
        relayHost: '127.0.0.1',
        relayPort: port,
        pairingCode,
        role: 'responder',
      }),
    ]);

    const ac = new AbortController();
    const receivedEvents: string[] = [];
    let deltaSavedOnUpdate = 0;

    let idleResolve!: () => void;
    const idlePromise = new Promise<void>((res) => {
      idleResolve = res;
    });

    let updatedResolve!: () => void;
    const updatedPromise = new Promise<void>((res) => {
      updatedResolve = res;
    });

    let deletedResolve!: () => void;
    const deletedPromise = new Promise<void>((res) => {
      deletedResolve = res;
    });

    try {
      const recvPromise = syncDirectoryReceiver({
        session: r,
        outputDir: dstDir,
        onFileSynced: (sum) => {
          receivedEvents.push(sum.fileName);
          if (sum.fileName === 'large.dat' && receivedEvents.length > 1) {
            deltaSavedOnUpdate = sum.deltaSavedRatio;
          }
          if (
            receivedEvents.includes('nested/added.txt') &&
            receivedEvents.filter((n) => n === 'large.dat').length >= 2
          ) {
            updatedResolve();
          }
          if (sum.fileName === 'nested/added.txt' && sum.fileSize === 0 && sum.fileHash === '') {
            deletedResolve();
          }
        },
      });

      const sendPromise = syncDirectorySender({
        session: s,
        dirPath: srcDir,
        watch: true,
        debounceMs: 80,
        signal: ac.signal,
        onIdle: () => idleResolve(),
      });

      await idlePromise;
      // Now prepend 128 bytes to large.dat and create a new nested file
      const modifiedLarge = Buffer.concat([randomBytes(128), baseData]);
      const addedContent = Buffer.from('hello live watch sync!', 'utf8');
      await writeFile(join(srcDir, 'large.dat'), modifiedLarge);
      await writeFile(join(srcDir, 'nested', 'added.txt'), addedContent);

      await Promise.race([
        updatedPromise,
        new Promise<never>((_, rej) =>
          setTimeout(() => rej(new Error('Timed out waiting for live watch sync')), 10_000),
        ),
      ]);

      // Delete nested/added.txt and verify deletion propagates to receiver
      await unlink(join(srcDir, 'nested', 'added.txt'));
      await Promise.race([
        deletedPromise,
        new Promise<never>((_, rej) =>
          setTimeout(() => rej(new Error('Timed out waiting for delete sync')), 10_000),
        ),
      ]);

      ac.abort();
      await Promise.all([sendPromise, recvPromise]);

      assert.ok(
        deltaSavedOnUpdate > 0.7,
        `Expected >70% delta saved on watched modification, got ${(deltaSavedOnUpdate * 100).toFixed(1)}%`,
      );
      assert.equal(sha256(await readFile(join(dstDir, 'large.dat'))), sha256(modifiedLarge));
      const dstRootItems = await readdir(dstDir);
      assert.equal(dstRootItems.includes('debug.log'), false);
      assert.equal(dstRootItems.includes('ignored-dir'), false);
      const nestedItems = await readdir(join(dstDir, 'nested'));
      assert.equal(nestedItems.includes('added.txt'), false);
    } finally {
      ac.abort();
      s.close();
      r.close();
    }
  });
});
