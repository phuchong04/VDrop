import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, it } from 'node:test';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN_PATH = resolve(__dirname, '../bin.js');

function runProcess(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolveProc, reject) => {
    const child = spawn(process.execPath, [BIN_PATH, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => {
      stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d: Buffer) => {
      stderr += d.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolveProc({ code: code ?? 1, stdout, stderr });
    });
  });
}

async function startCliRelay(port: number): Promise<ReturnType<typeof spawn>> {
  const relayProc = spawn(
    process.execPath,
    [BIN_PATH, 'relay', '--host', '127.0.0.1', '--port', String(port)],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );

  await new Promise<void>((resolveReady, rejectReady) => {
    let out = '';
    const timer = setTimeout(() => rejectReady(new Error('Relay startup timed out')), 10_000);
    relayProc.stdout.on('data', (chunk: Buffer) => {
      out += chunk.toString('utf8');
      if (out.includes('listening on')) {
        clearTimeout(timer);
        resolveReady();
      }
    });
    relayProc.once('exit', (code) => {
      clearTimeout(timer);
      rejectReady(new Error(`Relay exited prematurely with code ${code}`));
    });
  });

  return relayProc;
}

async function stopCliRelay(relayProc: ReturnType<typeof spawn>): Promise<void> {
  relayProc.kill('SIGTERM');
  await new Promise<void>((resolveExit) => {
    relayProc.once('close', () => resolveExit());
    setTimeout(() => {
      relayProc.kill('SIGKILL');
      resolveExit();
    }, 1000).unref();
  });
}

describe('VDrop CLI 3-process End-to-End', () => {
  let workDir = '';

  before(async () => {
    workDir = await mkdtemp(join(tmpdir(), 'vdrop-cli-e2e-'));
  });

  after(async () => {
    if (workDir) {
      await rm(workDir, { recursive: true, force: true });
    }
  });

  it('shows help text with --help', async () => {
    const res = await runProcess(['--help']);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /vdrop relay/);
    assert.match(res.stdout, /vdrop send/);
    assert.match(res.stdout, /vdrop receive/);
    assert.match(res.stdout, /vdrop sync/);
  });

  it('transfers a file across 3 separate processes: relay -> send -> receive', async () => {
    const srcDir = join(workDir, 'src');
    const dstDir = join(workDir, 'dst');
    await mkdir(srcDir, { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const payload = randomBytes(1024 * 1024 + 512);
    const expectedHash = createHash('sha256').update(payload).digest('hex');
    const srcFile = join(srcDir, 'sample-payload.bin');
    await writeFile(srcFile, payload);

    const relayPort = 18787 + Math.floor(Math.random() * 1000);
    const relayProc = await startCliRelay(relayPort);

    try {
      const pairingCode = '23-quantum-falcon';
      const relayAddr = `127.0.0.1:${relayPort}`;

      const [sendRes, recvRes] = await Promise.all([
        runProcess(['send', srcFile, '--relay', relayAddr, '--code', pairingCode]),
        runProcess(['receive', pairingCode, '--out', dstDir, '--relay', relayAddr]),
      ]);

      assert.equal(sendRes.code, 0, `send failed: ${sendRes.stderr}\n${sendRes.stdout}`);
      assert.equal(recvRes.code, 0, `receive failed: ${recvRes.stderr}\n${recvRes.stdout}`);
      assert.match(sendRes.stdout, /DIRECT P2P/);
      assert.match(recvRes.stdout, /DIRECT P2P/);
      assert.match(sendRes.stdout, new RegExp(expectedHash));
      assert.match(recvRes.stdout, new RegExp(expectedHash));

      const received = await readFile(join(dstDir, 'sample-payload.bin'));
      assert.equal(
        createHash('sha256').update(received).digest('hex'),
        expectedHash,
      );
    } finally {
      await stopCliRelay(relayProc);
    }
  });

  it('streams a folder with `vdrop send <folder>` and `vdrop receive` across 3 processes', async () => {
    const srcFolder = join(workDir, 'cli-folder');
    const dstDir = join(workDir, 'cli-folder-out');
    await mkdir(join(srcFolder, 'docs'), { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const f1 = randomBytes(300 * 1024);
    const f2 = Buffer.from('VDrop streaming tar test\n', 'utf8');
    await writeFile(join(srcFolder, 'data.bin'), f1);
    await writeFile(join(srcFolder, 'docs', 'readme.txt'), f2);

    const relayPort = 19787 + Math.floor(Math.random() * 1000);
    const relayProc = await startCliRelay(relayPort);

    try {
      const pairingCode = '77-amber-matrix';
      const relayAddr = `127.0.0.1:${relayPort}`;

      const [sendRes, recvRes] = await Promise.all([
        runProcess(['send', srcFolder, '--relay', relayAddr, '--code', pairingCode]),
        runProcess(['receive', pairingCode, '--out', dstDir, '--relay', relayAddr]),
      ]);

      assert.equal(sendRes.code, 0, `send folder failed: ${sendRes.stderr}`);
      assert.equal(recvRes.code, 0, `receive folder failed: ${recvRes.stderr}`);

      assert.equal(
        createHash('sha256').update(await readFile(join(dstDir, 'cli-folder', 'data.bin'))).digest('hex'),
        createHash('sha256').update(f1).digest('hex'),
      );
      assert.equal(
        (await readFile(join(dstDir, 'cli-folder', 'docs', 'readme.txt'))).equals(f2),
        true,
      );
    } finally {
      await stopCliRelay(relayProc);
    }
  });

  it('transfers a file in 2-process zero-config mode (`send` + shorthand `<code>`, no relay)', async () => {
    const srcDir = join(workDir, 'zeroconf-src');
    const dstDir = join(workDir, 'zeroconf-dst');
    await mkdir(srcDir, { recursive: true });
    await mkdir(dstDir, { recursive: true });

    const payload = randomBytes(512 * 1024 + 99);
    const expectedHash = createHash('sha256').update(payload).digest('hex');
    const srcFile = join(srcDir, 'magic.bin');
    await writeFile(srcFile, payload);

    const pairingCode = '91-zero-config';
    const sendProcHandle = spawn(
      process.execPath,
      [BIN_PATH, 'send', srcFile, '--code', pairingCode],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    let sendStdout = '';
    let sendStderr = '';
    sendProcHandle.stdout.on('data', (d: Buffer) => {
      sendStdout += d.toString('utf8');
    });
    sendProcHandle.stderr.on('data', (d: Buffer) => {
      sendStderr += d.toString('utf8');
    });

    await new Promise<void>((resolveListening, rejectListening) => {
      const onEarlyExit = (code: number | null) => {
        clearTimeout(timer);
        rejectListening(new Error(`Sender exited early with ${code}: ${sendStderr}`));
      };
      const timer = setTimeout(() => {
        sendProcHandle.off('exit', onEarlyExit);
        sendProcHandle.stdout.off('data', checkReady);
        rejectListening(new Error(`Zero-config sender timed out: ${sendStderr}`));
      }, 10_000);
      const checkReady = () => {
        if (sendStdout.includes('Waiting for receiver')) {
          clearTimeout(timer);
          sendProcHandle.off('exit', onEarlyExit);
          sendProcHandle.stdout.off('data', checkReady);
          resolveListening();
        }
      };
      sendProcHandle.stdout.on('data', checkReady);
      sendProcHandle.once('exit', onEarlyExit);
      checkReady();
    });

    const sendExitPromise = new Promise<number>((resolveExit) => {
      sendProcHandle.once('close', (c) => resolveExit(c ?? 1));
    });

    const recvRes = await runProcess([pairingCode, '--out', dstDir]);
    const sendCode = await sendExitPromise;

    assert.equal(sendCode, 0, `zero-config send failed: ${sendStderr}\n${sendStdout}`);
    assert.equal(recvRes.code, 0, `zero-config recv failed: ${recvRes.stderr}\n${recvRes.stdout}`);
    assert.match(sendStdout, /DIRECT P2P/);
    assert.match(recvRes.stdout, /DIRECT P2P/);

    const received = await readFile(join(dstDir, 'magic.bin'));
    assert.equal(createHash('sha256').update(received).digest('hex'), expectedHash);
  });
});
