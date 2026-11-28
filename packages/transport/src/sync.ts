import { watch, type FSWatcher } from 'node:fs';
import { readdir, stat, unlink } from 'node:fs/promises';
import { basename, isAbsolute, join, normalize, posix, relative, resolve } from 'node:path';
import {
  collectDirectoryEntries,
  computeRootHash,
  DEFAULT_AVG_CHUNK_SIZE,
  DEFAULT_MAX_CHUNK_SIZE,
  DEFAULT_MIN_CHUNK_SIZE,
  loadIgnoreMatcher,
  MANIFEST_VERSION,
  type FileManifest,
} from '@vdrop/core';
import { FrameType } from './protocol.js';
import type { E2eeTransportSession } from './session.js';
import {
  receiveSingleManifest,
  sendFile,
  type TransferProgress,
  type TransferSummary,
} from './transfer.js';

export interface SyncFileEvent {
  readonly relativePath: string;
  readonly deleted?: boolean;
  readonly summary: TransferSummary;
}

export interface SyncDirectoryOptions {
  readonly session: E2eeTransportSession;
  readonly dirPath: string;
  readonly watch?: boolean;
  readonly debounceMs?: number;
  readonly signal?: AbortSignal;
  readonly onProgress?: (progress: TransferProgress) => void;
  readonly onFileSynced?: (event: SyncFileEvent) => void;
  readonly onIdle?: () => void;
  readonly onError?: (err: Error) => void;
}

function resolveSafeSyncPath(outputDir: string, relRaw: string): string {
  const cleaned = relRaw.replace(/\\/g, '/').replace(/^\/+/, '');
  const normalized = posix.normalize(cleaned);
  if (
    normalized === '' ||
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('../') ||
    normalized.includes('/../') ||
    isAbsolute(normalized) ||
    /^[a-zA-Z]:/.test(normalized)
  ) {
    throw new Error(`Unsafe sync target path: "${relRaw}"`);
  }
  const absOut = resolve(outputDir);
  const full = resolve(absOut, normalize(normalized));
  const rel = relative(absOut, full);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Sync path escaped output directory: "${relRaw}"`);
  }
  return full;
}

async function createCrossPlatformTreeWatcher(
  rootDir: string,
  onChange: (relativePosixPath: string) => void,
): Promise<() => void> {
  if (process.platform === 'win32' || process.platform === 'darwin') {
    const w = watch(rootDir, { recursive: true }, (_ev, filename) => {
      if (!filename) return;
      const rel = relative(rootDir, resolve(rootDir, filename)).split(/[/\\]/).join('/');
      if (rel && !rel.startsWith('..')) {
        onChange(rel);
      }
    });
    return () => w.close();
  }

  // Linux fallback: explicitly watch root + subdirectories so Node 20.x works reliably
  const watchers = new Map<string, FSWatcher>();
  let closed = false;

  const attachDir = async (dir: string): Promise<void> => {
    if (closed || watchers.has(dir)) return;
    try {
      const w = watch(dir, (_ev, filename) => {
        if (closed || !filename) return;
        const full = resolve(dir, filename.toString());
        const rel = relative(rootDir, full).split(/[/\\]/).join('/');
        if (rel && !rel.startsWith('..')) {
          onChange(rel);
        }
        void stat(full)
          .then((info) => {
            if (info.isDirectory()) {
              return attachDir(full);
            }
            return undefined;
          })
          .catch(() => undefined);
      });
      w.on('error', () => undefined);
      watchers.set(dir, w);

      const items = await readdir(dir, { withFileTypes: true });
      for (const item of items) {
        if (item.isDirectory() && item.name !== '.git') {
          await attachDir(join(dir, item.name));
        }
      }
    } catch {
      // Directory may have been removed concurrently
    }
  };

  await attachDir(rootDir);

  return () => {
    closed = true;
    for (const w of watchers.values()) {
      w.close();
    }
    watchers.clear();
  };
}

/**
 * Runs an initial multi-file delta sync of `dirPath` over an established E2EE session,
 * and if `watch: true`, monitors directory changes (add, modify, delete) in real time.
 */
export async function syncDirectorySender(options: SyncDirectoryOptions): Promise<SyncFileEvent[]> {
  const absDir = resolve(options.dirPath);
  const isIgnored = await loadIgnoreMatcher(absDir);
  const synced: SyncFileEvent[] = [];
  const knownFiles = new Set<string>();

  await options.session.sendJson(FrameType.ACK, { mode: 'sync' });

  const entries = await collectDirectoryEntries(absDir);
  for (const entry of entries) {
    if (entry.isDirectory || isIgnored(entry.tarPath)) continue;
    if (options.signal?.aborted) break;

    const summary = await sendFile({
      session: options.session,
      filePath: entry.fullPath,
      relativePath: entry.tarPath,
      ...(options.onProgress ? { onProgress: options.onProgress } : {}),
    });
    knownFiles.add(entry.tarPath);
    const ev: SyncFileEvent = { relativePath: entry.tarPath, summary };
    synced.push(ev);
    options.onFileSynced?.(ev);
  }

  if (!options.watch || options.signal?.aborted) {
    await options.session.sendJson(FrameType.DONE, { syncComplete: true });
    return synced;
  }

  options.onIdle?.();

  const pendingPaths = new Set<string>();
  const debounceTimers = new Map<string, NodeJS.Timeout>();
  const debounceMs = options.debounceMs ?? 250;
  let processing = false;
  let stopped = false;

  let resolveStop!: () => void;
  const stopPromise = new Promise<void>((r) => {
    resolveStop = r;
  });

  const finalizeStop = () => {
    void options.session
      .sendJson(FrameType.DONE, { syncComplete: true })
      .catch(() => undefined)
      .finally(() => resolveStop());
  };

  const sendDeleteNotification = async (relPath: string): Promise<void> => {
    const delManifest: FileManifest = {
      version: MANIFEST_VERSION,
      kind: 'file',
      deleted: true,
      fileName: basename(relPath),
      relativePath: relPath,
      fileSize: 0,
      fileHash: '',
      rootHash: computeRootHash([]),
      chunking: {
        minSize: DEFAULT_MIN_CHUNK_SIZE,
        avgSize: DEFAULT_AVG_CHUNK_SIZE,
        maxSize: DEFAULT_MAX_CHUNK_SIZE,
      },
      chunks: [],
    };
    await options.session.sendJson(FrameType.MANIFEST, delManifest);
    const ack = await options.session.receiveEncrypted(60_000);
    if (ack.type !== FrameType.DONE) {
      throw new Error(`Expected DONE ack for deleted file ${relPath}`);
    }
    knownFiles.delete(relPath);
    const ev: SyncFileEvent = {
      relativePath: relPath,
      deleted: true,
      summary: {
        kind: 'file',
        fileName: relPath,
        fileSize: 0,
        fileHash: '',
        rootHash: delManifest.rootHash,
        mode: options.session.mode,
        deltaSavedRatio: 0,
        elapsedMs: 0,
        averageBytesPerSecond: 0,
      },
    };
    synced.push(ev);
    options.onFileSynced?.(ev);
  };

  const flushQueue = async () => {
    if (processing || stopped) return;
    processing = true;
    try {
      while (pendingPaths.size > 0 && !stopped) {
        const nextRel = pendingPaths.values().next().value as string;
        pendingPaths.delete(nextRel);
        if (isIgnored(nextRel)) continue;

        const fullPath = join(absDir, nextRel);

        let info;
        try {
          info = await stat(fullPath);
        } catch {
          if (knownFiles.has(nextRel)) {
            await sendDeleteNotification(nextRel);
          }
          continue;
        }
        if (!info.isFile()) continue;

        const summary = await sendFile({
          session: options.session,
          filePath: fullPath,
          relativePath: nextRel,
          ...(options.onProgress ? { onProgress: options.onProgress } : {}),
        });
        knownFiles.add(nextRel);
        const ev: SyncFileEvent = { relativePath: nextRel, summary };
        synced.push(ev);
        options.onFileSynced?.(ev);
      }
    } catch (err) {
      if (!stopped) {
        options.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      processing = false;
      if (stopped) {
        finalizeStop();
      } else if (pendingPaths.size > 0) {
        void flushQueue();
      }
    }
  };

  const closeWatcher = await createCrossPlatformTreeWatcher(absDir, (rel) => {
    if (stopped || isIgnored(rel)) return;
    const prevTimer = debounceTimers.get(rel);
    if (prevTimer !== undefined) {
      clearTimeout(prevTimer);
    }
    const timer = setTimeout(() => {
      debounceTimers.delete(rel);
      if (!stopped) {
        pendingPaths.add(rel);
        void flushQueue();
      }
    }, debounceMs);
    debounceTimers.set(rel, timer);
  });

  const heartbeat = setInterval(() => {
    if (!stopped && !processing) {
      void options.session.sendEncrypted(FrameType.PING, Buffer.alloc(0)).catch(() => undefined);
    }
  }, 15_000);

  const onAbort = () => {
    if (stopped) return;
    stopped = true;
    clearInterval(heartbeat);
    closeWatcher();
    for (const timer of debounceTimers.values()) {
      clearTimeout(timer);
    }
    debounceTimers.clear();
    if (!processing) {
      finalizeStop();
    }
  };

  if (options.signal) {
    if (options.signal.aborted) {
      onAbort();
    } else {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }
  }

  await stopPromise;
  return synced;
}

/**
 * Receives continuous multi-file delta sync updates (including deletes) into `outputDir`
 * until the sender sends final DONE `{ syncComplete: true }`.
 */
export async function syncDirectoryReceiver(params: {
  readonly session: E2eeTransportSession;
  readonly outputDir: string;
  readonly onProgress?: (progress: TransferProgress) => void;
  readonly onFileSynced?: (summary: TransferSummary) => void;
}): Promise<TransferSummary[]> {
  const { session, outputDir, onProgress, onFileSynced } = params;
  const received: TransferSummary[] = [];

  while (true) {
    const frame = await session.receiveEncrypted(300_000);
    if (frame.type === FrameType.ACK) {
      continue;
    }
    if (frame.type === FrameType.DONE) {
      break;
    }
    if (frame.type !== FrameType.MANIFEST) {
      throw new Error(`Expected MANIFEST or DONE during sync, got 0x${frame.type.toString(16)}`);
    }

    const manifest = JSON.parse(frame.payload.toString('utf8')) as FileManifest;
    if (manifest.deleted === true) {
      const targetPath = resolveSafeSyncPath(
        outputDir,
        manifest.relativePath ?? manifest.fileName,
      );
      await unlink(targetPath).catch(() => undefined);
      await session.sendJson(FrameType.DONE, { verified: true, fileHash: '' });
      const summary: TransferSummary = {
        kind: 'file',
        fileName: manifest.relativePath ?? manifest.fileName,
        fileSize: 0,
        fileHash: '',
        rootHash: manifest.rootHash,
        outputPath: targetPath,
        mode: session.mode,
        deltaSavedRatio: 0,
        elapsedMs: 0,
        averageBytesPerSecond: 0,
      };
      received.push(summary);
      onFileSynced?.(summary);
      continue;
    }

    const summary = await receiveSingleManifest({
      session,
      manifest,
      outputDir,
      ...(onProgress ? { onProgress } : {}),
    });
    received.push(summary);
    onFileSynced?.(summary);
  }

  return received;
}
