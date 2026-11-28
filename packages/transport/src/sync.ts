import { watch } from 'node:fs';
import { stat } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { collectDirectoryEntries, type FileManifest } from '@vdrop/core';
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

/**
 * Runs an initial multi-file delta sync of `dirPath` over an established E2EE session,
 * and if `watch: true`, monitors directory changes in real time until aborted.
 */
export async function syncDirectorySender(options: SyncDirectoryOptions): Promise<SyncFileEvent[]> {
  const absDir = resolve(options.dirPath);
  const synced: SyncFileEvent[] = [];

  await options.session.sendJson(FrameType.ACK, { mode: 'sync' });

  const entries = await collectDirectoryEntries(absDir);
  for (const entry of entries) {
    if (entry.isDirectory) continue;
    if (options.signal?.aborted) break;

    const summary = await sendFile({
      session: options.session,
      filePath: entry.fullPath,
      relativePath: entry.tarPath,
      ...(options.onProgress ? { onProgress: options.onProgress } : {}),
    });
    const ev: SyncFileEvent = { relativePath: entry.tarPath, summary };
    synced.push(ev);
    options.onFileSynced?.(ev);
  }

  if (!options.watch || options.signal?.aborted) {
    await options.session.sendJson(FrameType.DONE, { syncComplete: true });
    return synced;
  }

  options.onIdle?.();

  // Continuous watch loop serialized through a single-flight queue
  const pendingPaths = new Set<string>();
  const debounceTimers = new Map<string, NodeJS.Timeout>();
  const debounceMs = options.debounceMs ?? 250;
  let processing = false;
  let stopped = false;

  let resolveStop!: () => void;
  const stopPromise = new Promise<void>((r) => {
    resolveStop = r;
  });

  const flushQueue = async () => {
    if (processing || stopped) return;
    processing = true;
    try {
      while (pendingPaths.size > 0 && !stopped) {
        const nextRel = pendingPaths.values().next().value as string;
        pendingPaths.delete(nextRel);
        const fullPath = join(absDir, nextRel);

        let info;
        try {
          info = await stat(fullPath);
        } catch {
          continue; // File was deleted or moved before flush
        }
        if (!info.isFile()) continue;

        const summary = await sendFile({
          session: options.session,
          filePath: fullPath,
          relativePath: nextRel,
          ...(options.onProgress ? { onProgress: options.onProgress } : {}),
        });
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
      if (pendingPaths.size > 0 && !stopped) {
        void flushQueue();
      }
    }
  };

  const watcher = watch(absDir, { recursive: true }, (_eventType, filename) => {
    if (stopped || !filename) return;
    const rel = relative(absDir, resolve(absDir, filename)).split(/[/\\]/).join('/');
    if (
      !rel ||
      rel.startsWith('..') ||
      rel.endsWith('.vdrop.part') ||
      rel.endsWith('.vdrop.part.staging')
    ) {
      return;
    }

    const prevTimer = debounceTimers.get(rel);
    if (prevTimer !== undefined) {
      clearTimeout(prevTimer);
    }
    const timer = setTimeout(() => {
      debounceTimers.delete(rel);
      pendingPaths.add(rel);
      void flushQueue();
    }, debounceMs);
    debounceTimers.set(rel, timer);
  });

  const heartbeat = setInterval(() => {
    if (!stopped) {
      void options.session.sendEncrypted(FrameType.PING, Buffer.alloc(0)).catch(() => undefined);
    }
  }, 15_000);

  const onAbort = () => {
    if (stopped) return;
    stopped = true;
    clearInterval(heartbeat);
    watcher.close();
    for (const timer of debounceTimers.values()) {
      clearTimeout(timer);
    }
    debounceTimers.clear();
    void options.session
      .sendJson(FrameType.DONE, { syncComplete: true })
      .catch(() => undefined)
      .finally(() => resolveStop());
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
 * Receives continuous multi-file delta sync updates into `outputDir` until the sender
 * sends final DONE `{ syncComplete: true }`.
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
    // Wait without aggressive timeout when watching continuously
    const frame = await session.receiveEncrypted(300_000);
    if (frame.type === FrameType.ACK) {
      // Optional initial { mode: 'sync' } announcement
      continue;
    }
    if (frame.type === FrameType.DONE) {
      break;
    }
    if (frame.type !== FrameType.MANIFEST) {
      throw new Error(`Expected MANIFEST or DONE during sync, got 0x${frame.type.toString(16)}`);
    }

    const manifest = JSON.parse(frame.payload.toString('utf8')) as FileManifest;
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
