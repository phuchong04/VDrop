import { createHash } from 'node:crypto';
import { mkdir, open, rename, stat, unlink } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, normalize, posix, relative, resolve } from 'node:path';
import {
  buildManifestFromDirectory,
  buildManifestFromFile,
  chunkFileStream,
  chunkStream,
  computeRootHash,
  createDirectoryTarStream,
  diffManifest,
  extractTarStream,
  sha256Hex,
  type ChunkRecord,
  type ChunkWithData,
  type FileManifest,
} from '@vdrop/core';
import { FrameType } from './protocol.js';
import type { ConnectionMode, E2eeTransportSession } from './session.js';

export const DEFAULT_WINDOW_SIZE = 16;
export const DEFAULT_ACK_INTERVAL = 4;

export interface TransferProgress {
  readonly phase: 'scanning' | 'pairing' | 'transferring' | 'verifying' | 'done';
  readonly fileName: string;
  readonly kind?: 'file' | 'directory';
  readonly mode: ConnectionMode;
  readonly totalBytes: number;
  readonly transferredBytes: number;
  readonly matchedBytes: number;
  readonly deltaSavedRatio: number;
  readonly totalChunks: number;
  readonly completedChunks: number;
  readonly bytesPerSecond: number;
}

export interface TransferSummary {
  readonly kind: 'file' | 'directory';
  readonly fileName: string;
  readonly fileSize: number;
  readonly fileHash: string;
  readonly rootHash: string;
  readonly outputPath?: string;
  readonly mode: ConnectionMode;
  readonly deltaSavedRatio: number;
  readonly elapsedMs: number;
  readonly averageBytesPerSecond: number;
}

interface ChunkRequestMessage {
  readonly missingHashes: readonly string[];
  readonly matchedBytes: number;
  readonly totalChunks: number;
}

interface AckMessage {
  readonly receivedChunks: number;
}

interface DoneMessage {
  readonly verified: boolean;
  readonly fileHash: string;
}

function encodeChunkDataPayload(hashHex: string, data: Uint8Array): Buffer {
  const hashBytes = Buffer.from(hashHex, 'hex');
  if (hashBytes.byteLength !== 32) {
    throw new Error(`Invalid SHA-256 hex length: ${hashHex.length}`);
  }
  return Buffer.concat([hashBytes, Buffer.from(data)]);
}

function decodeChunkDataPayload(payload: Buffer): { hashHex: string; data: Buffer } {
  if (payload.byteLength < 32) {
    throw new Error('CHUNK_DATA frame too short for 32-byte SHA-256 prefix');
  }
  return {
    hashHex: payload.subarray(0, 32).toString('hex'),
    data: payload.subarray(32),
  };
}

function resolveRelativeTargetPath(outputDir: string, manifest: FileManifest): string {
  const relRaw = manifest.relativePath ?? manifest.fileName;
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
    throw new Error(`Unsafe target path in manifest: "${relRaw}"`);
  }
  const absOut = resolve(outputDir);
  const full = resolve(absOut, normalize(normalized));
  const rel = relative(absOut, full);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Manifest path escaped output directory: "${relRaw}"`);
  }
  return full;
}

async function streamChunksWithWindow(params: {
  readonly session: E2eeTransportSession;
  readonly manifest: FileManifest;
  readonly chunksSource: AsyncIterable<ChunkWithData>;
  readonly kind: 'file' | 'directory';
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const { session, manifest, chunksSource, kind, onProgress } = params;
  const windowSize = DEFAULT_WINDOW_SIZE;
  const startTime = Date.now();

  await session.sendJson(FrameType.MANIFEST, manifest);

  const reqFrame = await session.receiveEncrypted(60_000);
  if (reqFrame.type !== FrameType.CHUNK_REQ) {
    throw new Error(`Expected CHUNK_REQ, got frame 0x${reqFrame.type.toString(16)}`);
  }
  const chunkReq = JSON.parse(reqFrame.payload.toString('utf8')) as ChunkRequestMessage;
  const neededHashes = new Set(chunkReq.missingHashes);
  const deltaSavedRatio =
    manifest.fileSize > 0 ? chunkReq.matchedBytes / manifest.fileSize : 0;

  let sentUniqueChunks = 0;
  let ackedChunks = 0;
  let transferredWireBytes = 0;
  const transferStart = Date.now();

  const waitForAck = async (): Promise<void> => {
    const ackFrame = await session.receiveEncrypted(60_000);
    if (ackFrame.type !== FrameType.ACK) {
      throw new Error(`Expected ACK, got frame 0x${ackFrame.type.toString(16)}`);
    }
    const ack = JSON.parse(ackFrame.payload.toString('utf8')) as AckMessage;
    ackedChunks = Math.max(ackedChunks, ack.receivedChunks);
  };

  if (neededHashes.size > 0) {
    for await (const chunk of chunksSource) {
      if (!neededHashes.has(chunk.hash)) {
        continue;
      }
      neededHashes.delete(chunk.hash);

      while (sentUniqueChunks - ackedChunks >= windowSize) {
        await waitForAck();
      }

      const payload = encodeChunkDataPayload(chunk.hash, chunk.data);
      await session.sendEncrypted(FrameType.CHUNK_DATA, payload);

      sentUniqueChunks++;
      transferredWireBytes += chunk.length;

      const elapsedSec = Math.max(0.001, (Date.now() - transferStart) / 1000);
      onProgress?.({
        phase: 'transferring',
        fileName: manifest.fileName,
        kind,
        mode: session.mode,
        totalBytes: manifest.fileSize,
        transferredBytes: chunkReq.matchedBytes + transferredWireBytes,
        matchedBytes: chunkReq.matchedBytes,
        deltaSavedRatio,
        totalChunks: chunkReq.missingHashes.length,
        completedChunks: sentUniqueChunks,
        bytesPerSecond: transferredWireBytes / elapsedSec,
      });

      if (neededHashes.size === 0) {
        break;
      }
    }
  }

  while (ackedChunks < sentUniqueChunks) {
    await waitForAck();
  }

  await session.sendJson(FrameType.DONE, {
    fileHash: manifest.fileHash,
    rootHash: manifest.rootHash,
  });

  const doneAck = await session.receiveEncrypted(60_000);
  if (doneAck.type !== FrameType.DONE) {
    throw new Error(`Expected final DONE confirmation, got 0x${doneAck.type.toString(16)}`);
  }
  const summaryMsg = JSON.parse(doneAck.payload.toString('utf8')) as DoneMessage;
  if (!summaryMsg.verified || summaryMsg.fileHash !== manifest.fileHash) {
    throw new Error('Receiver reported integrity verification failure');
  }

  const elapsedMs = Date.now() - startTime;
  const avgSpeed = elapsedMs > 0 ? (manifest.fileSize * 1000) / elapsedMs : manifest.fileSize;

  onProgress?.({
    phase: 'done',
    fileName: manifest.fileName,
    kind,
    mode: session.mode,
    totalBytes: manifest.fileSize,
    transferredBytes: manifest.fileSize,
    matchedBytes: chunkReq.matchedBytes,
    deltaSavedRatio,
    totalChunks: manifest.chunks.length,
    completedChunks: manifest.chunks.length,
    bytesPerSecond: avgSpeed,
  });

  return {
    kind,
    fileName: manifest.fileName,
    fileSize: manifest.fileSize,
    fileHash: manifest.fileHash,
    rootHash: manifest.rootHash,
    mode: session.mode,
    deltaSavedRatio,
    elapsedMs,
    averageBytesPerSecond: avgSpeed,
  };
}

export async function sendFile(params: {
  readonly session: E2eeTransportSession;
  readonly filePath: string;
  readonly relativePath?: string;
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const { session, filePath, relativePath, onProgress } = params;

  onProgress?.({
    phase: 'scanning',
    fileName: relativePath ?? basename(filePath),
    kind: 'file',
    mode: session.mode,
    totalBytes: 0,
    transferredBytes: 0,
    matchedBytes: 0,
    deltaSavedRatio: 0,
    totalChunks: 0,
    completedChunks: 0,
    bytesPerSecond: 0,
  });

  const manifest = await buildManifestFromFile(
    filePath,
    relativePath !== undefined ? { relativePath } : undefined,
  );

  return streamChunksWithWindow({
    session,
    manifest,
    chunksSource: chunkFileStream(filePath, manifest.chunking),
    kind: 'file',
    ...(onProgress ? { onProgress } : {}),
  });
}

/**
 * Streams a directory directly via Tar stream + FastCDC without creating
 * any temporary archive file on disk.
 */
export async function sendDirectory(params: {
  readonly session: E2eeTransportSession;
  readonly dirPath: string;
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const { session, dirPath, onProgress } = params;
  const folderName = basename(resolve(dirPath));

  onProgress?.({
    phase: 'scanning',
    fileName: folderName,
    kind: 'directory',
    mode: session.mode,
    totalBytes: 0,
    transferredBytes: 0,
    matchedBytes: 0,
    deltaSavedRatio: 0,
    totalChunks: 0,
    completedChunks: 0,
    bytesPerSecond: 0,
  });

  const manifest = await buildManifestFromDirectory(dirPath, { folderName });
  const tarChunks = chunkStream(
    createDirectoryTarStream(dirPath, { rootFolderName: folderName }),
    manifest.chunking,
  );

  return streamChunksWithWindow({
    session,
    manifest,
    chunksSource: tarChunks,
    kind: 'directory',
    ...(onProgress ? { onProgress } : {}),
  });
}

export async function sendPath(params: {
  readonly session: E2eeTransportSession;
  readonly targetPath: string;
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const info = await stat(params.targetPath);
  if (info.isDirectory()) {
    return sendDirectory({
      session: params.session,
      dirPath: params.targetPath,
      ...(params.onProgress ? { onProgress: params.onProgress } : {}),
    });
  }
  if (info.isFile()) {
    return sendFile({
      session: params.session,
      filePath: params.targetPath,
      ...(params.onProgress ? { onProgress: params.onProgress } : {}),
    });
  }
  throw new Error(`Unsupported target type (neither file nor directory): ${params.targetPath}`);
}

async function scanExistingChunks(
  candidatePath: string,
  chunking: FileManifest['chunking'],
): Promise<Map<string, ChunkRecord>> {
  const map = new Map<string, ChunkRecord>();
  try {
    const info = await stat(candidatePath);
    if (!info.isFile() || info.size === 0) {
      return map;
    }
    for await (const chunk of chunkFileStream(candidatePath, chunking)) {
      if (!map.has(chunk.hash)) {
        map.set(chunk.hash, {
          index: chunk.index,
          offset: chunk.offset,
          length: chunk.length,
          hash: chunk.hash,
        });
      }
    }
  } catch {
    // Candidate does not exist yet
  }
  return map;
}

async function computeFileSha256(filePath: string): Promise<string> {
  const hash = createHash('sha256');
  const handle = await open(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(256 * 1024);
    let pos = 0;
    while (true) {
      const { bytesRead } = await handle.read(buf, 0, buf.length, pos);
      if (bytesRead === 0) break;
      pos += bytesRead;
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    await handle.close();
  }
  return hash.digest('hex');
}

async function receiveDirectoryStream(params: {
  readonly session: E2eeTransportSession;
  readonly manifest: FileManifest;
  readonly outputDir: string;
  readonly startTime: number;
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const { session, manifest, outputDir, startTime, onProgress } = params;
  const diff = diffManifest(manifest, new Set());

  // Identify chunks that appear more than once so deduplicated chunks can be replayed
  const hashOccurrences = new Map<string, number>();
  for (const c of manifest.chunks) {
    hashOccurrences.set(c.hash, (hashOccurrences.get(c.hash) ?? 0) + 1);
  }
  const reusableChunks = new Map<string, Buffer>();
  const arrivedChunks = new Map<string, Buffer>();

  await session.sendJson(FrameType.CHUNK_REQ, {
    missingHashes: diff.missingHashes,
    matchedBytes: 0,
    totalChunks: manifest.chunks.length,
  } satisfies ChunkRequestMessage);

  const streamHasher = createHash('sha256');
  const expectedMissing = new Set(diff.missingHashes);
  let receivedUnique = 0;
  let receivedWireBytes = 0;
  const transferStart = Date.now();

  // Stream incoming verified chunks sequentially directly into Tar extractor
  async function* verifiedOrderedTarStream(): AsyncGenerator<Buffer> {
    let nextChunkIdx = 0;

    while (nextChunkIdx < manifest.chunks.length) {
      const expectedChunk = manifest.chunks[nextChunkIdx]!;
      const cached =
        reusableChunks.get(expectedChunk.hash) ?? arrivedChunks.get(expectedChunk.hash);

      if (cached !== undefined) {
        if ((hashOccurrences.get(expectedChunk.hash) ?? 1) <= 1) {
          arrivedChunks.delete(expectedChunk.hash);
        }
        if (cached.byteLength !== expectedChunk.length) {
          throw new Error(`Directory tar chunk length mismatch for ${expectedChunk.hash}`);
        }
        streamHasher.update(cached);
        yield cached;
        nextChunkIdx++;
        continue;
      }

      const frame = await session.receiveEncrypted(60_000);
      if (frame.type !== FrameType.CHUNK_DATA) {
        throw new Error(`Expected CHUNK_DATA, got 0x${frame.type.toString(16)}`);
      }
      const { hashHex, data } = decodeChunkDataPayload(frame.payload);
      if (!expectedMissing.has(hashHex)) {
        throw new Error(`Unexpected chunk hash in directory stream: ${hashHex}`);
      }
      if (sha256Hex(data) !== hashHex) {
        throw new Error(`Chunk SHA-256 verification failed: ${hashHex}`);
      }

      expectedMissing.delete(hashHex);
      receivedUnique++;
      receivedWireBytes += data.byteLength;

      if ((hashOccurrences.get(hashHex) ?? 1) > 1) {
        reusableChunks.set(hashHex, data);
      } else {
        arrivedChunks.set(hashHex, data);
      }

      if (receivedUnique % DEFAULT_ACK_INTERVAL === 0 || expectedMissing.size === 0) {
        await session.sendJson(FrameType.ACK, {
          receivedChunks: receivedUnique,
        } satisfies AckMessage);
      }

      const elapsedSec = Math.max(0.001, (Date.now() - transferStart) / 1000);
      onProgress?.({
        phase: 'transferring',
        fileName: manifest.fileName,
        kind: 'directory',
        mode: session.mode,
        totalBytes: manifest.fileSize,
        transferredBytes: receivedWireBytes,
        matchedBytes: 0,
        deltaSavedRatio: 0,
        totalChunks: diff.missingHashes.length,
        completedChunks: receivedUnique,
        bytesPerSecond: receivedWireBytes / elapsedSec,
      });
    }
  }

  await extractTarStream(verifiedOrderedTarStream(), outputDir);

  const senderDone = await session.receiveEncrypted(60_000);
  if (senderDone.type !== FrameType.DONE) {
    throw new Error(`Expected DONE from sender, got 0x${senderDone.type.toString(16)}`);
  }

  const finalStreamHash = streamHasher.digest('hex');
  if (finalStreamHash !== manifest.fileHash) {
    throw new Error(
      `Directory Tar stream SHA-256 mismatch: expected ${manifest.fileHash}, got ${finalStreamHash}`,
    );
  }

  await session.sendJson(FrameType.DONE, {
    verified: true,
    fileHash: finalStreamHash,
  } satisfies DoneMessage);

  const elapsedMs = Date.now() - startTime;
  const avgSpeed = elapsedMs > 0 ? (manifest.fileSize * 1000) / elapsedMs : manifest.fileSize;
  const extractedRoot = join(outputDir, manifest.fileName);

  onProgress?.({
    phase: 'done',
    fileName: manifest.fileName,
    kind: 'directory',
    mode: session.mode,
    totalBytes: manifest.fileSize,
    transferredBytes: manifest.fileSize,
    matchedBytes: 0,
    deltaSavedRatio: 0,
    totalChunks: manifest.chunks.length,
    completedChunks: manifest.chunks.length,
    bytesPerSecond: avgSpeed,
  });

  return {
    kind: 'directory',
    fileName: manifest.fileName,
    fileSize: manifest.fileSize,
    fileHash: finalStreamHash,
    rootHash: manifest.rootHash,
    outputPath: extractedRoot,
    mode: session.mode,
    deltaSavedRatio: 0,
    elapsedMs,
    averageBytesPerSecond: avgSpeed,
  };
}

export async function receiveSingleManifest(params: {
  readonly session: E2eeTransportSession;
  readonly manifest: FileManifest;
  readonly outputDir: string;
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const { session, manifest, outputDir, onProgress } = params;
  const startTime = Date.now();

  if (computeRootHash(manifest.chunks) !== manifest.rootHash) {
    throw new Error('Manifest rootHash verification failed');
  }

  if (manifest.kind === 'directory') {
    return receiveDirectoryStream({
      session,
      manifest,
      outputDir,
      startTime,
      ...(onProgress ? { onProgress } : {}),
    });
  }

  const finalPath = resolveRelativeTargetPath(outputDir, manifest);
  await mkdir(dirname(finalPath), { recursive: true });
  const partPath = join(dirname(finalPath), `.${basename(finalPath)}.vdrop.part`);

  const existingMap = await scanExistingChunks(partPath, manifest.chunking);
  let seedSourcePath = partPath;
  if (existingMap.size === 0) {
    const targetMap = await scanExistingChunks(finalPath, manifest.chunking);
    if (targetMap.size > 0) {
      for (const [h, rec] of targetMap) {
        existingMap.set(h, rec);
      }
      seedSourcePath = finalPath;
    }
  }

  const localHashes = new Set(existingMap.keys());
  const diff = diffManifest(manifest, localHashes);

  const hashToTargets = new Map<string, ChunkRecord[]>();
  for (const chunk of manifest.chunks) {
    const list = hashToTargets.get(chunk.hash);
    if (list !== undefined) {
      list.push(chunk);
    } else {
      hashToTargets.set(chunk.hash, [chunk]);
    }
  }

  const stagedPath =
    seedSourcePath === partPath && existingMap.size > 0 ? `${partPath}.staging` : partPath;
  const outHandle = await open(stagedPath, 'w+');
  let closed = false;

  try {
    await outHandle.truncate(manifest.fileSize);

    if (existingMap.size > 0) {
      const seedHandle = await open(seedSourcePath, 'r');
      try {
        for (const [hash, localRec] of existingMap) {
          const targets = hashToTargets.get(hash);
          if (targets === undefined) continue;
          const buf = Buffer.allocUnsafe(localRec.length);
          const { bytesRead } = await seedHandle.read(buf, 0, localRec.length, localRec.offset);
          if (bytesRead !== localRec.length || sha256Hex(buf) !== hash) {
            continue;
          }
          for (const target of targets) {
            await outHandle.write(buf, 0, target.length, target.offset);
          }
        }
      } finally {
        await seedHandle.close();
      }
    }

    const reqMsg: ChunkRequestMessage = {
      missingHashes: diff.missingHashes,
      matchedBytes: diff.matchedBytes,
      totalChunks: manifest.chunks.length,
    };
    await session.sendJson(FrameType.CHUNK_REQ, reqMsg);

    const expectedMissing = new Set(diff.missingHashes);
    let receivedUnique = 0;
    let receivedWireBytes = 0;
    const transferStart = Date.now();

    while (expectedMissing.size > 0) {
      const frame = await session.receiveEncrypted(60_000);
      if (frame.type !== FrameType.CHUNK_DATA) {
        throw new Error(`Expected CHUNK_DATA, got 0x${frame.type.toString(16)}`);
      }

      const { hashHex, data } = decodeChunkDataPayload(frame.payload);
      if (!expectedMissing.has(hashHex)) {
        throw new Error(`Unexpected or duplicate chunk hash received: ${hashHex}`);
      }

      const actualHash = sha256Hex(data);
      if (actualHash !== hashHex) {
        throw new Error(`Chunk SHA-256 verification failed: expected ${hashHex}, got ${actualHash}`);
      }

      const targets = hashToTargets.get(hashHex);
      if (targets === undefined || targets.length === 0) {
        throw new Error(`No target offset found for chunk ${hashHex}`);
      }

      for (const target of targets) {
        if (data.byteLength !== target.length) {
          throw new Error(
            `Chunk length mismatch for ${hashHex}: expected ${target.length}, got ${data.byteLength}`,
          );
        }
        await outHandle.write(data, 0, target.length, target.offset);
      }

      expectedMissing.delete(hashHex);
      receivedUnique++;
      receivedWireBytes += data.byteLength;

      if (receivedUnique % DEFAULT_ACK_INTERVAL === 0 || expectedMissing.size === 0) {
        const ack: AckMessage = { receivedChunks: receivedUnique };
        await session.sendJson(FrameType.ACK, ack);
      }

      const elapsedSec = Math.max(0.001, (Date.now() - transferStart) / 1000);
      onProgress?.({
        phase: 'transferring',
        fileName: manifest.relativePath ?? manifest.fileName,
        kind: 'file',
        mode: session.mode,
        totalBytes: manifest.fileSize,
        transferredBytes: diff.matchedBytes + receivedWireBytes,
        matchedBytes: diff.matchedBytes,
        deltaSavedRatio: diff.savedRatio,
        totalChunks: diff.missingHashes.length,
        completedChunks: receivedUnique,
        bytesPerSecond: receivedWireBytes / elapsedSec,
      });
    }

    const senderDone = await session.receiveEncrypted(60_000);
    if (senderDone.type !== FrameType.DONE) {
      throw new Error(`Expected DONE from sender, got 0x${senderDone.type.toString(16)}`);
    }

    onProgress?.({
      phase: 'verifying',
      fileName: manifest.relativePath ?? manifest.fileName,
      kind: 'file',
      mode: session.mode,
      totalBytes: manifest.fileSize,
      transferredBytes: manifest.fileSize,
      matchedBytes: diff.matchedBytes,
      deltaSavedRatio: diff.savedRatio,
      totalChunks: manifest.chunks.length,
      completedChunks: manifest.chunks.length,
      bytesPerSecond: 0,
    });

    await outHandle.sync();
    await outHandle.close();
    closed = true;

    const finalHash = await computeFileSha256(stagedPath);
    if (finalHash !== manifest.fileHash) {
      throw new Error(
        `Final file SHA-256 mismatch: expected ${manifest.fileHash}, got ${finalHash}`,
      );
    }

    await rename(stagedPath, finalPath);
    if (stagedPath !== partPath) {
      await unlink(partPath).catch(() => undefined);
    }

    await session.sendJson(FrameType.DONE, {
      verified: true,
      fileHash: finalHash,
    });

    const elapsedMs = Date.now() - startTime;
    const avgSpeed = elapsedMs > 0 ? (manifest.fileSize * 1000) / elapsedMs : manifest.fileSize;

    onProgress?.({
      phase: 'done',
      fileName: manifest.relativePath ?? manifest.fileName,
      kind: 'file',
      mode: session.mode,
      totalBytes: manifest.fileSize,
      transferredBytes: manifest.fileSize,
      matchedBytes: diff.matchedBytes,
      deltaSavedRatio: diff.savedRatio,
      totalChunks: manifest.chunks.length,
      completedChunks: manifest.chunks.length,
      bytesPerSecond: avgSpeed,
    });

    return {
      kind: 'file',
      fileName: manifest.relativePath ?? manifest.fileName,
      fileSize: manifest.fileSize,
      fileHash: finalHash,
      rootHash: manifest.rootHash,
      outputPath: finalPath,
      mode: session.mode,
      deltaSavedRatio: diff.savedRatio,
      elapsedMs,
      averageBytesPerSecond: avgSpeed,
    };
  } catch (err) {
    if (!closed) {
      await outHandle.close().catch(() => undefined);
      closed = true;
    }
    if (stagedPath !== partPath) {
      await rename(stagedPath, partPath).catch(() => undefined);
    }
    throw err;
  } finally {
    if (!closed) {
      await outHandle.close().catch(() => undefined);
    }
  }
}

export async function receiveFile(params: {
  readonly session: E2eeTransportSession;
  readonly outputDir: string;
  readonly onProgress?: (progress: TransferProgress) => void;
}): Promise<TransferSummary> {
  const { session, outputDir, onProgress } = params;
  const manifestFrame = await session.receiveEncrypted(60_000);
  if (manifestFrame.type !== FrameType.MANIFEST) {
    throw new Error(`Expected MANIFEST, got 0x${manifestFrame.type.toString(16)}`);
  }
  const manifest = JSON.parse(manifestFrame.payload.toString('utf8')) as FileManifest;
  return receiveSingleManifest({
    session,
    manifest,
    outputDir,
    ...(onProgress ? { onProgress } : {}),
  });
}
