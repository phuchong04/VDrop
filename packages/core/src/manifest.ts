import { createHash } from 'node:crypto';
import { open, stat } from 'node:fs/promises';
import { basename } from 'node:path';
import {
  chunkBuffer,
  chunkStream,
  normalizeFastCdcOptions,
  type ChunkRecord,
  type FastCdcOptions,
  type NormalizedFastCdcOptions,
} from './fastcdc.js';
import { createDirectoryTarStream } from './tar.js';

export const MANIFEST_VERSION = 1;

export type ManifestKind = 'file' | 'directory';

export interface FileManifest {
  readonly version: number;
  readonly kind?: ManifestKind;
  readonly deleted?: boolean;
  readonly fileName: string;
  readonly relativePath?: string;
  readonly fileSize: number;
  readonly fileHash: string;
  readonly rootHash: string;
  readonly chunking: NormalizedFastCdcOptions;
  readonly chunks: readonly ChunkRecord[];
}

export interface ManifestDiffResult {
  readonly totalChunks: number;
  readonly totalBytes: number;
  readonly matchedChunks: number;
  readonly matchedBytes: number;
  readonly missingHashes: readonly string[];
  readonly missingChunks: readonly ChunkRecord[];
  readonly missingBytes: number;
  readonly savedRatio: number;
}

export function computeRootHash(chunks: readonly ChunkRecord[]): string {
  const hasher = createHash('sha256');
  hasher.update('vdrop-manifest-root-v1:');
  for (const chunk of chunks) {
    hasher.update(`${chunk.index}:${chunk.offset}:${chunk.length}:${chunk.hash};`);
  }
  return hasher.digest('hex');
}

export function buildManifestFromBuffer(
  data: Uint8Array,
  fileName: string,
  options?: FastCdcOptions & { relativePath?: string },
): FileManifest {
  const chunking = normalizeFastCdcOptions(options);
  const chunks = chunkBuffer(data, chunking);
  const fileHash = createHash('sha256').update(data).digest('hex');
  const rootHash = computeRootHash(chunks);

  const manifest: FileManifest = {
    version: MANIFEST_VERSION,
    fileName,
    fileSize: data.byteLength,
    fileHash,
    rootHash,
    chunking,
    chunks,
  };
  if (options?.relativePath !== undefined) {
    return { ...manifest, relativePath: options.relativePath };
  }
  return manifest;
}

export async function buildManifestFromFile(
  filePath: string,
  options?: FastCdcOptions & { fileName?: string; relativePath?: string },
): Promise<FileManifest> {
  const info = await stat(filePath);
  if (!info.isFile()) {
    throw new Error(`Not a regular file: ${filePath}`);
  }

  const chunking = normalizeFastCdcOptions(options);
  const fileHash = createHash('sha256');
  const chunks: ChunkRecord[] = [];

  const handle = await open(filePath, 'r');
  try {
    const readBuf = Buffer.allocUnsafe(256 * 1024);
    async function* readChunks(): AsyncGenerator<Uint8Array> {
      let pos = 0;
      while (true) {
        const { bytesRead } = await handle.read(readBuf, 0, readBuf.length, pos);
        if (bytesRead === 0) {
          break;
        }
        pos += bytesRead;
        const slice = readBuf.subarray(0, bytesRead);
        fileHash.update(slice);
        yield slice;
      }
    }

    for await (const chunk of chunkStream(readChunks(), chunking)) {
      chunks.push({
        index: chunk.index,
        offset: chunk.offset,
        length: chunk.length,
        hash: chunk.hash,
      });
    }
  } finally {
    await handle.close();
  }

  const manifest: FileManifest = {
    version: MANIFEST_VERSION,
    kind: 'file',
    fileName: options?.fileName ?? basename(filePath),
    fileSize: info.size,
    fileHash: fileHash.digest('hex'),
    rootHash: computeRootHash(chunks),
    chunking,
    chunks,
  };

  if (options?.relativePath !== undefined) {
    return { ...manifest, relativePath: options.relativePath };
  }
  return manifest;
}

/**
 * Builds a FastCDC FileManifest for a directory by streaming it through
 * a deterministic Tar stream without creating any temporary archive on disk.
 */
export async function buildManifestFromDirectory(
  dirPath: string,
  options?: FastCdcOptions & { folderName?: string },
): Promise<FileManifest> {
  const info = await stat(dirPath);
  if (!info.isDirectory()) {
    throw new Error(`Not a directory: ${dirPath}`);
  }

  const folderName = options?.folderName ?? basename(dirPath);
  const chunking = normalizeFastCdcOptions(options);
  const streamHasher = createHash('sha256');
  const chunks: ChunkRecord[] = [];
  let totalSize = 0;

  async function* hashedTarStream(): AsyncGenerator<Uint8Array> {
    for await (const block of createDirectoryTarStream(dirPath, { rootFolderName: folderName })) {
      totalSize += block.byteLength;
      streamHasher.update(block);
      yield block;
    }
  }

  for await (const chunk of chunkStream(hashedTarStream(), chunking)) {
    chunks.push({
      index: chunk.index,
      offset: chunk.offset,
      length: chunk.length,
      hash: chunk.hash,
    });
  }

  return {
    version: MANIFEST_VERSION,
    kind: 'directory',
    fileName: folderName,
    fileSize: totalSize,
    fileHash: streamHasher.digest('hex'),
    rootHash: computeRootHash(chunks),
    chunking,
    chunks,
  };
}

/**
 * Compares a remote FileManifest against locally available chunk hashes.
 * Deduplicates missingHashes while reporting exact byte savings.
 */
export function diffManifest(
  remoteManifest: FileManifest,
  localHashes: ReadonlySet<string>,
): ManifestDiffResult {
  const missingChunks: ChunkRecord[] = [];
  const missingHashSet = new Set<string>();
  const missingHashes: string[] = [];

  let matchedChunks = 0;
  let matchedBytes = 0;
  let missingBytes = 0;

  for (const chunk of remoteManifest.chunks) {
    if (localHashes.has(chunk.hash)) {
      matchedChunks++;
      matchedBytes += chunk.length;
    } else {
      missingChunks.push(chunk);
      missingBytes += chunk.length;
      if (!missingHashSet.has(chunk.hash)) {
        missingHashSet.add(chunk.hash);
        missingHashes.push(chunk.hash);
      }
    }
  }

  const totalBytes = remoteManifest.fileSize;
  const savedRatio = totalBytes > 0 ? matchedBytes / totalBytes : 0;

  return {
    totalChunks: remoteManifest.chunks.length,
    totalBytes,
    matchedChunks,
    matchedBytes,
    missingHashes,
    missingChunks,
    missingBytes,
    savedRatio,
  };
}
