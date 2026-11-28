import { createWriteStream } from 'node:fs';
import { mkdir, open, readdir, rename, stat, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, normalize, posix, relative, resolve } from 'node:path';

const TAR_BLOCK_SIZE = 512;
const ZERO_BLOCK = Buffer.alloc(TAR_BLOCK_SIZE);

export interface TarWalkEntry {
  readonly fullPath: string;
  readonly tarPath: string;
  readonly isDirectory: boolean;
  readonly size: number;
  readonly mode: number;
  readonly mtimeSec: number;
}

export interface TarExtractStats {
  readonly filesExtracted: number;
  readonly directoriesCreated: number;
  readonly totalBytesWritten: number;
}

function writeOctal(buf: Buffer, offset: number, length: number, value: number): void {
  const maxVal = Math.pow(8, length - 1) - 1;
  const clamped = Math.max(0, Math.min(maxVal, Math.floor(value)));
  const str = clamped.toString(8).padStart(length - 1, '0');
  buf.write(str, offset, length - 1, 'ascii');
  buf[offset + length - 1] = 0;
}

function parseOctal(buf: Uint8Array, offset: number, length: number): number {
  let str = '';
  for (let i = 0; i < length; i++) {
    const b = buf[offset + i]!;
    if (b === 0 || b === 32) {
      if (str.length > 0) break;
      continue;
    }
    str += String.fromCharCode(b);
  }
  if (str.length === 0) return 0;
  const parsed = Number.parseInt(str, 8);
  return Number.isFinite(parsed) ? parsed : 0;
}

function readAsciiString(buf: Uint8Array, offset: number, length: number): string {
  let end = offset;
  const max = offset + length;
  while (end < max && buf[end] !== 0) {
    end++;
  }
  return Buffer.from(buf.subarray(offset, end)).toString('utf8');
}

function computeHeaderChecksum(header: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    // Checksum field (bytes 148..155) is treated as ASCII spaces (32)
    sum += i >= 148 && i < 156 ? 32 : header[i]!;
  }
  return sum;
}

function splitUstarPath(tarPath: string): { name: string; prefix: string } | null {
  const nameBytes = Buffer.byteLength(tarPath, 'utf8');
  if (nameBytes <= 100) {
    return { name: tarPath, prefix: '' };
  }
  // Try splitting at a '/' boundary so prefix <= 155 and name <= 100
  for (let idx = tarPath.indexOf('/'); idx !== -1; idx = tarPath.indexOf('/', idx + 1)) {
    const prefix = tarPath.slice(0, idx);
    const name = tarPath.slice(idx + 1);
    if (
      Buffer.byteLength(prefix, 'utf8') <= 155 &&
      Buffer.byteLength(name, 'utf8') <= 100 &&
      name.length > 0
    ) {
      return { name, prefix };
    }
  }
  return null;
}

function createUstarHeader(params: {
  readonly name: string;
  readonly prefix?: string;
  readonly typeFlag: '0' | '5' | 'x';
  readonly size: number;
  readonly mode: number;
  readonly mtimeSec: number;
}): Buffer {
  const header = Buffer.alloc(TAR_BLOCK_SIZE);
  header.write(params.name, 0, 100, 'utf8');
  writeOctal(header, 100, 8, params.mode & 0o7777);
  writeOctal(header, 108, 8, 0); // uid
  writeOctal(header, 116, 8, 0); // gid
  writeOctal(header, 124, 12, params.size);
  writeOctal(header, 136, 12, params.mtimeSec);
  header.fill(0x20, 148, 156); // checksum placeholder
  header[156] = params.typeFlag.charCodeAt(0);
  header.write('ustar', 257, 5, 'ascii');
  header[262] = 0;
  header.write('00', 263, 2, 'ascii');
  if (params.prefix !== undefined && params.prefix.length > 0) {
    header.write(params.prefix, 345, 155, 'utf8');
  }

  const checksum = computeHeaderChecksum(header);
  const chkStr = checksum.toString(8).padStart(6, '0');
  header.write(chkStr, 148, 6, 'ascii');
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

function buildPaxRecord(key: string, value: string): Buffer {
  const body = ` ${key}=${value}\n`;
  // Length includes digits of length itself
  let len = Buffer.byteLength(body, 'utf8') + 1;
  while (true) {
    const line = `${len}${body}`;
    const byteLen = Buffer.byteLength(line, 'utf8');
    if (byteLen === len) {
      return Buffer.from(line, 'utf8');
    }
    len = byteLen;
  }
}

function createHeaderBlocksForEntry(entry: TarWalkEntry): Buffer[] {
  const blocks: Buffer[] = [];
  const split = splitUstarPath(entry.tarPath);
  const needsPaxSize = entry.size > 0o77777777777; // > 8 GiB - 1
  const needsPax = split === null || needsPaxSize;

  if (needsPax) {
    const records: Buffer[] = [];
    if (split === null) {
      records.push(buildPaxRecord('path', entry.tarPath));
    }
    if (needsPaxSize) {
      records.push(buildPaxRecord('size', String(entry.size)));
    }
    const paxData = Buffer.concat(records);
    const paxHeader = createUstarHeader({
      name: 'PaxHeaders.0/entry',
      typeFlag: 'x',
      size: paxData.byteLength,
      mode: 0o644,
      mtimeSec: entry.mtimeSec,
    });
    blocks.push(paxHeader, paxData);
    const rem = paxData.byteLength % TAR_BLOCK_SIZE;
    if (rem !== 0) {
      blocks.push(Buffer.alloc(TAR_BLOCK_SIZE - rem));
    }
  }

  const fallbackName =
    split?.name ?? Buffer.from(entry.tarPath, 'utf8').subarray(0, 99).toString('utf8');
  const mainHeader = createUstarHeader({
    name: fallbackName,
    ...(split?.prefix ? { prefix: split.prefix } : {}),
    typeFlag: entry.isDirectory ? '5' : '0',
    size: needsPaxSize ? 0 : entry.size,
    mode: entry.mode,
    mtimeSec: entry.mtimeSec,
  });
  blocks.push(mainHeader);
  return blocks;
}

/**
 * Walks a directory recursively in deterministic sorted order.
 */
export async function collectDirectoryEntries(
  rootDir: string,
  rootPrefixName?: string,
): Promise<TarWalkEntry[]> {
  const absRoot = resolve(rootDir);
  const entries: TarWalkEntry[] = [];

  async function walk(currentDir: string): Promise<void> {
    const dirItems = await readdir(currentDir, { withFileTypes: true });
    dirItems.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const item of dirItems) {
      // Skip partial transfer artifacts
      if (item.name.endsWith('.vdrop.part') || item.name.endsWith('.vdrop.part.staging')) {
        continue;
      }
      const fullPath = join(currentDir, item.name);
      const rel = relative(absRoot, fullPath).split(/[/\\]/).join('/');
      const tarBase = rootPrefixName ? posix.join(rootPrefixName, rel) : rel;

      if (item.isDirectory()) {
        const info = await stat(fullPath);
        entries.push({
          fullPath,
          tarPath: tarBase.endsWith('/') ? tarBase : `${tarBase}/`,
          isDirectory: true,
          size: 0,
          mode: info.mode || 0o755,
          mtimeSec: Math.floor(info.mtimeMs / 1000),
        });
        await walk(fullPath);
      } else if (item.isFile()) {
        const info = await stat(fullPath);
        entries.push({
          fullPath,
          tarPath: tarBase,
          isDirectory: false,
          size: info.size,
          mode: info.mode || 0o644,
          mtimeSec: Math.floor(info.mtimeMs / 1000),
        });
      }
    }
  }

  await walk(absRoot);
  return entries;
}

/**
 * Streams a directory as a deterministic USTAR/PAX Tar byte stream without
 * creating any temporary archive file on disk.
 */
export async function* createDirectoryTarStream(
  rootDir: string,
  options?: { readonly rootFolderName?: string },
): AsyncGenerator<Buffer> {
  const entries = await collectDirectoryEntries(rootDir, options?.rootFolderName);

  for (const entry of entries) {
    const headerBlocks = createHeaderBlocksForEntry(entry);
    for (const blk of headerBlocks) {
      yield blk;
    }

    if (!entry.isDirectory && entry.size > 0) {
      const handle = await open(entry.fullPath, 'r');
      let remaining = entry.size;
      try {
        const readBuf = Buffer.allocUnsafe(256 * 1024);
        let pos = 0;
        while (remaining > 0) {
          const toRead = Math.min(readBuf.length, remaining);
          const { bytesRead } = await handle.read(readBuf, 0, toRead, pos);
          if (bytesRead === 0) {
            throw new Error(`Unexpected EOF while reading ${entry.fullPath}`);
          }
          pos += bytesRead;
          remaining -= bytesRead;
          yield Buffer.from(readBuf.subarray(0, bytesRead));
        }
      } finally {
        await handle.close();
      }

      const pad = entry.size % TAR_BLOCK_SIZE;
      if (pad !== 0) {
        yield Buffer.alloc(TAR_BLOCK_SIZE - pad);
      }
    }
  }

  // Standard 2x512B EOF zero blocks
  yield ZERO_BLOCK;
  yield ZERO_BLOCK;
}

function sanitizeExtractPath(outputDir: string, rawTarPath: string): string {
  const cleaned = rawTarPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (cleaned.length === 0) {
    throw new Error('Empty path in tar entry');
  }
  const normalized = posix.normalize(cleaned);
  if (
    normalized === '..' ||
    normalized.startsWith('../') ||
    normalized.includes('/../') ||
    isAbsolute(normalized) ||
    /^[a-zA-Z]:/.test(normalized)
  ) {
    throw new Error(`Unsafe path traversal detected in tar entry: "${rawTarPath}"`);
  }
  const absOut = resolve(outputDir);
  const target = resolve(absOut, normalize(normalized));
  const rel = relative(absOut, target);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Escaped output directory in tar entry: "${rawTarPath}"`);
  }
  return target;
}

function parsePaxRecords(data: Buffer): Map<string, string> {
  const result = new Map<string, string>();
  let pos = 0;
  while (pos < data.byteLength) {
    const spaceIdx = data.indexOf(0x20, pos);
    if (spaceIdx === -1) break;
    const lenStr = data.subarray(pos, spaceIdx).toString('ascii');
    const recLen = Number.parseInt(lenStr, 10);
    if (!Number.isInteger(recLen) || recLen <= 0 || pos + recLen > data.byteLength) {
      break;
    }
    const line = data.subarray(spaceIdx + 1, pos + recLen).toString('utf8');
    const trimmed = line.endsWith('\n') ? line.slice(0, -1) : line;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx !== -1) {
      result.set(trimmed.slice(0, eqIdx), trimmed.slice(eqIdx + 1));
    }
    pos += recLen;
  }
  return result;
}

function isZeroBlock(block: Uint8Array): boolean {
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

/**
 * Extracts a Tar stream directly onto disk using atomic `.vdrop.part` files per entry,
 * never storing an intermediate archive on disk.
 */
export async function extractTarStream(
  source: AsyncIterable<Uint8Array>,
  outputDir: string,
): Promise<TarExtractStats> {
  await mkdir(outputDir, { recursive: true });

  let pending: Buffer = Buffer.alloc(0);
  let state: 'header' | 'file_data' | 'file_pad' | 'pax_data' | 'pax_pad' = 'header';
  let paxAttrs = new Map<string, string>();
  let currentBytesRemaining = 0;
  let currentPadBytes = 0;
  let paxChunks: Buffer[] = [];
  let activeFileStream: ReturnType<typeof createWriteStream> | null = null;
  let activePartPath = '';
  let activeFinalPath = '';
  let filesExtracted = 0;
  let directoriesCreated = 0;
  let totalBytesWritten = 0;

  const writeStreamChunk = async (
    stream: ReturnType<typeof createWriteStream>,
    data: Buffer,
  ): Promise<void> => {
    if (!stream.write(data)) {
      await new Promise<void>((resolveWrite, rejectWrite) => {
        const onDrain = () => {
          stream.off('error', onErr);
          resolveWrite();
        };
        const onErr = (err: Error) => {
          stream.off('drain', onDrain);
          rejectWrite(err);
        };
        stream.once('drain', onDrain);
        stream.once('error', onErr);
      });
    }
  };

  const closeActiveFile = async (): Promise<void> => {
    if (activeFileStream === null) return;
    const stream = activeFileStream;
    activeFileStream = null;
    await new Promise<void>((resolveClose, rejectClose) => {
      stream.once('error', rejectClose);
      stream.end(() => resolveClose());
    });
    await rename(activePartPath, activeFinalPath);
    filesExtracted++;
  };

  try {
    for await (const incoming of source) {
      pending =
        pending.byteLength === 0
          ? Buffer.from(incoming)
          : Buffer.concat([pending, Buffer.from(incoming)]);

      while (pending.byteLength > 0) {
        if (state === 'header') {
          if (pending.byteLength < TAR_BLOCK_SIZE) break;
          const header = pending.subarray(0, TAR_BLOCK_SIZE);
          pending =
            pending.byteLength === TAR_BLOCK_SIZE
              ? Buffer.alloc(0)
              : Buffer.from(pending.subarray(TAR_BLOCK_SIZE));

          if (isZeroBlock(header)) {
            paxAttrs.clear();
            continue;
          }

          const expectedSum = parseOctal(header, 148, 8);
          const actualSum = computeHeaderChecksum(header);
          if (expectedSum !== actualSum) {
            throw new Error(`Invalid tar header checksum: ${actualSum} !== ${expectedSum}`);
          }

          const rawName = readAsciiString(header, 0, 100);
          const rawPrefix = readAsciiString(header, 345, 155);
          const ustarPath = rawPrefix ? `${rawPrefix}/${rawName}` : rawName;
          const entryPath = paxAttrs.get('path') ?? ustarPath;
          const sizeAttr = paxAttrs.get('size');
          const size =
            sizeAttr !== undefined ? Number.parseInt(sizeAttr, 10) : parseOctal(header, 124, 12);
          const typeChar = String.fromCharCode(header[156]! || 48);

          if (typeChar === 'x') {
            paxAttrs = new Map();
            paxChunks = [];
            currentBytesRemaining = size;
            const rem = size % TAR_BLOCK_SIZE;
            currentPadBytes = rem === 0 ? 0 : TAR_BLOCK_SIZE - rem;
            state = size > 0 ? 'pax_data' : 'header';
            continue;
          }

          paxAttrs.clear();
          const targetPath = sanitizeExtractPath(outputDir, entryPath);

          if (typeChar === '5' || entryPath.endsWith('/')) {
            await mkdir(targetPath, { recursive: true });
            directoriesCreated++;
            state = 'header';
          } else {
            await mkdir(dirname(targetPath), { recursive: true });
            activeFinalPath = targetPath;
            activePartPath = `${targetPath}.vdrop.part`;
            activeFileStream = createWriteStream(activePartPath);

            if (size === 0) {
              await closeActiveFile();
              state = 'header';
            } else {
              currentBytesRemaining = size;
              const rem = size % TAR_BLOCK_SIZE;
              currentPadBytes = rem === 0 ? 0 : TAR_BLOCK_SIZE - rem;
              state = 'file_data';
            }
          }
        } else if (state === 'pax_data') {
          const take = Math.min(currentBytesRemaining, pending.byteLength);
          paxChunks.push(Buffer.from(pending.subarray(0, take)));
          pending =
            take === pending.byteLength
              ? Buffer.alloc(0)
              : Buffer.from(pending.subarray(take));
          currentBytesRemaining -= take;
          if (currentBytesRemaining === 0) {
            paxAttrs = parsePaxRecords(Buffer.concat(paxChunks));
            paxChunks = [];
            state = currentPadBytes > 0 ? 'pax_pad' : 'header';
          }
        } else if (state === 'pax_pad') {
          const take = Math.min(currentPadBytes, pending.byteLength);
          pending =
            take === pending.byteLength
              ? Buffer.alloc(0)
              : Buffer.from(pending.subarray(take));
          currentPadBytes -= take;
          if (currentPadBytes === 0) {
            state = 'header';
          }
        } else if (state === 'file_data') {
          const take = Math.min(currentBytesRemaining, pending.byteLength);
          const slice = Buffer.from(pending.subarray(0, take));
          pending =
            take === pending.byteLength
              ? Buffer.alloc(0)
              : Buffer.from(pending.subarray(take));
          currentBytesRemaining -= take;
          totalBytesWritten += take;
          await writeStreamChunk(activeFileStream!, slice);
          if (currentBytesRemaining === 0) {
            await closeActiveFile();
            state = currentPadBytes > 0 ? 'file_pad' : 'header';
          }
        } else if (state === 'file_pad') {
          const take = Math.min(currentPadBytes, pending.byteLength);
          pending =
            take === pending.byteLength
              ? Buffer.alloc(0)
              : Buffer.from(pending.subarray(take));
          currentPadBytes -= take;
          if (currentPadBytes === 0) {
            state = 'header';
          }
        }
      }
    }

    if (state === 'file_data' || activeFileStream !== null) {
      throw new Error('Unexpected EOF inside tar file entry');
    }

    return {
      filesExtracted,
      directoriesCreated,
      totalBytesWritten,
    };
  } catch (err) {
    if (activeFileStream !== null) {
      activeFileStream.destroy();
      await unlink(activePartPath).catch(() => undefined);
    }
    throw err;
  }
}
