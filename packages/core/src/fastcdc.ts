import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';

export const DEFAULT_MIN_CHUNK_SIZE = 64 * 1024; // 64 KB
export const DEFAULT_AVG_CHUNK_SIZE = 256 * 1024; // 256 KB
export const DEFAULT_MAX_CHUNK_SIZE = 1024 * 1024; // 1 MB

export interface FastCdcOptions {
  readonly minSize?: number;
  readonly avgSize?: number;
  readonly maxSize?: number;
}

export interface NormalizedFastCdcOptions {
  readonly minSize: number;
  readonly avgSize: number;
  readonly maxSize: number;
}

export interface ChunkRecord {
  readonly index: number;
  readonly offset: number;
  readonly length: number;
  readonly hash: string;
}

export interface ChunkWithData extends ChunkRecord {
  readonly data: Buffer;
}

const MASK_64 = 0xffff_ffff_ffff_ffffn;

/**
 * Deterministic 256-entry 64-bit Gear lookup table generated via SplitMix64.
 * Fixed across all platforms and runs so chunk boundaries are reproducible.
 */
export const GEAR_TABLE: BigUint64Array = (() => {
  const table = new BigUint64Array(256);
  let state = 0x5644_726f_7047_6561n; // "VDropGea" seed
  for (let i = 0; i < 256; i++) {
    state = (state + 0x9e37_79b9_7f4a_7c15n) & MASK_64;
    let z = state;
    z = ((z ^ (z >> 30n)) * 0xbf58_476d_1ce4_e5b9n) & MASK_64;
    z = ((z ^ (z >> 27n)) * 0x94d0_49bb_1331_11ebn) & MASK_64;
    z = (z ^ (z >> 31n)) & MASK_64;
    table[i] = z;
  }
  return table;
})();

const GEAR_LO = new Uint32Array(256);
const GEAR_HI = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  const val = GEAR_TABLE[i]!;
  GEAR_LO[i] = Number(val & 0xffff_ffffn);
  GEAR_HI[i] = Number((val >> 32n) & 0xffff_ffffn);
}

interface CompiledMasks {
  readonly maskSLo: number;
  readonly maskSHi: number;
  readonly maskLLo: number;
  readonly maskLHi: number;
  readonly normalSize: number;
}

/**
 * Spread 64-bit masks for Normalized Chunking (NC=2) around avgSize = 256 KB,
 * derived dynamically for any power-of-two avgSize.
 */
function buildMask(bitCount: number): bigint {
  let mask = 0n;
  let pos = 48;
  const used = new Set<number>();
  for (let i = 0; i < bitCount; i++) {
    while (used.has(pos)) {
      pos = (pos + 1) % 64;
    }
    used.add(pos);
    mask |= 1n << BigInt(pos);
    pos = (pos + 29) % 64;
  }
  return mask;
}

export function normalizeFastCdcOptions(options?: FastCdcOptions): NormalizedFastCdcOptions {
  const minSize = options?.minSize ?? DEFAULT_MIN_CHUNK_SIZE;
  const avgSize = options?.avgSize ?? DEFAULT_AVG_CHUNK_SIZE;
  const maxSize = options?.maxSize ?? DEFAULT_MAX_CHUNK_SIZE;

  if (!Number.isInteger(minSize) || minSize < 256) {
    throw new RangeError(`minSize must be an integer >= 256, got ${minSize}`);
  }
  if (!Number.isInteger(avgSize) || avgSize < minSize) {
    throw new RangeError(`avgSize (${avgSize}) must be >= minSize (${minSize})`);
  }
  if (!Number.isInteger(maxSize) || maxSize < avgSize) {
    throw new RangeError(`maxSize (${maxSize}) must be >= avgSize (${avgSize})`);
  }

  return { minSize, avgSize, maxSize };
}

function computeMasks(avgSize: number): CompiledMasks {
  const bits = Math.max(8, Math.round(Math.log2(avgSize)));
  // Normalized Chunking: stricter mask before normalSize, looser mask after normalSize
  const maskS = buildMask(Math.min(62, bits + 1));
  const maskL = buildMask(Math.max(4, bits - 2));
  return {
    maskSLo: Number(maskS & 0xffff_ffffn) >>> 0,
    maskSHi: Number((maskS >> 32n) & 0xffff_ffffn) >>> 0,
    maskLLo: Number(maskL & 0xffff_ffffn) >>> 0,
    maskLHi: Number((maskL >> 32n) & 0xffff_ffffn) >>> 0,
    normalSize: avgSize,
  };
}

/**
 * Finds the next chunk cut length inside `data[start .. end)`.
 * Uses exact 64-bit Gear arithmetic split across two uint32 registers to avoid
 * per-byte BigInt allocations in the hot loop.
 */
export function findCutPoint(
  data: Uint8Array,
  start: number,
  end: number,
  options: NormalizedFastCdcOptions,
  precomputedMasks?: CompiledMasks,
): number {
  const available = end - start;
  if (available <= options.minSize) {
    return available;
  }

  const limit = Math.min(available, options.maxSize);
  const masks = precomputedMasks ?? computeMasks(options.avgSize);
  const { maskSLo, maskSHi, maskLLo, maskLHi, normalSize } = masks;
  const normalLimit = Math.min(limit, normalSize);

  let lo = 0;
  let hi = 0;
  let i = start + options.minSize;
  const normalEnd = start + normalLimit;
  const maxEnd = start + limit;

  // Phase 1: [minSize, normalSize) — stricter maskS reduces tiny chunks
  for (; i < normalEnd; i++) {
    const b = data[i]!;
    const sumLo = ((lo << 1) >>> 0) + GEAR_LO[b]!;
    const carry = lo >>> 31;
    const addCarry = sumLo > 0xffff_ffff ? 1 : 0;
    lo = sumLo >>> 0;
    hi = (((hi << 1) | carry) + GEAR_HI[b]! + addCarry) >>> 0;

    if (((lo & maskSLo) | (hi & maskSHi)) === 0) {
      return i - start + 1;
    }
  }

  // Phase 2: [normalSize, maxSize) — looser maskL cuts promptly before hitting maxSize
  for (; i < maxEnd; i++) {
    const b = data[i]!;
    const sumLo = ((lo << 1) >>> 0) + GEAR_LO[b]!;
    const carry = lo >>> 31;
    const addCarry = sumLo > 0xffff_ffff ? 1 : 0;
    lo = sumLo >>> 0;
    hi = (((hi << 1) | carry) + GEAR_HI[b]! + addCarry) >>> 0;

    if (((lo & maskLLo) | (hi & maskLHi)) === 0) {
      return i - start + 1;
    }
  }

  return limit;
}

export function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Chunks an in-memory buffer synchronously using FastCDC.
 */
export function chunkBuffer(
  data: Uint8Array,
  options?: FastCdcOptions,
): ChunkRecord[] {
  const opts = normalizeFastCdcOptions(options);
  const masks = computeMasks(opts.avgSize);
  const chunks: ChunkRecord[] = [];
  let offset = 0;
  let index = 0;

  while (offset < data.length) {
    const len = findCutPoint(data, offset, data.length, opts, masks);
    const slice = data.subarray(offset, offset + len);
    chunks.push({
      index,
      offset,
      length: len,
      hash: sha256Hex(slice),
    });
    offset += len;
    index++;
  }

  return chunks;
}

/**
 * Streaming FastCDC chunker over any AsyncIterable<Uint8Array>.
 * Keeps peak RAM bounded to ~2 * maxSize regardless of total file size.
 */
export async function* chunkStream(
  source: AsyncIterable<Uint8Array>,
  options?: FastCdcOptions,
): AsyncGenerator<ChunkWithData> {
  const opts = normalizeFastCdcOptions(options);
  const masks = computeMasks(opts.avgSize);
  const capacity = opts.maxSize * 2;
  const ring = Buffer.allocUnsafe(capacity);
  let buffered = 0;
  let fileOffset = 0;
  let index = 0;

  const emitChunk = (len: number): ChunkWithData => {
    const chunkBuf = Buffer.allocUnsafe(len);
    ring.copy(chunkBuf, 0, 0, len);
    const remaining = buffered - len;
    if (remaining > 0) {
      ring.copy(ring, 0, len, buffered);
    }
    buffered = remaining;

    const record: ChunkWithData = {
      index,
      offset: fileOffset,
      length: len,
      hash: sha256Hex(chunkBuf),
      data: chunkBuf,
    };
    fileOffset += len;
    index++;
    return record;
  };

  for await (const incoming of source) {
    let readPos = 0;
    while (readPos < incoming.length) {
      const space = capacity - buffered;
      const toCopy = Math.min(space, incoming.length - readPos);
      Buffer.from(
        incoming.buffer,
        incoming.byteOffset + readPos,
        toCopy,
      ).copy(ring, buffered);
      buffered += toCopy;
      readPos += toCopy;

      while (buffered >= opts.maxSize) {
        const cutLen = findCutPoint(ring, 0, buffered, opts, masks);
        yield emitChunk(cutLen);
      }
    }
  }

  while (buffered > 0) {
    const cutLen = findCutPoint(ring, 0, buffered, opts, masks);
    yield emitChunk(cutLen);
  }
}

/**
 * Streams a file from disk in bounded chunks without loading it into memory.
 */
export async function* chunkFileStream(
  filePath: string,
  options?: FastCdcOptions,
): AsyncGenerator<ChunkWithData> {
  const handle = await open(filePath, 'r');
  try {
    const readBuf = Buffer.allocUnsafe(256 * 1024);
    async function* fileChunks(): AsyncGenerator<Uint8Array> {
      let position = 0;
      while (true) {
        const { bytesRead } = await handle.read(readBuf, 0, readBuf.length, position);
        if (bytesRead === 0) {
          break;
        }
        position += bytesRead;
        yield readBuf.subarray(0, bytesRead);
      }
    }

    yield* chunkStream(fileChunks(), options);
  } finally {
    await handle.close();
  }
}
