import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { describe, it } from 'node:test';
import {
  chunkBuffer,
  chunkStream,
  DEFAULT_AVG_CHUNK_SIZE,
  DEFAULT_MAX_CHUNK_SIZE,
  DEFAULT_MIN_CHUNK_SIZE,
  GEAR_TABLE,
} from '../fastcdc.js';

describe('FastCDC Chunker', () => {
  it('initializes a deterministic 256-entry 64-bit Gear table', () => {
    assert.equal(GEAR_TABLE.length, 256);
    const unique = new Set<bigint>();
    for (const val of GEAR_TABLE) {
      assert.notEqual(val, 0n);
      unique.add(val);
    }
    assert.equal(unique.size, 256);
  });

  it('preserves >90% of chunk hashes after prepending 128 bytes to a 10MB random buffer', () => {
    const original = randomBytes(10 * 1024 * 1024);
    const prefix = randomBytes(128);
    const shifted = Buffer.concat([prefix, original]);

    const originalChunks = chunkBuffer(original);
    const shiftedChunks = chunkBuffer(shifted);

    assert.ok(originalChunks.length >= 10, `Expected >=10 chunks, got ${originalChunks.length}`);

    for (const c of originalChunks) {
      assert.ok(
        c.length >= DEFAULT_MIN_CHUNK_SIZE || c.index === originalChunks.length - 1,
        `Chunk ${c.index} smaller than minSize: ${c.length}`,
      );
      assert.ok(
        c.length <= DEFAULT_MAX_CHUNK_SIZE,
        `Chunk ${c.index} larger than maxSize: ${c.length}`,
      );
    }

    const originalHashes = new Set(originalChunks.map((c) => c.hash));
    let matched = 0;
    for (const c of shiftedChunks) {
      if (originalHashes.has(c.hash)) {
        matched++;
      }
    }

    const preservationRatio = matched / originalChunks.length;
    assert.ok(
      preservationRatio > 0.9,
      `Expected >90% chunk hash preservation after 128B prepend, got ${(preservationRatio * 100).toFixed(2)}% (${matched}/${originalChunks.length})`,
    );
  });

  it('produces identical chunks from chunkStream across irregular read sizes as chunkBuffer', async () => {
    const payload = randomBytes(2 * 1024 * 1024 + 1337);
    const expected = chunkBuffer(payload);

    async function* irregularChunks(): AsyncGenerator<Uint8Array> {
      const stepSizes = [17, 4093, 65537, 512 * 1024, 997];
      let offset = 0;
      let stepIdx = 0;
      while (offset < payload.length) {
        const step = stepSizes[stepIdx % stepSizes.length]!;
        const end = Math.min(payload.length, offset + step);
        yield payload.subarray(offset, end);
        offset = end;
        stepIdx++;
      }
    }

    const streamedChunks = [];
    const reconstructed: Buffer[] = [];
    for await (const chunk of chunkStream(irregularChunks())) {
      streamedChunks.push({
        index: chunk.index,
        offset: chunk.offset,
        length: chunk.length,
        hash: chunk.hash,
      });
      reconstructed.push(chunk.data);
    }

    assert.deepEqual(streamedChunks, expected);
    assert.equal(Buffer.concat(reconstructed).equals(payload), true);
  });

  it('handles empty buffers, sub-minSize buffers, and uniform data bounded by maxSize', async () => {
    assert.deepEqual(chunkBuffer(Buffer.alloc(0)), []);

    const tiny = randomBytes(1024);
    const tinyChunks = chunkBuffer(tiny);
    assert.equal(tinyChunks.length, 1);
    assert.equal(tinyChunks[0]?.length, 1024);

    // Uniform zeros should still be cut at maxSize without infinite loops
    const zeros = Buffer.alloc(DEFAULT_MAX_CHUNK_SIZE * 2 + 100);
    const zeroChunks = chunkBuffer(zeros, {
      minSize: DEFAULT_MIN_CHUNK_SIZE,
      avgSize: DEFAULT_AVG_CHUNK_SIZE,
      maxSize: DEFAULT_MAX_CHUNK_SIZE,
    });
    assert.ok(zeroChunks.length >= 2);
    for (const c of zeroChunks) {
      assert.ok(c.length <= DEFAULT_MAX_CHUNK_SIZE);
    }

    // Empty async readable
    const emptyChunks = [];
    for await (const c of chunkStream(Readable.from([]))) {
      emptyChunks.push(c);
    }
    assert.equal(emptyChunks.length, 0);
  });
});
