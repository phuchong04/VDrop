import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import { buildManifestFromBuffer, diffManifest } from '../manifest.js';

describe('Manifest & Delta Diff Engine', () => {
  it('computes high delta savings when a large buffer has bytes prepended', () => {
    const base = randomBytes(4 * 1024 * 1024);
    const localManifest = buildManifestFromBuffer(base, 'database.bin');
    const localHashes = new Set(localManifest.chunks.map((c) => c.hash));

    const updated = Buffer.concat([randomBytes(256), base]);
    const remoteManifest = buildManifestFromBuffer(updated, 'database.bin');

    const diff = diffManifest(remoteManifest, localHashes);
    assert.equal(diff.totalBytes, updated.length);
    assert.ok(diff.savedRatio > 0.85, `Expected >85% savedRatio, got ${diff.savedRatio}`);
    assert.ok(diff.missingHashes.length >= 1);
    assert.equal(diff.matchedBytes + diff.missingBytes, diff.totalBytes);
  });

  it('deduplicates identical missing chunks in missingHashes', () => {
    // 2MB of zeros splits into identical maxSize chunks
    const zeros = Buffer.alloc(2 * 1024 * 1024);
    const manifest = buildManifestFromBuffer(zeros, 'zeros.bin');
    assert.equal(manifest.chunks.length, 2);
    assert.equal(manifest.chunks[0]?.hash, manifest.chunks[1]?.hash);

    const diff = diffManifest(manifest, new Set());
    assert.equal(diff.missingChunks.length, 2);
    assert.equal(diff.missingHashes.length, 1);
  });
});
