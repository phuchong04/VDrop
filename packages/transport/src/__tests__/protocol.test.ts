import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import { FrameDecoder } from '../framing.js';
import { encodeFrame, FrameType } from '../protocol.js';

describe('Binary Wire Protocol & FrameDecoder', () => {
  it('decodes frames split across 1-byte chunks and coalesced sticky packets', () => {
    const decoder = new FrameDecoder();
    const p1 = randomBytes(128);
    const p2 = Buffer.alloc(0);
    const p3 = randomBytes(4096);

    const f1 = encodeFrame({ type: FrameType.MANIFEST, sequenceId: 1, payload: p1, encrypted: true });
    const f2 = encodeFrame({ type: FrameType.PING, sequenceId: 2, payload: p2 });
    const f3 = encodeFrame({ type: FrameType.CHUNK_DATA, sequenceId: 3, payload: p3, encrypted: true });

    const combined = Buffer.concat([f1, f2, f3]);
    const decoded = [];

    // Feed 1 byte at a time for the first 30 bytes, then odd slices
    let pos = 0;
    while (pos < 30 && pos < combined.length) {
      decoded.push(...decoder.push(combined.subarray(pos, pos + 1)));
      pos += 1;
    }
    while (pos < combined.length) {
      const next = Math.min(combined.length, pos + 137);
      decoded.push(...decoder.push(combined.subarray(pos, next)));
      pos = next;
    }

    assert.equal(decoded.length, 3);
    assert.equal(decoded[0]?.type, FrameType.MANIFEST);
    assert.equal(decoded[0]?.sequenceId, 1);
    assert.equal(decoded[0]?.payload.equals(p1), true);

    assert.equal(decoded[1]?.type, FrameType.PING);
    assert.equal(decoded[1]?.sequenceId, 2);
    assert.equal(decoded[1]?.payload.length, 0);

    assert.equal(decoded[2]?.type, FrameType.CHUNK_DATA);
    assert.equal(decoded[2]?.sequenceId, 3);
    assert.equal(decoded[2]?.payload.equals(p3), true);
  });

  it('rejects oversized frames and unsupported protocol versions', () => {
    const decoder = new FrameDecoder(1024);
    const oversized = encodeFrame({
      type: FrameType.CHUNK_DATA,
      sequenceId: 1,
      payload: Buffer.alloc(2048),
    });
    assert.throws(() => decoder.push(oversized), /exceeds maximum/);

    const badVersion = Buffer.from(
      encodeFrame({ type: FrameType.PING, sequenceId: 1, payload: Buffer.alloc(0) }),
    );
    badVersion[0] = 99;
    const decoder2 = new FrameDecoder();
    assert.throws(() => decoder2.push(badVersion), /Unsupported protocol version/);
  });
});
