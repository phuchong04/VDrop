import type { Socket } from 'node:net';
import {
  FRAME_HEADER_SIZE,
  isKnownFrameType,
  MAX_FRAME_PAYLOAD_SIZE,
  PROTOCOL_VERSION,
  type WireFrame,
} from './protocol.js';

/**
 * Stateful binary frame decoder resilient to TCP packet fragmentation
 * (partial reads and sticky/coalesced frames).
 */
export class FrameDecoder {
  private buffer: Buffer = Buffer.alloc(0);
  private readonly maxPayloadSize: number;

  public constructor(maxPayloadSize = MAX_FRAME_PAYLOAD_SIZE) {
    this.maxPayloadSize = maxPayloadSize;
  }

  public push(chunk: Uint8Array): WireFrame[] {
    if (chunk.byteLength === 0) {
      return [];
    }

    this.buffer =
      this.buffer.byteLength === 0
        ? Buffer.from(chunk)
        : Buffer.concat([this.buffer, Buffer.from(chunk)]);

    const frames: WireFrame[] = [];

    while (this.buffer.byteLength >= FRAME_HEADER_SIZE) {
      const version = this.buffer[0]!;
      if (version !== PROTOCOL_VERSION) {
        throw new Error(`Unsupported protocol version: ${version}`);
      }

      const rawType = this.buffer[1]!;
      if (!isKnownFrameType(rawType)) {
        throw new Error(`Unknown frame type: 0x${rawType.toString(16)}`);
      }

      const sequenceId = this.buffer.readUInt32BE(2);
      const payloadLength = this.buffer.readUInt32BE(6);
      if (payloadLength > this.maxPayloadSize) {
        throw new Error(
          `Frame payload length ${payloadLength} exceeds maximum ${this.maxPayloadSize}`,
        );
      }

      const totalLength = FRAME_HEADER_SIZE + payloadLength;
      if (this.buffer.byteLength < totalLength) {
        break;
      }

      const headerBytes = Buffer.from(this.buffer.subarray(0, FRAME_HEADER_SIZE));
      const flags = Buffer.from(headerBytes.subarray(10, 13));
      const payload = Buffer.from(this.buffer.subarray(FRAME_HEADER_SIZE, totalLength));

      frames.push({
        version,
        type: rawType,
        sequenceId,
        flags,
        headerBytes,
        payload,
      });

      this.buffer =
        totalLength === this.buffer.byteLength
          ? Buffer.alloc(0)
          : Buffer.from(this.buffer.subarray(totalLength));
    }

    return frames;
  }

  public reset(): void {
    this.buffer = Buffer.alloc(0);
  }
}

/**
 * Writes `data` to a Node.js net.Socket while respecting OS send-buffer backpressure.
 */
export function writeWithBackpressure(socket: Socket, data: Uint8Array): Promise<void> {
  if (socket.destroyed || !socket.writable) {
    return Promise.reject(new Error('Socket is closed or not writable'));
  }

  const flushed = socket.write(data);
  if (flushed) {
    return Promise.resolve();
  }

  return new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      socket.off('drain', onDrain);
      socket.off('error', onError);
      socket.off('close', onClose);
    };
    const onDrain = () => {
      cleanup();
      resolve();
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('Socket closed while waiting for drain'));
    };

    socket.once('drain', onDrain);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

/**
 * Async frame queue over a net.Socket with automatic read-side pause/resume
 * backpressure when unread frames exceed `highWaterMark`.
 */
export class SocketFrameReader {
  private readonly decoder: FrameDecoder;
  private readonly queue: WireFrame[] = [];
  private readonly waiters: Array<{
    resolve: (frame: WireFrame) => void;
    reject: (err: Error) => void;
  }> = [];
  private terminalError: Error | null = null;
  private ended = false;
  private paused = false;
  private readonly highWaterMark: number;

  public constructor(
    private readonly socket: Socket,
    options?: { maxPayloadSize?: number; highWaterMark?: number },
  ) {
    this.decoder = new FrameDecoder(options?.maxPayloadSize);
    this.highWaterMark = options?.highWaterMark ?? 24;

    this.socket.on('data', this.onData);
    this.socket.on('error', this.onError);
    this.socket.on('close', this.onClose);
    this.socket.on('end', this.onEnd);
  }

  private onData = (chunk: Buffer): void => {
    let frames: WireFrame[];
    try {
      frames = this.decoder.push(chunk);
    } catch (err) {
      this.fail(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    for (const frame of frames) {
      const waiter = this.waiters.shift();
      if (waiter !== undefined) {
        waiter.resolve(frame);
      } else {
        this.queue.push(frame);
      }
    }

    if (this.queue.length >= this.highWaterMark && !this.paused && !this.socket.destroyed) {
      this.paused = true;
      this.socket.pause();
    }
  };

  private onError = (err: Error): void => {
    this.fail(err);
  };

  private onEnd = (): void => {
    this.ended = true;
    this.flushWaitersWithError(new Error('Remote peer closed stream (EOF)'));
  };

  private onClose = (): void => {
    this.ended = true;
    this.flushWaitersWithError(new Error('Socket closed'));
  };

  private fail(err: Error): void {
    if (this.terminalError === null) {
      this.terminalError = err;
    }
    this.flushWaitersWithError(this.terminalError);
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
  }

  private flushWaitersWithError(err: Error): void {
    while (this.waiters.length > 0) {
      const w = this.waiters.shift()!;
      w.reject(err);
    }
  }

  public async nextFrame(timeoutMs?: number): Promise<WireFrame> {
    if (this.queue.length > 0) {
      const frame = this.queue.shift()!;
      if (this.paused && this.queue.length < Math.max(4, this.highWaterMark / 2)) {
        this.paused = false;
        if (!this.socket.destroyed) {
          this.socket.resume();
        }
      }
      return frame;
    }

    if (this.terminalError !== null) {
      throw this.terminalError;
    }
    if (this.ended) {
      throw new Error('Stream ended before next frame arrived');
    }

    return new Promise<WireFrame>((resolve, reject) => {
      let timer: NodeJS.Timeout | undefined;
      const entry = {
        resolve: (f: WireFrame) => {
          if (timer !== undefined) clearTimeout(timer);
          resolve(f);
        },
        reject: (e: Error) => {
          if (timer !== undefined) clearTimeout(timer);
          reject(e);
        },
      };

      if (timeoutMs !== undefined && timeoutMs > 0) {
        timer = setTimeout(() => {
          const idx = this.waiters.indexOf(entry);
          if (idx >= 0) {
            this.waiters.splice(idx, 1);
          }
          reject(new Error(`Timed out waiting for frame after ${timeoutMs}ms`));
        }, timeoutMs);
      }

      this.waiters.push(entry);
    });
  }

  public dispose(): void {
    this.socket.off('data', this.onData);
    this.socket.off('error', this.onError);
    this.socket.off('close', this.onClose);
    this.socket.off('end', this.onEnd);
  }

  public abort(reason = 'Transport reader aborted'): void {
    if (this.terminalError === null) {
      this.terminalError = new Error(reason);
    }
    this.ended = true;
    this.flushWaitersWithError(this.terminalError);
    this.dispose();
  }
}
