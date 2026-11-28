export const PROTOCOL_VERSION = 1;
export const FRAME_HEADER_SIZE = 13;
export const MAX_FRAME_PAYLOAD_SIZE = 16 * 1024 * 1024; // 16 MB safety cap

export const FRAME_FLAG_ENCRYPTED = 0x01;

export enum FrameType {
  HANDSHAKE = 0x01,
  MANIFEST = 0x02,
  CHUNK_REQ = 0x03,
  CHUNK_DATA = 0x04,
  ACK = 0x05,
  PING = 0x06,
  DONE = 0x07,
  ERROR = 0x08,

  // Pre-pairing signaling frames consumed only by Relay server
  SIGNAL_JOIN = 0x10,
  SIGNAL_READY = 0x11,
  SIGNAL_ERROR = 0x12,
  SIGNAL_CTRL = 0x13,
}

export interface WireFrame {
  readonly version: number;
  readonly type: FrameType;
  readonly sequenceId: number;
  readonly flags: Buffer; // 3 bytes
  readonly headerBytes: Buffer; // Exact 13-byte wire header (used as GCM AAD)
  readonly payload: Buffer;
}

export function isKnownFrameType(value: number): value is FrameType {
  return (
    (value >= FrameType.HANDSHAKE && value <= FrameType.ERROR) ||
    (value >= FrameType.SIGNAL_JOIN && value <= FrameType.SIGNAL_CTRL)
  );
}

export function buildFrameHeader(params: {
  readonly type: FrameType;
  readonly sequenceId: number;
  readonly payloadLength: number;
  readonly encrypted?: boolean;
  readonly flags?: Uint8Array;
}): Buffer {
  const { type, sequenceId, payloadLength, encrypted = false, flags } = params;
  if (payloadLength < 0 || payloadLength > MAX_FRAME_PAYLOAD_SIZE) {
    throw new RangeError(`Payload length out of bounds: ${payloadLength}`);
  }

  const header = Buffer.allocUnsafe(FRAME_HEADER_SIZE);
  header[0] = PROTOCOL_VERSION;
  header[1] = type;
  header.writeUInt32BE(sequenceId >>> 0, 2);
  header.writeUInt32BE(payloadLength >>> 0, 6);
  header[10] = flags?.[0] ?? (encrypted ? FRAME_FLAG_ENCRYPTED : 0x00);
  header[11] = flags?.[1] ?? 0x00;
  header[12] = flags?.[2] ?? 0x00;
  return header;
}

export function encodeFrame(params: {
  readonly type: FrameType;
  readonly sequenceId: number;
  readonly payload: Uint8Array;
  readonly encrypted?: boolean;
  readonly flags?: Uint8Array;
}): Buffer {
  const header = buildFrameHeader({
    type: params.type,
    sequenceId: params.sequenceId,
    payloadLength: params.payload.byteLength,
    ...(params.encrypted !== undefined ? { encrypted: params.encrypted } : {}),
    ...(params.flags !== undefined ? { flags: params.flags } : {}),
  });
  if (params.payload.byteLength === 0) {
    return header;
  }
  return Buffer.concat([header, Buffer.from(params.payload)]);
}
