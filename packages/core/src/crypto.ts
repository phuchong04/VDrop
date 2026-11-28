import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
  type KeyObject,
} from 'node:crypto';

export type PeerRole = 'initiator' | 'responder';

export interface EphemeralIdentity {
  readonly privateKey: KeyObject;
  readonly publicKeyRaw: Buffer; // 32 bytes
  readonly randomNonce: Buffer; // 16 bytes
}

export interface HandshakeHello {
  readonly role: PeerRole;
  readonly publicKey: Buffer; // 32 bytes X25519
  readonly random: Buffer; // 16 bytes
}

export interface SessionKeys {
  readonly txKey: Buffer; // 32 bytes AES-256-GCM
  readonly rxKey: Buffer; // 32 bytes AES-256-GCM
  readonly authKey: Buffer; // 32 bytes HMAC-SHA256
  readonly txPrefix: number; // 1 byte direction domain
  readonly rxPrefix: number; // 1 byte direction domain
  readonly transcriptHash: Buffer; // 32 bytes
}

// ASN.1 SPKI prefix for raw 32-byte X25519 public key
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const GCM_TAG_LENGTH = 16;
const MAX_FRAME_SEQUENCE = 0xffff_fffe;

export function generateEphemeralIdentity(): EphemeralIdentity {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (spki.length !== X25519_SPKI_PREFIX.length + 32) {
    throw new Error(`Unexpected X25519 SPKI length: ${spki.length}`);
  }
  return {
    privateKey,
    publicKeyRaw: Buffer.from(spki.subarray(X25519_SPKI_PREFIX.length)),
    randomNonce: randomBytes(16),
  };
}

export function importX25519PublicKey(rawPublicKey: Uint8Array): KeyObject {
  if (rawPublicKey.byteLength !== 32) {
    throw new Error(`Invalid X25519 public key length: ${rawPublicKey.byteLength}`);
  }
  const spki = Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(rawPublicKey)]);
  return createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

export function deriveSessionKeys(params: {
  readonly role: PeerRole;
  readonly localIdentity: EphemeralIdentity;
  readonly remotePublicKeyRaw: Uint8Array;
  readonly remoteRandom: Uint8Array;
  readonly psk: Uint8Array;
}): SessionKeys {
  const { role, localIdentity, remotePublicKeyRaw, remoteRandom, psk } = params;
  if (remoteRandom.byteLength !== 16) {
    throw new Error(`Invalid remote handshake nonce length: ${remoteRandom.byteLength}`);
  }
  if (psk.byteLength === 0) {
    throw new Error('PSK must not be empty');
  }

  const remoteKeyObj = importX25519PublicKey(remotePublicKeyRaw);
  const sharedSecret = diffieHellman({
    privateKey: localIdentity.privateKey,
    publicKey: remoteKeyObj,
  });

  // Canonical transcript order: initiator always first, responder second
  const initiatorPub =
    role === 'initiator' ? localIdentity.publicKeyRaw : Buffer.from(remotePublicKeyRaw);
  const responderPub =
    role === 'responder' ? localIdentity.publicKeyRaw : Buffer.from(remotePublicKeyRaw);
  const initiatorRand =
    role === 'initiator' ? localIdentity.randomNonce : Buffer.from(remoteRandom);
  const responderRand =
    role === 'responder' ? localIdentity.randomNonce : Buffer.from(remoteRandom);

  const transcriptHash = createHash('sha256')
    .update('vdrop-x25519-handshake-v1')
    .update(initiatorPub)
    .update(responderPub)
    .update(initiatorRand)
    .update(responderRand)
    .digest();

  const okm = Buffer.from(
    hkdfSync(
      'sha256',
      sharedSecret,
      psk,
      Buffer.concat([Buffer.from('vdrop-session-keys-v1'), transcriptHash]),
      96,
    ),
  );

  // Zero out ECDH shared secret copy as soon as HKDF finishes
  sharedSecret.fill(0);

  const i2rKey = Buffer.from(okm.subarray(0, 32));
  const r2iKey = Buffer.from(okm.subarray(32, 64));
  const authKey = Buffer.from(okm.subarray(64, 96));
  okm.fill(0);

  return {
    txKey: role === 'initiator' ? i2rKey : r2iKey,
    rxKey: role === 'initiator' ? r2iKey : i2rKey,
    authKey,
    txPrefix: role === 'initiator' ? 0x01 : 0x02,
    rxPrefix: role === 'initiator' ? 0x02 : 0x01,
    transcriptHash,
  };
}

export function computeKeyConfirmationMac(
  authKey: Uint8Array,
  transcriptHash: Uint8Array,
  senderRole: PeerRole,
): Buffer {
  return createHmac('sha256', authKey)
    .update(`vdrop-confirm-${senderRole}-v1`)
    .update(transcriptHash)
    .digest();
}

export function verifyKeyConfirmationMac(
  authKey: Uint8Array,
  transcriptHash: Uint8Array,
  expectedSenderRole: PeerRole,
  receivedMac: Uint8Array,
): boolean {
  const expected = computeKeyConfirmationMac(authKey, transcriptHash, expectedSenderRole);
  if (receivedMac.byteLength !== expected.byteLength) {
    return false;
  }
  return timingSafeEqual(expected, receivedMac);
}

function buildMonotonicNonce(prefix: number, seq: number): Buffer {
  const nonce = Buffer.alloc(12);
  nonce[0] = prefix;
  // Bytes 1..3 remain 0; bytes 4..11 hold 64-bit counter (using 32-bit safe seq in low 4 bytes)
  nonce.writeUInt32BE(seq >>> 0, 8);
  return nonce;
}

/**
 * Stateful per-frame AES-256-GCM cipher with strict monotonic nonce counters
 * to prevent replay, reordering, and tampering attacks.
 */
export class E2eeChannel {
  private readonly txKey: Buffer;
  private readonly rxKey: Buffer;
  private readonly txPrefix: number;
  private readonly rxPrefix: number;
  private txSeq = 1;
  private expectedRxSeq = 1;
  private closed = false;

  public constructor(keys: SessionKeys) {
    this.txKey = Buffer.from(keys.txKey);
    this.rxKey = Buffer.from(keys.rxKey);
    this.txPrefix = keys.txPrefix;
    this.rxPrefix = keys.rxPrefix;
  }

  public nextTxSequence(): number {
    return this.txSeq;
  }

  /**
   * Encrypts `plaintext` with the next monotonic sequence number.
   * Returns `{ seq, sealed }` where `sealed = ciphertext || 16B authTag`.
   */
  public encrypt(
    plaintext: Uint8Array,
    aad?: Uint8Array,
  ): { readonly seq: number; readonly sealed: Buffer } {
    if (this.closed) {
      throw new Error('E2eeChannel is closed');
    }
    if (this.txSeq > MAX_FRAME_SEQUENCE) {
      throw new Error('Frame sequence counter exhausted; rekey required');
    }

    const seq = this.txSeq;
    const nonce = buildMonotonicNonce(this.txPrefix, seq);
    const cipher = createCipheriv('aes-256-gcm', this.txKey, nonce, {
      authTagLength: GCM_TAG_LENGTH,
    });
    if (aad !== undefined && aad.byteLength > 0) {
      cipher.setAAD(aad);
    }

    const encrypted = cipher.update(plaintext);
    const final = cipher.final();
    const tag = cipher.getAuthTag();
    this.txSeq = seq + 1;

    return {
      seq,
      sealed: Buffer.concat([encrypted, final, tag]),
    };
  }

  /**
   * Decrypts `sealed` (`ciphertext || 16B authTag`) for `seq`.
   * Rejects any out-of-order, replayed, or tampered frame immediately.
   */
  public decrypt(
    seq: number,
    sealed: Uint8Array,
    aad?: Uint8Array,
  ): Buffer {
    if (this.closed) {
      throw new Error('E2eeChannel is closed');
    }
    if (seq !== this.expectedRxSeq) {
      throw new Error(
        `Replay or out-of-order frame detected: expected seq=${this.expectedRxSeq}, got seq=${seq}`,
      );
    }
    if (sealed.byteLength < GCM_TAG_LENGTH) {
      throw new Error('Encrypted frame too short to contain GCM auth tag');
    }

    const ciphertextLen = sealed.byteLength - GCM_TAG_LENGTH;
    const ciphertext = sealed.subarray(0, ciphertextLen);
    const tag = sealed.subarray(ciphertextLen);
    const nonce = buildMonotonicNonce(this.rxPrefix, seq);

    const decipher = createDecipheriv('aes-256-gcm', this.rxKey, nonce, {
      authTagLength: GCM_TAG_LENGTH,
    });
    if (aad !== undefined && aad.byteLength > 0) {
      decipher.setAAD(aad);
    }
    decipher.setAuthTag(tag);

    const decrypted = decipher.update(ciphertext);
    const final = decipher.final(); // Throws on auth tag mismatch
    this.expectedRxSeq = seq + 1;

    return Buffer.concat([decrypted, final]);
  }

  public destroy(): void {
    if (!this.closed) {
      this.closed = true;
      this.txKey.fill(0);
      this.rxKey.fill(0);
    }
  }
}

export { createPrivateKey };
