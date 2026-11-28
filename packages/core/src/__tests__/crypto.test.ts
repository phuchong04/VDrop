import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import {
  computeKeyConfirmationMac,
  deriveSessionKeys,
  E2eeChannel,
  generateEphemeralIdentity,
  verifyKeyConfirmationMac,
} from '../crypto.js';
import { derivePairingSecrets, generatePairingCode } from '../pairing.js';

function performTestHandshake(codeA: string, codeB: string) {
  const secA = derivePairingSecrets(codeA);
  const secB = derivePairingSecrets(codeB);

  const idA = generateEphemeralIdentity();
  const idB = generateEphemeralIdentity();

  const keysA = deriveSessionKeys({
    role: 'initiator',
    localIdentity: idA,
    remotePublicKeyRaw: idB.publicKeyRaw,
    remoteRandom: idB.randomNonce,
    psk: secA.psk,
  });

  const keysB = deriveSessionKeys({
    role: 'responder',
    localIdentity: idB,
    remotePublicKeyRaw: idA.publicKeyRaw,
    remoteRandom: idA.randomNonce,
    psk: secB.psk,
  });

  const macA = computeKeyConfirmationMac(keysA.authKey, keysA.transcriptHash, 'initiator');
  const macB = computeKeyConfirmationMac(keysB.authKey, keysB.transcriptHash, 'responder');

  const bAcceptsA = verifyKeyConfirmationMac(keysB.authKey, keysB.transcriptHash, 'initiator', macA);
  const aAcceptsB = verifyKeyConfirmationMac(keysA.authKey, keysA.transcriptHash, 'responder', macB);

  return { secA, secB, keysA, keysB, bAcceptsA, aAcceptsB };
}

describe('Zero-Knowledge Pairing & E2EE Crypto Engine', () => {
  it('generates readable pairing codes and isolates RoomID from SecretPhrase PSK', () => {
    const code = generatePairingCode();
    assert.match(code, /^\d{1,2}-[a-z]+-[a-z]+$/);

    const secrets = derivePairingSecrets(code);
    assert.equal(secrets.roomId.length, 32);
    assert.equal(secrets.psk.length, 32);
    assert.equal(secrets.roomId.includes(code), false);
    assert.notEqual(secrets.roomId, secrets.psk.toString('hex'));
  });

  it('establishes bidirectional AES-256-GCM channels when pairing codes match', () => {
    const code = '7-alpha-rocket';
    const { keysA, keysB, aAcceptsB, bAcceptsA } = performTestHandshake(code, code);

    assert.equal(aAcceptsB, true);
    assert.equal(bAcceptsA, true);

    const chanA = new E2eeChannel(keysA);
    const chanB = new E2eeChannel(keysB);

    const aad = Buffer.from('frame-header-aad');
    const msg1 = Buffer.from('Hello Peer B — encrypted payload!');
    const sealed1 = chanA.encrypt(msg1, aad);
    const plain1 = chanB.decrypt(sealed1.seq, sealed1.sealed, aad);
    assert.equal(plain1.equals(msg1), true);

    const msg2 = Buffer.from('Hello Peer A — ack payload!');
    const sealed2 = chanB.encrypt(msg2, aad);
    const plain2 = chanA.decrypt(sealed2.seq, sealed2.sealed, aad);
    assert.equal(plain2.equals(msg2), true);
  });

  it('rejects handshake immediately if pairing code differs by even 1 character', () => {
    const { aAcceptsB, bAcceptsA, keysA, keysB } = performTestHandshake(
      '7-alpha-rocket',
      '7-alpha-rockeu',
    );

    assert.equal(aAcceptsB, false);
    assert.equal(bAcceptsA, false);

    // Even if an attacker skips key confirmation, AES-256-GCM decryption must fail
    const chanA = new E2eeChannel(keysA);
    const chanB = new E2eeChannel(keysB);
    const { seq, sealed } = chanA.encrypt(Buffer.from('secret data'));
    assert.throws(() => chanB.decrypt(seq, sealed));
  });

  it('detects MITM public key substitution during handshake', () => {
    const secA = derivePairingSecrets('7-alpha-rocket');
    const secB = derivePairingSecrets('7-alpha-rocket');
    const idA = generateEphemeralIdentity();
    const idB = generateEphemeralIdentity();
    const idMitm = generateEphemeralIdentity();

    // Relay substitutes MITM public key toward A
    const keysA = deriveSessionKeys({
      role: 'initiator',
      localIdentity: idA,
      remotePublicKeyRaw: idMitm.publicKeyRaw,
      remoteRandom: idB.randomNonce,
      psk: secA.psk,
    });
    const keysB = deriveSessionKeys({
      role: 'responder',
      localIdentity: idB,
      remotePublicKeyRaw: idA.publicKeyRaw,
      remoteRandom: idA.randomNonce,
      psk: secB.psk,
    });

    const macB = computeKeyConfirmationMac(keysB.authKey, keysB.transcriptHash, 'responder');
    assert.equal(
      verifyKeyConfirmationMac(keysA.authKey, keysA.transcriptHash, 'responder', macB),
      false,
    );
  });

  it('rejects 1-bit tampering and replay attacks in AES-256-GCM', () => {
    const { keysA, keysB } = performTestHandshake('42-cobalt-falcon', '42-cobalt-falcon');
    const chanA = new E2eeChannel(keysA);
    const chanB = new E2eeChannel(keysB);

    const aad = Buffer.from('hdr-1');
    const { seq, sealed } = chanA.encrypt(randomBytes(512), aad);

    // Flip 1 bit in ciphertext
    const tampered = Buffer.from(sealed);
    tampered[10] = tampered[10]! ^ 0x01;
    assert.throws(() => chanB.decrypt(seq, tampered, aad));

    // Flip 1 bit in AAD
    const tamperedAad = Buffer.from(aad);
    tamperedAad[0] = tamperedAad[0]! ^ 0x80;
    assert.throws(() => chanB.decrypt(seq, sealed, tamperedAad));

    // Valid decrypt advances expectedRxSeq
    const decrypted = chanB.decrypt(seq, sealed, aad);
    assert.equal(decrypted.length, 512);

    // Replaying the same frame must fail immediately
    assert.throws(() => chanB.decrypt(seq, sealed, aad), /Replay or out-of-order/);
  });
});
