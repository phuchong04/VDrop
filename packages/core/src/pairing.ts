import { randomInt, scryptSync } from 'node:crypto';

/**
 * Curated phonetic-friendly wordlist (128 distinct words) for pairing codes:
 * `<1-99>-<word1>-<word2>`
 */
export const PAIRING_WORDS: readonly string[] = [
  'alpha', 'amber', 'anchor', 'apollo', 'arctic', 'arrow', 'atlas', 'aurora',
  'badge', 'bamboo', 'beacon', 'binary', 'blaze', 'breeze', 'bridge', 'bronze',
  'canyon', 'carbon', 'cedar', 'cipher', 'cobalt', 'comet', 'copper', 'coral',
  'cosmos', 'crane', 'crest', 'crimson', 'crystal', 'cipher', 'delta', 'desert',
  'drift', 'eagle', 'echo', 'ember', 'emerald', 'engine', 'falcon', 'fiber',
  'flame', 'flint', 'forest', 'forge', 'frost', 'fusion', 'galaxy', 'glacier',
  'granite', 'harbor', 'hawk', 'helium', 'horizon', 'hunter', 'indigo', 'ion',
  'iron', 'island', 'ivory', 'jade', 'jaguar', 'jasper', 'jet', 'juniper',
  'karma', 'kestrel', 'kinetic', 'knight', 'lagoon', 'laser', 'lava', 'legend',
  'lemon', 'lithium', 'lotus', 'lunar', 'lynx', 'magnet', 'maple', 'marble',
  'matrix', 'meadow', 'mercury', 'meteor', 'mirror', 'mist', 'monarch', 'nebula',
  'neon', 'neutron', 'nexus', 'nimbus', 'north', 'nova', 'oasis', 'obsidian',
  'ocean', 'omega', 'onyx', 'orbit', 'orion', 'osprey', 'oxygen', 'pacific',
  'panther', 'pebble', 'phoenix', 'photon', 'pine', 'pioneer', 'pixel', 'planet',
  'plasma', 'polar', 'prism', 'proton', 'pulsar', 'python', 'quartz', 'quasar',
  'radar', 'raven', 'redwood', 'relay', 'ridge', 'ripple', 'river', 'rocket',
] as const;

export interface PairingSecrets {
  readonly normalizedCode: string;
  /** Safe public identifier sent to Signaling/Relay server; never exposes SecretPhrase */
  readonly roomId: string;
  /** 32-byte pre-shared key derived from SecretPhrase; never leaves peer devices */
  readonly psk: Buffer;
}

export function generatePairingCode(): string {
  const num = randomInt(1, 100);
  const w1 = PAIRING_WORDS[randomInt(0, PAIRING_WORDS.length)]!;
  const w2 = PAIRING_WORDS[randomInt(0, PAIRING_WORDS.length)]!;
  return `${num}-${w1}-${w2}`;
}

export function normalizePairingCode(code: string): string {
  const normalized = code.trim().toLowerCase().replace(/\s+/g, '-');
  if (normalized.length < 3 || normalized.length > 128) {
    throw new Error('Pairing code must be between 3 and 128 characters');
  }
  if (!/^[a-z0-9._-]+$/.test(normalized)) {
    throw new Error('Pairing code contains invalid characters');
  }
  return normalized;
}

/**
 * Separates the routing RoomID (safe for Signaling Server) from the SecretPhrase PSK
 * (kept strictly local on peers for HKDF + Key Confirmation).
 */
export function derivePairingSecrets(code: string): PairingSecrets {
  const normalizedCode = normalizePairingCode(code);

  const roomDigest = scryptSync(
    normalizedCode,
    'vdrop-signaling-room-id-v1',
    16,
    { N: 16384, r: 8, p: 1 },
  );

  const psk = scryptSync(
    normalizedCode,
    'vdrop-e2ee-secret-phrase-v1',
    32,
    { N: 16384, r: 8, p: 1 },
  );

  return {
    normalizedCode,
    roomId: roomDigest.toString('hex'),
    psk,
  };
}
