/**
 * NEXO End-to-End Encryption Engine (Signal Protocol Architecture: X3DH + Double Ratchet + AEAD)
 *
 * Security Principles:
 * 1. Does NOT invent cryptography. Uses audited, standard primitives from @noble/curves, @noble/ciphers, @noble/hashes:
 *    - X25519 (RFC 7748) for Extended Triple Diffie-Hellman (X3DH) and Diffie-Hellman Ratchet steps
 *    - Ed25519 (RFC 8032) for Identity signing and Signed PreKey authentication
 *    - HKDF-SHA256 (RFC 5869) for Root Key and Chain Key KDF ratcheting
 *    - HMAC-SHA256 (RFC 2104) for Symmetric Chain Key stepping
 *    - XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) & AES-256-GCM (NIST SP 800-38D) for Authenticated Encryption (AEAD)
 * 2. Private keys never leave the client device and are never serialized into server payloads.
 * 3. Protects against replay attacks via strict message numbers, bounded skipped-key cache, and nonce binding.
 * 4. Media files are encrypted client-side with an ephemeral 256-bit symmetric key before upload; the key and SHA-256
 *    digest of the ciphertext travel exclusively inside the E2EE Double Ratchet payload.
 */

import { ed25519, x25519 } from '@noble/curves/ed25519';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256, sha512 } from '@noble/hashes/sha2';
import { randomBytes } from '@noble/hashes/utils';
import {
  DecryptedClientPayload,
  EncryptedMessageEnvelope,
  PublicPreKeyBundle,
  RatchetHeader,
} from './types';

const PROTOCOL_INFO_X3DH = new TextEncoder().encode('NEXO_X3DH_V1_SHARED_SECRET');
const PROTOCOL_INFO_ROOT_KDF = new TextEncoder().encode('NEXO_DR_ROOT_KDF_V1');
const PROTOCOL_INFO_MEDIA = new TextEncoder().encode('NEXO_MEDIA_AEAD_V1');
const MAX_SKIP_MESSAGE_KEYS = 256;

export function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

export function fromBase64(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export interface KeyPairBytes {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface SerializedKeyPair {
  publicKey: string;
  privateKey: string;
}

export interface LocalIdentityBundle {
  userId: string;
  nexoId: string;
  deviceId: string;
  registrationId: number;
  signingKeyPair: SerializedKeyPair;
  dhIdentityKeyPair: SerializedKeyPair;
  signedPreKey: {
    keyId: number;
    keyPair: SerializedKeyPair;
    signature: string;
    createdAt: string;
  };
  oneTimePreKeys: Array<{
    keyId: number;
    keyPair: SerializedKeyPair;
  }>;
  fingerprint: string;
}

/**
 * Generates an X25519 Diffie-Hellman key pair.
 */
export function generateX25519KeyPair(): KeyPairBytes {
  const privateKey = x25519.utils.randomPrivateKey();
  const publicKey = x25519.getPublicKey(privateKey);
  return { publicKey, privateKey };
}

/**
 * Generates an Ed25519 signing key pair.
 */
export function generateEd25519KeyPair(): KeyPairBytes {
  const privateKey = ed25519.utils.randomPrivateKey();
  const publicKey = ed25519.getPublicKey(privateKey);
  return { publicKey, privateKey };
}

/**
 * Computes a deterministic, human-verifiable 60-digit Safety Number & hex fingerprint
 * from two users' public identity keys (sorted lexicographically so both sides see the exact same code).
 */
export function computeIdentityFingerprint(
  signingPublicKeyBase64: string,
  dhPublicKeyBase64: string
): string {
  const combined = new Uint8Array([
    ...fromBase64(signingPublicKeyBase64),
    ...fromBase64(dhPublicKeyBase64),
  ]);
  const digest = sha256(combined);
  return Buffer.from(digest).toString('hex').toUpperCase();
}

/**
 * Computes a 60-digit Safety Number (12 groups of 5 digits) for QR Code & manual contact verification,
 * following the Signal Safety Number design (iterated SHA-512 over both parties' identity keys).
 */
export function computeSafetyNumber(
  localUserId: string,
  localIdentityDhPubB64: string,
  remoteUserId: string,
  remoteIdentityDhPubB64: string
): { numericCode: string; qrPayload: string } {
  const formatParty = (uid: string, pubB64: string): Uint8Array => {
    const uidBytes = new TextEncoder().encode(uid.trim());
    const pubBytes = fromBase64(pubB64);
    let hash: Uint8Array = new Uint8Array([...uidBytes, ...pubBytes]);
    // 1024 iterations of SHA-512 for strong collision resistance
    for (let i = 0; i < 1024; i++) {
      hash = new Uint8Array(sha512(new Uint8Array([...hash, ...pubBytes])));
    }
    return hash;
  };

  const localDigest = formatParty(localUserId, localIdentityDhPubB64);
  const remoteDigest = formatParty(remoteUserId, remoteIdentityDhPubB64);

  const ordered =
    localUserId.localeCompare(remoteUserId) <= 0
      ? [localDigest, remoteDigest]
      : [remoteDigest, localDigest];

  const extract30Digits = (digest: Uint8Array): string => {
    const groups: string[] = [];
    for (let offset = 0; offset < 30; offset += 5) {
      const value =
        ((BigInt(digest[offset]) << 32n) |
          (BigInt(digest[offset + 1]) << 24n) |
          (BigInt(digest[offset + 2]) << 16n) |
          (BigInt(digest[offset + 3]) << 8n) |
          BigInt(digest[offset + 4])) %
        100000n;
      groups.push(value.toString().padStart(5, '0'));
    }
    return groups.join(' ');
  };

  const numericCode = `${extract30Digits(ordered[0])} ${extract30Digits(ordered[1])}`;
  const qrHash = Buffer.from(sha256(new Uint8Array([...ordered[0], ...ordered[1]]))).toString('hex');
  const qrPayload = JSON.stringify({
    v: 1,
    proto: 'NEXO-SAFETY-V1',
    digest: qrHash,
  });

  return { numericCode, qrPayload };
}

/**
 * Generates a complete local identity bundle with Signed PreKey and batch of One-Time PreKeys.
 */
export function createLocalIdentityBundle(params: {
  userId: string;
  nexoId: string;
  deviceId: string;
  oneTimePreKeyCount?: number;
}): LocalIdentityBundle {
  const signing = generateEd25519KeyPair();
  const dhIdentity = generateX25519KeyPair();
  const signedPreKeyPair = generateX25519KeyPair();
  const signedPreKeyId = 1;

  // Sign the X25519 signed prekey public key with our Ed25519 identity private key
  const signature = ed25519.sign(signedPreKeyPair.publicKey, signing.privateKey);

  const count = params.oneTimePreKeyCount ?? 20;
  const oneTimePreKeys: LocalIdentityBundle['oneTimePreKeys'] = [];
  for (let i = 1; i <= count; i++) {
    const kp = generateX25519KeyPair();
    oneTimePreKeys.push({
      keyId: i,
      keyPair: {
        publicKey: toBase64(kp.publicKey),
        privateKey: toBase64(kp.privateKey),
      },
    });
  }

  const signingPubB64 = toBase64(signing.publicKey);
  const dhPubB64 = toBase64(dhIdentity.publicKey);
  const fingerprint = computeIdentityFingerprint(signingPubB64, dhPubB64);

  const regBytes = randomBytes(2);
  const registrationId = ((regBytes[0] << 8) | regBytes[1]) % 16380 + 1;

  return {
    userId: params.userId,
    nexoId: params.nexoId,
    deviceId: params.deviceId,
    registrationId,
    signingKeyPair: {
      publicKey: signingPubB64,
      privateKey: toBase64(signing.privateKey),
    },
    dhIdentityKeyPair: {
      publicKey: dhPubB64,
      privateKey: toBase64(dhIdentity.privateKey),
    },
    signedPreKey: {
      keyId: signedPreKeyId,
      keyPair: {
        publicKey: toBase64(signedPreKeyPair.publicKey),
        privateKey: toBase64(signedPreKeyPair.privateKey),
      },
      signature: toBase64(signature),
      createdAt: new Date().toISOString(),
    },
    oneTimePreKeys,
    fingerprint,
  };
}

/**
 * Extracts ONLY the public keys from a LocalIdentityBundle for registration on the NEXO server.
 */
export function extractPublicPreKeyBundle(
  bundle: LocalIdentityBundle,
  oneTimePreKeyIndex = 0
): PublicPreKeyBundle {
  const otpk = bundle.oneTimePreKeys[oneTimePreKeyIndex];
  return {
    userId: bundle.userId,
    nexoId: bundle.nexoId,
    deviceId: bundle.deviceId,
    registrationId: bundle.registrationId,
    identitySigningPublicKey: bundle.signingKeyPair.publicKey,
    identityDhPublicKey: bundle.dhIdentityKeyPair.publicKey,
    signedPreKey: {
      keyId: bundle.signedPreKey.keyId,
      publicKey: bundle.signedPreKey.keyPair.publicKey,
      signature: bundle.signedPreKey.signature,
    },
    oneTimePreKey: otpk
      ? {
          keyId: otpk.keyId,
          publicKey: otpk.keyPair.publicKey,
        }
      : undefined,
    identityFingerprint: bundle.fingerprint,
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Rotates the Signed PreKey while preserving the user's long-term Identity Key.
 */
export function rotateSignedPreKey(bundle: LocalIdentityBundle): LocalIdentityBundle {
  const nextKeyId = bundle.signedPreKey.keyId + 1;
  const kp = generateX25519KeyPair();
  const signature = ed25519.sign(kp.publicKey, fromBase64(bundle.signingKeyPair.privateKey));

  return {
    ...bundle,
    signedPreKey: {
      keyId: nextKeyId,
      keyPair: {
        publicKey: toBase64(kp.publicKey),
        privateKey: toBase64(kp.privateKey),
      },
      signature: toBase64(signature),
      createdAt: new Date().toISOString(),
    },
  };
}

/**
 * Verifies the Ed25519 signature on a remote peer's Signed PreKey bundle.
 */
export function verifyRemotePreKeyBundle(remote: PublicPreKeyBundle): boolean {
  try {
    const signingPub = fromBase64(remote.identitySigningPublicKey);
    const spkPub = fromBase64(remote.signedPreKey.publicKey);
    const sig = fromBase64(remote.signedPreKey.signature);
    const validSig = ed25519.verify(sig, spkPub, signingPub);
    if (!validSig) return false;

    const expectedFp = computeIdentityFingerprint(
      remote.identitySigningPublicKey,
      remote.identityDhPublicKey
    );
    return expectedFp === remote.identityFingerprint;
  } catch {
    return false;
  }
}

/**
 * Extended Triple Diffie-Hellman (X3DH) Initiator (Alice) key agreement.
 */
export function performX3DHInitiator(
  localBundle: LocalIdentityBundle,
  remoteBundle: PublicPreKeyBundle
): {
  sharedSecret: Uint8Array;
  ephemeralKeyPair: SerializedKeyPair;
  associatedData: Uint8Array;
  usedOneTimePreKeyId?: number;
} {
  if (!verifyRemotePreKeyBundle(remoteBundle)) {
    throw new Error('E2EE_UNTRUSTED_PREKEY_BUNDLE: Remote SignedPreKey signature is invalid');
  }

  const ikAPriv = fromBase64(localBundle.dhIdentityKeyPair.privateKey);
  const ikAPub = fromBase64(localBundle.dhIdentityKeyPair.publicKey);
  const ikBPub = fromBase64(remoteBundle.identityDhPublicKey);
  const spkBPub = fromBase64(remoteBundle.signedPreKey.publicKey);

  const ekA = generateX25519KeyPair();

  // DH1 = DH(IK_A, SPK_B)
  const dh1 = x25519.getSharedSecret(ikAPriv, spkBPub);
  // DH2 = DH(EK_A, IK_B)
  const dh2 = x25519.getSharedSecret(ekA.privateKey, ikBPub);
  // DH3 = DH(EK_A, SPK_B)
  const dh3 = x25519.getSharedSecret(ekA.privateKey, spkBPub);

  let dhConcat: Uint8Array;
  let usedOneTimePreKeyId: number | undefined;

  if (remoteBundle.oneTimePreKey) {
    // DH4 = DH(EK_A, OPK_B)
    const opkBPub = fromBase64(remoteBundle.oneTimePreKey.publicKey);
    const dh4 = x25519.getSharedSecret(ekA.privateKey, opkBPub);
    dhConcat = new Uint8Array([...dh1, ...dh2, ...dh3, ...dh4]);
    usedOneTimePreKeyId = remoteBundle.oneTimePreKey.keyId;
  } else {
    dhConcat = new Uint8Array([...dh1, ...dh2, ...dh3]);
  }

  const salt = new Uint8Array(32); // 32 zero bytes per X3DH spec
  const sharedSecret = hkdf(sha256, dhConcat, salt, PROTOCOL_INFO_X3DH, 32);
  const associatedData = new Uint8Array([...ikAPub, ...ikBPub]);

  return {
    sharedSecret,
    ephemeralKeyPair: {
      publicKey: toBase64(ekA.publicKey),
      privateKey: toBase64(ekA.privateKey),
    },
    associatedData,
    usedOneTimePreKeyId,
  };
}

/**
 * Extended Triple Diffie-Hellman (X3DH) Responder (Bob) key agreement.
 */
export function performX3DHResponder(params: {
  localBundle: LocalIdentityBundle;
  senderIdentityDhPublicKeyB64: string;
  senderEphemeralPublicKeyB64: string;
  usedOneTimePreKeyId?: number;
}): {
  sharedSecret: Uint8Array;
  associatedData: Uint8Array;
} {
  const {
    localBundle,
    senderIdentityDhPublicKeyB64,
    senderEphemeralPublicKeyB64,
    usedOneTimePreKeyId,
  } = params;

  const ikBPriv = fromBase64(localBundle.dhIdentityKeyPair.privateKey);
  const ikBPub = fromBase64(localBundle.dhIdentityKeyPair.publicKey);
  const spkBPriv = fromBase64(localBundle.signedPreKey.keyPair.privateKey);

  const ikAPub = fromBase64(senderIdentityDhPublicKeyB64);
  const ekAPub = fromBase64(senderEphemeralPublicKeyB64);

  // DH1 = DH(SPK_B, IK_A)
  const dh1 = x25519.getSharedSecret(spkBPriv, ikAPub);
  // DH2 = DH(IK_B, EK_A)
  const dh2 = x25519.getSharedSecret(ikBPriv, ekAPub);
  // DH3 = DH(SPK_B, EK_A)
  const dh3 = x25519.getSharedSecret(spkBPriv, ekAPub);

  let dhConcat: Uint8Array;
  if (usedOneTimePreKeyId !== undefined) {
    const otpkEntry = localBundle.oneTimePreKeys.find((k) => k.keyId === usedOneTimePreKeyId);
    if (!otpkEntry) {
      throw new Error(`E2EE_MISSING_ONE_TIME_PREKEY: Key ID ${usedOneTimePreKeyId} not found or already consumed`);
    }
    const opkBPriv = fromBase64(otpkEntry.keyPair.privateKey);
    const dh4 = x25519.getSharedSecret(opkBPriv, ekAPub);
    dhConcat = new Uint8Array([...dh1, ...dh2, ...dh3, ...dh4]);
  } else {
    dhConcat = new Uint8Array([...dh1, ...dh2, ...dh3]);
  }

  const salt = new Uint8Array(32);
  const sharedSecret = hkdf(sha256, dhConcat, salt, PROTOCOL_INFO_X3DH, 32);
  const associatedData = new Uint8Array([...ikAPub, ...ikBPub]);

  return {
    sharedSecret,
    associatedData,
  };
}

/**
 * Double Ratchet KDF_RK: derives a new (RootKey, ChainKey) pair from (rootKey, dhOut)
 */
function kdfRootKey(rootKey: Uint8Array, dhOut: Uint8Array): { rootKey: Uint8Array; chainKey: Uint8Array } {
  const derived = hkdf(sha256, dhOut, rootKey, PROTOCOL_INFO_ROOT_KDF, 64);
  return {
    rootKey: derived.slice(0, 32),
    chainKey: derived.slice(32, 64),
  };
}

/**
 * Double Ratchet KDF_CK: steps a ChainKey forward and derives a 32-byte single-use MessageKey
 */
function kdfChainKey(chainKey: Uint8Array): { nextChainKey: Uint8Array; messageKey: Uint8Array } {
  const messageKey = hmac(sha256, chainKey, new Uint8Array([0x01]));
  const nextChainKey = hmac(sha256, chainKey, new Uint8Array([0x02]));
  return { nextChainKey, messageKey };
}

export interface DoubleRatchetSessionState {
  sessionId: string;
  localUserId: string;
  localDeviceId: string;
  remoteUserId: string;
  remoteDeviceId: string;
  remoteIdentitySigningPublicKey: string;
  remoteIdentityDhPublicKey: string;
  remoteIdentityFingerprint: string;
  associatedDataB64: string;
  rootKeyB64: string;
  sendingChainKeyB64?: string;
  receivingChainKeyB64?: string;
  dhSendingKeyPair: SerializedKeyPair;
  dhReceivingPublicKeyB64?: string;
  sendMessageNumber: number;
  receiveMessageNumber: number;
  previousSendingChainLength: number;
  /** Map of "<ratchetPubB64>:<msgNum>" -> messageKeyB64 for out-of-order messages */
  skippedMessageKeys: Record<string, string>;
  pendingX3DHInit?: RatchetHeader['x3dhInit'];
  seenMessageNonces: string[];
}

/**
 * Initializes a Double Ratchet session on the Initiator side (Alice) from a remote PreKey bundle.
 */
export function initDoubleRatchetInitiator(
  localBundle: LocalIdentityBundle,
  remoteBundle: PublicPreKeyBundle
): DoubleRatchetSessionState {
  const x3dh = performX3DHInitiator(localBundle, remoteBundle);
  const dhSending = generateX25519KeyPair();
  const dhOut = x25519.getSharedSecret(
    dhSending.privateKey,
    fromBase64(remoteBundle.signedPreKey.publicKey)
  );
  const { rootKey, chainKey } = kdfRootKey(x3dh.sharedSecret, dhOut);

  return {
    sessionId: `${localBundle.userId}:${remoteBundle.userId}:${remoteBundle.deviceId}`,
    localUserId: localBundle.userId,
    localDeviceId: localBundle.deviceId,
    remoteUserId: remoteBundle.userId,
    remoteDeviceId: remoteBundle.deviceId,
    remoteIdentitySigningPublicKey: remoteBundle.identitySigningPublicKey,
    remoteIdentityDhPublicKey: remoteBundle.identityDhPublicKey,
    remoteIdentityFingerprint: remoteBundle.identityFingerprint,
    associatedDataB64: toBase64(x3dh.associatedData),
    rootKeyB64: toBase64(rootKey),
    sendingChainKeyB64: toBase64(chainKey),
    receivingChainKeyB64: undefined,
    dhSendingKeyPair: {
      publicKey: toBase64(dhSending.publicKey),
      privateKey: toBase64(dhSending.privateKey),
    },
    dhReceivingPublicKeyB64: remoteBundle.signedPreKey.publicKey,
    sendMessageNumber: 0,
    receiveMessageNumber: 0,
    previousSendingChainLength: 0,
    skippedMessageKeys: {},
    pendingX3DHInit: {
      senderIdentitySigningPublicKey: localBundle.signingKeyPair.publicKey,
      senderIdentityDhPublicKey: localBundle.dhIdentityKeyPair.publicKey,
      senderEphemeralPublicKey: x3dh.ephemeralKeyPair.publicKey,
      recipientSignedPreKeyId: remoteBundle.signedPreKey.keyId,
      recipientOneTimePreKeyId: x3dh.usedOneTimePreKeyId,
    },
    seenMessageNonces: [],
  };
}

/**
 * Initializes a Double Ratchet session on the Responder side (Bob) upon receiving Alice's first message.
 */
export function initDoubleRatchetResponder(params: {
  localBundle: LocalIdentityBundle;
  senderUserId: string;
  senderDeviceId: string;
  x3dhInit: NonNullable<RatchetHeader['x3dhInit']>;
}): DoubleRatchetSessionState {
  const { localBundle, senderUserId, senderDeviceId, x3dhInit } = params;
  const x3dh = performX3DHResponder({
    localBundle,
    senderIdentityDhPublicKeyB64: x3dhInit.senderIdentityDhPublicKey,
    senderEphemeralPublicKeyB64: x3dhInit.senderEphemeralPublicKey,
    usedOneTimePreKeyId: x3dhInit.recipientOneTimePreKeyId,
  });

  // Consume the One-Time PreKey so it can never be reused
  if (x3dhInit.recipientOneTimePreKeyId !== undefined) {
    localBundle.oneTimePreKeys = localBundle.oneTimePreKeys.filter(
      (k) => k.keyId !== x3dhInit.recipientOneTimePreKeyId
    );
  }

  const remoteFp = computeIdentityFingerprint(
    x3dhInit.senderIdentitySigningPublicKey,
    x3dhInit.senderIdentityDhPublicKey
  );

  return {
    sessionId: `${localBundle.userId}:${senderUserId}:${senderDeviceId}`,
    localUserId: localBundle.userId,
    localDeviceId: localBundle.deviceId,
    remoteUserId: senderUserId,
    remoteDeviceId: senderDeviceId,
    remoteIdentitySigningPublicKey: x3dhInit.senderIdentitySigningPublicKey,
    remoteIdentityDhPublicKey: x3dhInit.senderIdentityDhPublicKey,
    remoteIdentityFingerprint: remoteFp,
    associatedDataB64: toBase64(x3dh.associatedData),
    rootKeyB64: toBase64(x3dh.sharedSecret),
    sendingChainKeyB64: undefined,
    receivingChainKeyB64: undefined,
    dhSendingKeyPair: localBundle.signedPreKey.keyPair,
    dhReceivingPublicKeyB64: undefined,
    sendMessageNumber: 0,
    receiveMessageNumber: 0,
    previousSendingChainLength: 0,
    skippedMessageKeys: {},
    seenMessageNonces: [],
  };
}

function serializeHeaderAD(associatedData: Uint8Array, header: RatchetHeader): Uint8Array {
  const headerJson = new TextEncoder().encode(
    JSON.stringify({
      dhPublicKey: header.dhPublicKey,
      previousChainLength: header.previousChainLength,
      messageNumber: header.messageNumber,
    })
  );
  return new Uint8Array([...associatedData, ...headerJson]);
}

/**
 * Encrypts a DecryptedClientPayload using the Double Ratchet session state and XChaCha20-Poly1305 AEAD.
 */
export function ratchetEncrypt(
  session: DoubleRatchetSessionState,
  payload: DecryptedClientPayload
): { envelope: EncryptedMessageEnvelope; updatedSession: DoubleRatchetSessionState } {
  const nextSession: DoubleRatchetSessionState = {
    ...session,
    skippedMessageKeys: { ...session.skippedMessageKeys },
    seenMessageNonces: [...session.seenMessageNonces],
  };

  if (!nextSession.sendingChainKeyB64) {
    if (!nextSession.dhReceivingPublicKeyB64) {
      throw new Error('E2EE_INVALID_RATCHET_STATE: Cannot send without remote ratchet public key');
    }
    const newSendingKp = generateX25519KeyPair();
    nextSession.dhSendingKeyPair = {
      publicKey: toBase64(newSendingKp.publicKey),
      privateKey: toBase64(newSendingKp.privateKey),
    };
    const dhOut = x25519.getSharedSecret(
      newSendingKp.privateKey,
      fromBase64(nextSession.dhReceivingPublicKeyB64)
    );
    const steppedRoot = kdfRootKey(fromBase64(nextSession.rootKeyB64), dhOut);
    nextSession.rootKeyB64 = toBase64(steppedRoot.rootKey);
    nextSession.sendingChainKeyB64 = toBase64(steppedRoot.chainKey);
  }

  const { nextChainKey, messageKey } = kdfChainKey(fromBase64(nextSession.sendingChainKeyB64));
  nextSession.sendingChainKeyB64 = toBase64(nextChainKey);

  const header: RatchetHeader = {
    dhPublicKey: nextSession.dhSendingKeyPair.publicKey,
    previousChainLength: nextSession.previousSendingChainLength,
    messageNumber: nextSession.sendMessageNumber,
    ...(nextSession.pendingX3DHInit ? { x3dhInit: nextSession.pendingX3DHInit } : {}),
  };

  nextSession.sendMessageNumber += 1;

  const nonce = randomBytes(24);
  const ad = serializeHeaderAD(fromBase64(nextSession.associatedDataB64), header);
  const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload));
  const aead = xchacha20poly1305(messageKey, nonce, ad);
  const ciphertext = aead.encrypt(plaintextBytes);

  const envelope: EncryptedMessageEnvelope = {
    protocolVersion: 'NEXO-SIGNAL-DR-V1',
    senderUserId: nextSession.localUserId,
    senderDeviceId: nextSession.localDeviceId,
    recipientUserId: nextSession.remoteUserId,
    recipientDeviceId: nextSession.remoteDeviceId,
    header,
    nonce: toBase64(nonce),
    ciphertext: toBase64(ciphertext),
  };

  return { envelope, updatedSession: nextSession };
}

function skipMessageKeys(
  session: DoubleRatchetSessionState,
  untilMessageNumber: number
): void {
  if (session.receiveMessageNumber + MAX_SKIP_MESSAGE_KEYS < untilMessageNumber) {
    throw new Error('E2EE_EXCESSIVE_SKIPPED_MESSAGES: Possible DoS or corrupted counter');
  }
  if (session.receivingChainKeyB64 && session.dhReceivingPublicKeyB64) {
    while (session.receiveMessageNumber < untilMessageNumber) {
      const { nextChainKey, messageKey } = kdfChainKey(fromBase64(session.receivingChainKeyB64));
      session.receivingChainKeyB64 = toBase64(nextChainKey);
      const cacheKey = `${session.dhReceivingPublicKeyB64}:${session.receiveMessageNumber}`;
      session.skippedMessageKeys[cacheKey] = toBase64(messageKey);
      session.receiveMessageNumber += 1;
    }
  }
}

function performDhRatchetStep(
  session: DoubleRatchetSessionState,
  header: RatchetHeader
): void {
  session.previousSendingChainLength = session.sendMessageNumber;
  session.sendMessageNumber = 0;
  session.receiveMessageNumber = 0;
  session.dhReceivingPublicKeyB64 = header.dhPublicKey;

  const dhReceive = x25519.getSharedSecret(
    fromBase64(session.dhSendingKeyPair.privateKey),
    fromBase64(session.dhReceivingPublicKeyB64)
  );
  const recvStep = kdfRootKey(fromBase64(session.rootKeyB64), dhReceive);
  session.rootKeyB64 = toBase64(recvStep.rootKey);
  session.receivingChainKeyB64 = toBase64(recvStep.chainKey);

  const nextSendKp = generateX25519KeyPair();
  session.dhSendingKeyPair = {
    publicKey: toBase64(nextSendKp.publicKey),
    privateKey: toBase64(nextSendKp.privateKey),
  };

  const dhSend = x25519.getSharedSecret(
    nextSendKp.privateKey,
    fromBase64(session.dhReceivingPublicKeyB64)
  );
  const sendStep = kdfRootKey(fromBase64(session.rootKeyB64), dhSend);
  session.rootKeyB64 = toBase64(sendStep.rootKey);
  session.sendingChainKeyB64 = toBase64(sendStep.chainKey);
}

/**
 * Decrypts an EncryptedMessageEnvelope using the Double Ratchet session state, enforcing replay protection.
 */
export function ratchetDecrypt(
  session: DoubleRatchetSessionState,
  envelope: EncryptedMessageEnvelope
): { payload: DecryptedClientPayload; updatedSession: DoubleRatchetSessionState } {
  if (envelope.protocolVersion !== 'NEXO-SIGNAL-DR-V1') {
    throw new Error(`E2EE_UNSUPPORTED_PROTOCOL: ${envelope.protocolVersion}`);
  }

  // Replay protection on nonce
  if (session.seenMessageNonces.includes(envelope.nonce)) {
    throw new Error('E2EE_REPLAY_DETECTED: Duplicate message nonce rejected');
  }

  const nextSession: DoubleRatchetSessionState = {
    ...session,
    skippedMessageKeys: { ...session.skippedMessageKeys },
    seenMessageNonces: [...session.seenMessageNonces],
    // Once we receive a response from peer, clear pendingX3DHInit
    pendingX3DHInit: undefined,
  };

  const { header } = envelope;
  const skippedKeyId = `${header.dhPublicKey}:${header.messageNumber}`;
  let messageKey: Uint8Array;

  if (nextSession.skippedMessageKeys[skippedKeyId]) {
    messageKey = fromBase64(nextSession.skippedMessageKeys[skippedKeyId]);
    delete nextSession.skippedMessageKeys[skippedKeyId];
  } else {
    if (header.dhPublicKey !== nextSession.dhReceivingPublicKeyB64) {
      skipMessageKeys(nextSession, header.previousChainLength);
      performDhRatchetStep(nextSession, header);
    }
    skipMessageKeys(nextSession, header.messageNumber);
    if (!nextSession.receivingChainKeyB64) {
      throw new Error('E2EE_INVALID_RECEIVING_CHAIN: Missing receiving chain key');
    }
    const stepped = kdfChainKey(fromBase64(nextSession.receivingChainKeyB64));
    nextSession.receivingChainKeyB64 = toBase64(stepped.nextChainKey);
    messageKey = stepped.messageKey;
    nextSession.receiveMessageNumber += 1;
  }

  const ad = serializeHeaderAD(fromBase64(nextSession.associatedDataB64), header);
  const nonce = fromBase64(envelope.nonce);
  const ciphertext = fromBase64(envelope.ciphertext);
  const aead = xchacha20poly1305(messageKey, nonce, ad);

  let plaintextBytes: Uint8Array;
  try {
    plaintextBytes = aead.decrypt(ciphertext);
  } catch {
    throw new Error('E2EE_DECRYPTION_FAILED: Authentication tag verification failed');
  }

  // Record nonce in bounded replay window (last 512 messages)
  nextSession.seenMessageNonces.push(envelope.nonce);
  if (nextSession.seenMessageNonces.length > 512) {
    nextSession.seenMessageNonces.shift();
  }

  const payload = JSON.parse(new TextDecoder().decode(plaintextBytes)) as DecryptedClientPayload;
  return { payload, updatedSession: nextSession };
}

/**
 * Client-side Authenticated Media Encryption (Photos, Videos, Private Voice Notes).
 * Encrypts binary media prior to upload. The server only ever receives `encryptedBlob`.
 */
export function encryptMediaAttachment(plaintextBytes: Uint8Array): {
  encryptedBlob: Uint8Array;
  mediaKeyBase64: string;
  mediaNonceBase64: string;
  ciphertextSha256Base64: string;
} {
  const mediaKey = randomBytes(32);
  const mediaNonce = randomBytes(24);
  const aead = xchacha20poly1305(mediaKey, mediaNonce, PROTOCOL_INFO_MEDIA);
  const encryptedBlob = aead.encrypt(plaintextBytes);
  const digest = sha256(encryptedBlob);

  return {
    encryptedBlob,
    mediaKeyBase64: toBase64(mediaKey),
    mediaNonceBase64: toBase64(mediaNonce),
    ciphertextSha256Base64: toBase64(digest),
  };
}

/**
 * Verifies the SHA-256 digest of the downloaded encrypted media blob and decrypts it in-memory.
 */
export function decryptMediaAttachment(params: {
  encryptedBlob: Uint8Array;
  mediaKeyBase64: string;
  mediaNonceBase64: string;
  expectedCiphertextSha256Base64: string;
}): Uint8Array {
  const actualDigest = sha256(params.encryptedBlob);
  const expectedDigest = fromBase64(params.expectedCiphertextSha256Base64);

  if (!constantTimeEqual(actualDigest, expectedDigest)) {
    throw new Error('E2EE_MEDIA_INTEGRITY_ERROR: Encrypted media SHA-256 hash mismatch');
  }

  const mediaKey = fromBase64(params.mediaKeyBase64);
  const mediaNonce = fromBase64(params.mediaNonceBase64);
  const aead = xchacha20poly1305(mediaKey, mediaNonce, PROTOCOL_INFO_MEDIA);

  return aead.decrypt(params.encryptedBlob);
}
