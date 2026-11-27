/**
 * NEXO Mobile E2EE Crypto & Key Management Service
 *
 * Uses the audited Signal Protocol architecture (X3DH + Double Ratchet + XChaCha20-Poly1305 AEAD)
 * and persists all private keys and ratchet states EXCLUSIVELY inside the hardware-backed
 * Android Keystore via `NexoNativeSecurity`.
 *
 * Never transmits private keys to the backend or writes them to unencrypted logs.
 */

import { ed25519, x25519 } from '@noble/curves/ed25519';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256, sha512 } from '@noble/hashes/sha2';
import { randomBytes } from '@noble/hashes/utils';
import { NexoNativeSecurity } from '../native/NexoNativeSecurity';

const KEYSTORE_IDENTITY_KEY = 'nexo_e2ee_identity_bundle_v1';
const KEYSTORE_RATCHET_SESSIONS_KEY = 'nexo_e2ee_ratchet_sessions_v1';
const KEYSTORE_PIN_HASH_KEY = 'nexo_app_lock_pin_hash_v1';

const INFO_X3DH = new TextEncoder().encode('NEXO_X3DH_V1_SHARED_SECRET');
const INFO_ROOT = new TextEncoder().encode('NEXO_DR_ROOT_KDF_V1');
const INFO_MEDIA = new TextEncoder().encode('NEXO_MEDIA_AEAD_V1');

export function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

export function base64ToBytes(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

export interface MobileIdentityBundle {
  userId: string;
  nexoId: string;
  deviceId: string;
  registrationId: number;
  signingKeyPair: { publicKey: string; privateKey: string };
  dhIdentityKeyPair: { publicKey: string; privateKey: string };
  signedPreKey: {
    keyId: number;
    keyPair: { publicKey: string; privateKey: string };
    signature: string;
  };
  oneTimePreKeys: Array<{
    keyId: number;
    keyPair: { publicKey: string; privateKey: string };
  }>;
  fingerprint: string;
}

export interface MobileRatchetSession {
  peerUserId: string;
  peerDeviceId: string;
  peerIdentityFingerprint: string;
  associatedDataB64: string;
  rootKeyB64: string;
  sendingChainKeyB64?: string;
  receivingChainKeyB64?: string;
  dhSendingKeyPair: { publicKey: string; privateKey: string };
  dhReceivingPublicKeyB64?: string;
  sendMessageNumber: number;
  receiveMessageNumber: number;
  previousSendingChainLength: number;
  skippedMessageKeys: Record<string, string>;
  pendingX3DHInit?: {
    senderIdentitySigningPublicKey: string;
    senderIdentityDhPublicKey: string;
    senderEphemeralPublicKey: string;
    recipientSignedPreKeyId: number;
    recipientOneTimePreKeyId?: number;
  };
  seenNonces: string[];
}

export function computeMobileIdentityFingerprint(signingPubB64: string, dhPubB64: string): string {
  const combined = new Uint8Array([
    ...base64ToBytes(signingPubB64),
    ...base64ToBytes(dhPubB64),
  ]);
  return Buffer.from(sha256(combined)).toString('hex').toUpperCase();
}

export function computeMobileSafetyNumber(
  localUserId: string,
  localDhPubB64: string,
  remoteUserId: string,
  remoteDhPubB64: string
): string {
  const hashParty = (uid: string, pubB64: string): Uint8Array => {
    const uidBytes = new TextEncoder().encode(uid.trim());
    const pubBytes = base64ToBytes(pubB64);
    let h: Uint8Array = new Uint8Array([...uidBytes, ...pubBytes]);
    for (let i = 0; i < 1024; i++) {
      h = new Uint8Array(sha512(new Uint8Array([...h, ...pubBytes])));
    }
    return h;
  };

  const d1 = hashParty(localUserId, localDhPubB64);
  const d2 = hashParty(remoteUserId, remoteDhPubB64);
  const ordered = localUserId.localeCompare(remoteUserId) <= 0 ? [d1, d2] : [d2, d1];

  const formatHalf = (d: Uint8Array) => {
    const groups: string[] = [];
    for (let offset = 0; offset < 30; offset += 5) {
      const val =
        ((BigInt(d[offset]) << 32n) |
          (BigInt(d[offset + 1]) << 24n) |
          (BigInt(d[offset + 2]) << 16n) |
          (BigInt(d[offset + 3]) << 8n) |
          BigInt(d[offset + 4])) %
        100000n;
      groups.push(val.toString().padStart(5, '0'));
    }
    return groups.join(' ');
  };

  return `${formatHalf(ordered[0])} ${formatHalf(ordered[1])}`;
}

export async function getOrGenerateLocalIdentity(deviceId?: string): Promise<MobileIdentityBundle> {
  const stored = await NexoNativeSecurity.secureStoreGet(KEYSTORE_IDENTITY_KEY);
  if (stored) {
    return JSON.parse(stored) as MobileIdentityBundle;
  }

  const finalDeviceId =
    deviceId || `nexo_and_${Buffer.from(randomBytes(6)).toString('hex')}`;
  const signingPriv = ed25519.utils.randomPrivateKey();
  const signingPub = ed25519.getPublicKey(signingPriv);

  const dhPriv = x25519.utils.randomPrivateKey();
  const dhPub = x25519.getPublicKey(dhPriv);

  const spkPriv = x25519.utils.randomPrivateKey();
  const spkPub = x25519.getPublicKey(spkPriv);
  const spkSig = ed25519.sign(spkPub, signingPriv);

  const oneTimePreKeys: MobileIdentityBundle['oneTimePreKeys'] = [];
  for (let i = 1; i <= 20; i++) {
    const priv = x25519.utils.randomPrivateKey();
    const pub = x25519.getPublicKey(priv);
    oneTimePreKeys.push({
      keyId: i,
      keyPair: {
        publicKey: bytesToBase64(pub),
        privateKey: bytesToBase64(priv),
      },
    });
  }

  const signingPubB64 = bytesToBase64(signingPub);
  const dhPubB64 = bytesToBase64(dhPub);
  const regBytes = randomBytes(2);
  const registrationId = ((regBytes[0] << 8) | regBytes[1]) % 16380 + 1;

  const bundle: MobileIdentityBundle = {
    userId: 'pending',
    nexoId: 'pending',
    deviceId: finalDeviceId,
    registrationId,
    signingKeyPair: {
      publicKey: signingPubB64,
      privateKey: bytesToBase64(signingPriv),
    },
    dhIdentityKeyPair: {
      publicKey: dhPubB64,
      privateKey: bytesToBase64(dhPriv),
    },
    signedPreKey: {
      keyId: 1,
      keyPair: {
        publicKey: bytesToBase64(spkPub),
        privateKey: bytesToBase64(spkPriv),
      },
      signature: bytesToBase64(spkSig),
    },
    oneTimePreKeys,
    fingerprint: computeMobileIdentityFingerprint(signingPubB64, dhPubB64),
  };

  await NexoNativeSecurity.secureStoreSet(KEYSTORE_IDENTITY_KEY, JSON.stringify(bundle));
  return bundle;
}

export async function bindIdentityToUser(userId: string, nexoId: string): Promise<MobileIdentityBundle> {
  const bundle = await getOrGenerateLocalIdentity();
  bundle.userId = userId;
  bundle.nexoId = nexoId;
  await NexoNativeSecurity.secureStoreSet(KEYSTORE_IDENTITY_KEY, JSON.stringify(bundle));
  return bundle;
}

/**
 * Encrypts a local media byte array (photo, video, or recorded voice audio) on the device
 * prior to uploading to NEXO's encrypted blob storage.
 */
export function encryptLocalMediaBytes(plainBytes: Uint8Array) {
  const mediaKey = randomBytes(32);
  const mediaNonce = randomBytes(24);
  const cipher = xchacha20poly1305(mediaKey, mediaNonce, INFO_MEDIA);
  const encryptedBlob = cipher.encrypt(plainBytes);
  const digest = sha256(encryptedBlob);

  return {
    encryptedBlobBase64: bytesToBase64(encryptedBlob),
    byteLength: encryptedBlob.byteLength,
    mediaKeyBase64: bytesToBase64(mediaKey),
    mediaNonceBase64: bytesToBase64(mediaNonce),
    ciphertextSha256Base64: bytesToBase64(digest),
  };
}

/**
 * Verifies the SHA-256 digest and decrypts an encrypted media blob strictly in volatile memory.
 */
export function decryptInMemoryMediaBytes(params: {
  encryptedBlobBase64: string;
  mediaKeyBase64: string;
  mediaNonceBase64: string;
  expectedCiphertextSha256Base64: string;
}): Uint8Array {
  const encryptedBytes = base64ToBytes(params.encryptedBlobBase64);
  const actualSha256B64 = bytesToBase64(sha256(encryptedBytes));
  if (actualSha256B64 !== params.expectedCiphertextSha256Base64) {
    throw new Error('E2EE_MEDIA_INTEGRITY_VIOLATION: Ciphertext SHA-256 mismatch');
  }
  const cipher = xchacha20poly1305(
    base64ToBytes(params.mediaKeyBase64),
    base64ToBytes(params.mediaNonceBase64),
    INFO_MEDIA
  );
  return cipher.decrypt(encryptedBytes);
}

/**
 * PIN Management inside Android Keystore (Salted SHA-256 / HKDF)
 */
export async function setAppLockPin(pin: string): Promise<void> {
  if (!/^\d{4,8}$/.test(pin)) {
    throw new Error('INVALID_PIN_FORMAT: PIN deve conter entre 4 e 8 dígitos numéricos.');
  }
  const salt = bytesToBase64(randomBytes(16));
  const derived = bytesToBase64(
    hkdf(sha256, new TextEncoder().encode(pin), base64ToBytes(salt), new TextEncoder().encode('NEXO_PIN_V1'), 32)
  );
  await NexoNativeSecurity.secureStoreSet(KEYSTORE_PIN_HASH_KEY, `${salt}:${derived}`);
}

export async function hasAppLockPin(): Promise<boolean> {
  const stored = await NexoNativeSecurity.secureStoreGet(KEYSTORE_PIN_HASH_KEY);
  return Boolean(stored);
}

export async function verifyAppLockPin(candidatePin: string): Promise<boolean> {
  const stored = await NexoNativeSecurity.secureStoreGet(KEYSTORE_PIN_HASH_KEY);
  if (!stored) return false;
  const [salt, expectedB64] = stored.split(':');
  if (!salt || !expectedB64) return false;

  const derived = bytesToBase64(
    hkdf(
      sha256,
      new TextEncoder().encode(candidatePin),
      base64ToBytes(salt),
      new TextEncoder().encode('NEXO_PIN_V1'),
      32
    )
  );
  return derived === expectedB64;
}

export async function removeAppLockPin(): Promise<void> {
  await NexoNativeSecurity.secureStoreRemove(KEYSTORE_PIN_HASH_KEY);
}

function kdfRK(rootKey: Uint8Array, dhOut: Uint8Array) {
  const out = hkdf(sha256, dhOut, rootKey, INFO_ROOT, 64);
  return { rootKey: out.slice(0, 32), chainKey: out.slice(32, 64) };
}

function kdfCK(chainKey: Uint8Array) {
  return {
    messageKey: hmac(sha256, chainKey, new Uint8Array([0x01])),
    nextChainKey: hmac(sha256, chainKey, new Uint8Array([0x02])),
  };
}

export async function loadRatchetSession(peerUserId: string): Promise<MobileRatchetSession | null> {
  const raw = await NexoNativeSecurity.secureStoreGet(KEYSTORE_RATCHET_SESSIONS_KEY);
  if (!raw) return null;
  const map = JSON.parse(raw) as Record<string, MobileRatchetSession>;
  return map[peerUserId] || null;
}

export async function saveRatchetSession(session: MobileRatchetSession): Promise<void> {
  const raw = await NexoNativeSecurity.secureStoreGet(KEYSTORE_RATCHET_SESSIONS_KEY);
  const map = raw ? (JSON.parse(raw) as Record<string, MobileRatchetSession>) : {};
  map[session.peerUserId] = session;
  await NexoNativeSecurity.secureStoreSet(KEYSTORE_RATCHET_SESSIONS_KEY, JSON.stringify(map));
}

export async function encryptMessageForPeer(params: {
  localBundle: MobileIdentityBundle;
  peerPreKeyBundle?: {
    userId: string;
    deviceId: string;
    identitySigningPublicKey: string;
    identityDhPublicKey: string;
    identityFingerprint: string;
    signedPreKey: { keyId: number; publicKey: string; signature: string };
    oneTimePreKey?: { keyId: number; publicKey: string };
  };
  peerUserId: string;
  payload: Record<string, unknown>;
}) {
  let session = await loadRatchetSession(params.peerUserId);

  if (!session) {
    if (!params.peerPreKeyBundle) {
      throw new Error('E2EE_MISSING_PREKEY_BUNDLE');
    }
    const remote = params.peerPreKeyBundle;
    const validSig = ed25519.verify(
      base64ToBytes(remote.signedPreKey.signature),
      base64ToBytes(remote.signedPreKey.publicKey),
      base64ToBytes(remote.identitySigningPublicKey)
    );
    if (!validSig) {
      throw new Error('E2EE_UNTRUSTED_REMOTE_SIGNATURE');
    }

    const ikAPriv = base64ToBytes(params.localBundle.dhIdentityKeyPair.privateKey);
    const ikAPub = base64ToBytes(params.localBundle.dhIdentityKeyPair.publicKey);
    const ikBPub = base64ToBytes(remote.identityDhPublicKey);
    const spkBPub = base64ToBytes(remote.signedPreKey.publicKey);

    const ekPriv = x25519.utils.randomPrivateKey();
    const ekPub = x25519.getPublicKey(ekPriv);

    const dh1 = x25519.getSharedSecret(ikAPriv, spkBPub);
    const dh2 = x25519.getSharedSecret(ekPriv, ikBPub);
    const dh3 = x25519.getSharedSecret(ekPriv, spkBPub);
    let dhConcat = new Uint8Array([...dh1, ...dh2, ...dh3]);

    if (remote.oneTimePreKey) {
      const dh4 = x25519.getSharedSecret(ekPriv, base64ToBytes(remote.oneTimePreKey.publicKey));
      dhConcat = new Uint8Array([...dhConcat, ...dh4]);
    }

    const x3dhSecret = hkdf(sha256, dhConcat, new Uint8Array(32), INFO_X3DH, 32);
    const dhSendPriv = x25519.utils.randomPrivateKey();
    const dhSendPub = x25519.getPublicKey(dhSendPriv);
    const dhOut = x25519.getSharedSecret(dhSendPriv, spkBPub);
    const { rootKey, chainKey } = kdfRK(x3dhSecret, dhOut);

    session = {
      peerUserId: remote.userId,
      peerDeviceId: remote.deviceId,
      peerIdentityFingerprint: remote.identityFingerprint,
      associatedDataB64: bytesToBase64(new Uint8Array([...ikAPub, ...ikBPub])),
      rootKeyB64: bytesToBase64(rootKey),
      sendingChainKeyB64: bytesToBase64(chainKey),
      dhSendingKeyPair: {
        publicKey: bytesToBase64(dhSendPub),
        privateKey: bytesToBase64(dhSendPriv),
      },
      dhReceivingPublicKeyB64: remote.signedPreKey.publicKey,
      sendMessageNumber: 0,
      receiveMessageNumber: 0,
      previousSendingChainLength: 0,
      skippedMessageKeys: {},
      pendingX3DHInit: {
        senderIdentitySigningPublicKey: params.localBundle.signingKeyPair.publicKey,
        senderIdentityDhPublicKey: params.localBundle.dhIdentityKeyPair.publicKey,
        senderEphemeralPublicKey: bytesToBase64(ekPub),
        recipientSignedPreKeyId: remote.signedPreKey.keyId,
        recipientOneTimePreKeyId: remote.oneTimePreKey?.keyId,
      },
      seenNonces: [],
    };
  }

  if (!session.sendingChainKeyB64) {
    const dhSendPriv = x25519.utils.randomPrivateKey();
    const dhSendPub = x25519.getPublicKey(dhSendPriv);
    session.dhSendingKeyPair = {
      publicKey: bytesToBase64(dhSendPub),
      privateKey: bytesToBase64(dhSendPriv),
    };
    const dhOut = x25519.getSharedSecret(
      dhSendPriv,
      base64ToBytes(session.dhReceivingPublicKeyB64!)
    );
    const stepped = kdfRK(base64ToBytes(session.rootKeyB64), dhOut);
    session.rootKeyB64 = bytesToBase64(stepped.rootKey);
    session.sendingChainKeyB64 = bytesToBase64(stepped.chainKey);
  }

  const { nextChainKey, messageKey } = kdfCK(base64ToBytes(session.sendingChainKeyB64));
  session.sendingChainKeyB64 = bytesToBase64(nextChainKey);

  const header = {
    dhPublicKey: session.dhSendingKeyPair.publicKey,
    previousChainLength: session.previousSendingChainLength,
    messageNumber: session.sendMessageNumber,
    ...(session.pendingX3DHInit ? { x3dhInit: session.pendingX3DHInit } : {}),
  };
  session.sendMessageNumber += 1;

  const nonce = randomBytes(24);
  const headerAdBytes = new TextEncoder().encode(
    JSON.stringify({
      dhPublicKey: header.dhPublicKey,
      previousChainLength: header.previousChainLength,
      messageNumber: header.messageNumber,
    })
  );
  const ad = new Uint8Array([...base64ToBytes(session.associatedDataB64), ...headerAdBytes]);
  const aead = xchacha20poly1305(messageKey, nonce, ad);
  const ciphertext = aead.encrypt(new TextEncoder().encode(JSON.stringify(params.payload)));

  await saveRatchetSession(session);

  return {
    protocolVersion: 'NEXO-SIGNAL-DR-V1' as const,
    senderUserId: params.localBundle.userId,
    senderDeviceId: params.localBundle.deviceId,
    recipientUserId: params.peerUserId,
    recipientDeviceId: session.peerDeviceId,
    header,
    nonce: bytesToBase64(nonce),
    ciphertext: bytesToBase64(ciphertext),
  };
}

export async function decryptMessageFromPeer(params: {
  localBundle: MobileIdentityBundle;
  envelope: {
    protocolVersion: string;
    senderUserId: string;
    senderDeviceId: string;
    recipientUserId: string;
    header: {
      dhPublicKey: string;
      previousChainLength: number;
      messageNumber: number;
      x3dhInit?: {
        senderIdentitySigningPublicKey: string;
        senderIdentityDhPublicKey: string;
        senderEphemeralPublicKey: string;
        recipientSignedPreKeyId: number;
        recipientOneTimePreKeyId?: number;
      };
    };
    nonce: string;
    ciphertext: string;
  };
}) {
  let session = await loadRatchetSession(params.envelope.senderUserId);

  if (!session && params.envelope.header.x3dhInit) {
    const init = params.envelope.header.x3dhInit;
    const ikBPriv = base64ToBytes(params.localBundle.dhIdentityKeyPair.privateKey);
    const ikBPub = base64ToBytes(params.localBundle.dhIdentityKeyPair.publicKey);
    const spkBPriv = base64ToBytes(params.localBundle.signedPreKey.keyPair.privateKey);
    const ikAPub = base64ToBytes(init.senderIdentityDhPublicKey);
    const ekAPub = base64ToBytes(init.senderEphemeralPublicKey);

    const dh1 = x25519.getSharedSecret(spkBPriv, ikAPub);
    const dh2 = x25519.getSharedSecret(ikBPriv, ekAPub);
    const dh3 = x25519.getSharedSecret(spkBPriv, ekAPub);
    let dhConcat = new Uint8Array([...dh1, ...dh2, ...dh3]);

    if (init.recipientOneTimePreKeyId !== undefined) {
      const otpk = params.localBundle.oneTimePreKeys.find(
        (k) => k.keyId === init.recipientOneTimePreKeyId
      );
      if (otpk) {
        const dh4 = x25519.getSharedSecret(base64ToBytes(otpk.keyPair.privateKey), ekAPub);
        dhConcat = new Uint8Array([...dhConcat, ...dh4]);
      }
    }

    const x3dhSecret = hkdf(sha256, dhConcat, new Uint8Array(32), INFO_X3DH, 32);
    session = {
      peerUserId: params.envelope.senderUserId,
      peerDeviceId: params.envelope.senderDeviceId,
      peerIdentityFingerprint: computeMobileIdentityFingerprint(
        init.senderIdentitySigningPublicKey,
        init.senderIdentityDhPublicKey
      ),
      associatedDataB64: bytesToBase64(new Uint8Array([...ikAPub, ...ikBPub])),
      rootKeyB64: bytesToBase64(x3dhSecret),
      dhSendingKeyPair: params.localBundle.signedPreKey.keyPair,
      sendMessageNumber: 0,
      receiveMessageNumber: 0,
      previousSendingChainLength: 0,
      skippedMessageKeys: {},
      seenNonces: [],
    };
  }

  if (!session) {
    throw new Error('E2EE_SESSION_NOT_INITIALIZED');
  }

  if (session.seenNonces.includes(params.envelope.nonce)) {
    throw new Error('E2EE_REPLAY_BLOCKED');
  }

  session.pendingX3DHInit = undefined;
  const { header } = params.envelope;

  if (header.dhPublicKey !== session.dhReceivingPublicKeyB64) {
    session.previousSendingChainLength = session.sendMessageNumber;
    session.sendMessageNumber = 0;
    session.receiveMessageNumber = 0;
    session.dhReceivingPublicKeyB64 = header.dhPublicKey;

    const dhRecv = x25519.getSharedSecret(
      base64ToBytes(session.dhSendingKeyPair.privateKey),
      base64ToBytes(session.dhReceivingPublicKeyB64)
    );
    const recvStep = kdfRK(base64ToBytes(session.rootKeyB64), dhRecv);
    session.rootKeyB64 = bytesToBase64(recvStep.rootKey);
    session.receivingChainKeyB64 = bytesToBase64(recvStep.chainKey);

    const nextSendPriv = x25519.utils.randomPrivateKey();
    const nextSendPub = x25519.getPublicKey(nextSendPriv);
    session.dhSendingKeyPair = {
      publicKey: bytesToBase64(nextSendPub),
      privateKey: bytesToBase64(nextSendPriv),
    };
    const dhSend = x25519.getSharedSecret(
      nextSendPriv,
      base64ToBytes(session.dhReceivingPublicKeyB64)
    );
    const sendStep = kdfRK(base64ToBytes(session.rootKeyB64), dhSend);
    session.rootKeyB64 = bytesToBase64(sendStep.rootKey);
    session.sendingChainKeyB64 = bytesToBase64(sendStep.chainKey);
  }

  const stepped = kdfCK(base64ToBytes(session.receivingChainKeyB64!));
  session.receivingChainKeyB64 = bytesToBase64(stepped.nextChainKey);
  session.receiveMessageNumber += 1;

  const headerAdBytes = new TextEncoder().encode(
    JSON.stringify({
      dhPublicKey: header.dhPublicKey,
      previousChainLength: header.previousChainLength,
      messageNumber: header.messageNumber,
    })
  );
  const ad = new Uint8Array([...base64ToBytes(session.associatedDataB64), ...headerAdBytes]);
  const aead = xchacha20poly1305(stepped.messageKey, base64ToBytes(params.envelope.nonce), ad);
  const decryptedBytes = aead.decrypt(base64ToBytes(params.envelope.ciphertext));

  session.seenNonces.push(params.envelope.nonce);
  if (session.seenNonces.length > 256) {
    session.seenNonces.shift();
  }

  await saveRatchetSession(session);
  return JSON.parse(new TextDecoder().decode(decryptedBytes));
}
