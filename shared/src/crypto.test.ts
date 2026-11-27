import { describe, expect, it } from 'vitest';
import {
  computeSafetyNumber,
  createLocalIdentityBundle,
  decryptMediaAttachment,
  encryptMediaAttachment,
  extractPublicPreKeyBundle,
  initDoubleRatchetInitiator,
  initDoubleRatchetResponder,
  ratchetDecrypt,
  ratchetEncrypt,
  rotateSignedPreKey,
  verifyRemotePreKeyBundle,
} from './crypto';

describe('NEXO E2EE Signal Protocol Engine (X3DH + Double Ratchet + Media AEAD)', () => {
  it('generates valid identity bundles, verifies Ed25519 SignedPreKey signatures, and detects tampering', () => {
    const alice = createLocalIdentityBundle({
      userId: 'user_alice',
      nexoId: 'nx_alice99',
      deviceId: 'dev_alice_1',
    });
    const publicBundle = extractPublicPreKeyBundle(alice);
    expect(verifyRemotePreKeyBundle(publicBundle)).toBe(true);

    // Tamper with Signed PreKey signature
    const tampered = {
      ...publicBundle,
      identityFingerprint: '0000000000000000000000000000000000000000000000000000000000000000',
    };
    expect(verifyRemotePreKeyBundle(tampered)).toBe(false);
  });

  it('performs full X3DH handshake + bidirectional Double Ratchet messaging with forward secrecy', () => {
    const aliceBundle = createLocalIdentityBundle({
      userId: 'user_alice',
      nexoId: 'nx_alice',
      deviceId: 'dev_a1',
    });
    const bobBundle = createLocalIdentityBundle({
      userId: 'user_bob',
      nexoId: 'nx_bob',
      deviceId: 'dev_b1',
    });

    const bobPublic = extractPublicPreKeyBundle(bobBundle, 0);
    let aliceSession = initDoubleRatchetInitiator(aliceBundle, bobPublic);

    // 1. Alice sends initial message to Bob (carries X3DH header)
    const msg1 = ratchetEncrypt(aliceSession, {
      kind: 'text',
      text: 'Olá Bob! Mensagem confidencial via NEXO.',
      clientTimestamp: new Date().toISOString(),
    });
    aliceSession = msg1.updatedSession;

    expect(msg1.envelope.header.x3dhInit).toBeDefined();
    expect(msg1.envelope.ciphertext).not.toContain('Olá Bob');

    // Bob initializes Responder session from Alice's X3DH header
    let bobSession = initDoubleRatchetResponder({
      localBundle: bobBundle,
      senderUserId: msg1.envelope.senderUserId,
      senderDeviceId: msg1.envelope.senderDeviceId,
      x3dhInit: msg1.envelope.header.x3dhInit!,
    });

    const dec1 = ratchetDecrypt(bobSession, msg1.envelope);
    bobSession = dec1.updatedSession;
    expect(dec1.payload.text).toBe('Olá Bob! Mensagem confidencial via NEXO.');

    // 2. Reject replay attack of message 1
    expect(() => ratchetDecrypt(bobSession, msg1.envelope)).toThrow(/E2EE_REPLAY_DETECTED/);

    // 3. Bob replies to Alice (steps the Diffie-Hellman Ratchet)
    const msg2 = ratchetEncrypt(bobSession, {
      kind: 'text',
      text: 'Recebido com segurança, Alice!',
      clientTimestamp: new Date().toISOString(),
    });
    bobSession = msg2.updatedSession;

    const dec2 = ratchetDecrypt(aliceSession, msg2.envelope);
    aliceSession = dec2.updatedSession;
    expect(dec2.payload.text).toBe('Recebido com segurança, Alice!');

    // 4. Out-of-order messages from Alice
    const msg3a = ratchetEncrypt(aliceSession, {
      kind: 'text',
      text: 'Mensagem 3A (enviada primeiro)',
      clientTimestamp: new Date().toISOString(),
    });
    aliceSession = msg3a.updatedSession;

    const msg3b = ratchetEncrypt(aliceSession, {
      kind: 'text',
      text: 'Mensagem 3B (enviada depois, entregue antes)',
      clientTimestamp: new Date().toISOString(),
    });
    aliceSession = msg3b.updatedSession;

    // Bob receives 3B before 3A
    const dec3b = ratchetDecrypt(bobSession, msg3b.envelope);
    bobSession = dec3b.updatedSession;
    expect(dec3b.payload.text).toBe('Mensagem 3B (enviada depois, entregue antes)');

    const dec3a = ratchetDecrypt(bobSession, msg3a.envelope);
    bobSession = dec3a.updatedSession;
    expect(dec3a.payload.text).toBe('Mensagem 3A (enviada primeiro)');
  });

  it('encrypts and decrypts view-once media attachments and detects ciphertext tampering', () => {
    const fakePhotoBytes = new TextEncoder().encode('RAW_CAMERA_JPEG_BYTES_SENSITIVE_PHOTO_DATA');
    const encrypted = encryptMediaAttachment(fakePhotoBytes);

    expect(Buffer.from(encrypted.encryptedBlob).toString('utf8')).not.toContain('RAW_CAMERA');

    const decrypted = decryptMediaAttachment({
      encryptedBlob: encrypted.encryptedBlob,
      mediaKeyBase64: encrypted.mediaKeyBase64,
      mediaNonceBase64: encrypted.mediaNonceBase64,
      expectedCiphertextSha256Base64: encrypted.ciphertextSha256Base64,
    });
    expect(new TextDecoder().decode(decrypted)).toBe('RAW_CAMERA_JPEG_BYTES_SENSITIVE_PHOTO_DATA');

    // Tamper with a single byte of encryptedBlob
    const corrupted = new Uint8Array(encrypted.encryptedBlob);
    corrupted[0] ^= 0xff;
    expect(() =>
      decryptMediaAttachment({
        encryptedBlob: corrupted,
        mediaKeyBase64: encrypted.mediaKeyBase64,
        mediaNonceBase64: encrypted.mediaNonceBase64,
        expectedCiphertextSha256Base64: encrypted.ciphertextSha256Base64,
      })
    ).toThrow(/E2EE_MEDIA_INTEGRITY_ERROR/);
  });

  it('computes identical 60-digit Safety Numbers and QR verification payloads on both devices', () => {
    const alice = createLocalIdentityBundle({ userId: 'u_1', nexoId: 'nx_1', deviceId: 'd_1' });
    const bob = createLocalIdentityBundle({ userId: 'u_2', nexoId: 'nx_2', deviceId: 'd_2' });

    const safetyAlice = computeSafetyNumber(
      alice.userId,
      alice.dhIdentityKeyPair.publicKey,
      bob.userId,
      bob.dhIdentityKeyPair.publicKey
    );
    const safetyBob = computeSafetyNumber(
      bob.userId,
      bob.dhIdentityKeyPair.publicKey,
      alice.userId,
      alice.dhIdentityKeyPair.publicKey
    );

    expect(safetyAlice.numericCode).toBe(safetyBob.numericCode);
    expect(safetyAlice.qrPayload).toBe(safetyBob.qrPayload);
    expect(safetyAlice.numericCode.replace(/\s+/g, '')).toHaveLength(60);

    const rotated = rotateSignedPreKey(alice);
    expect(rotated.signedPreKey.keyId).toBe(alice.signedPreKey.keyId + 1);
    expect(verifyRemotePreKeyBundle(extractPublicPreKeyBundle(rotated))).toBe(true);
  });
});
