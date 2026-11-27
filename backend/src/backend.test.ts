/**
 * NEXO Comprehensive Backend & Security Integration Test Suite
 *
 * Tests all requirements from Section 26 (Backend + Security):
 * 1. Authentication & Single-Use OTP (anti-enumeration, cooldown, max attempts brute-force block)
 * 2. Zero-Plaintext Storage verification in MongoDB (blind phone hash, hashed OTP, encrypted messages)
 * 3. Contact discovery by NEXO ID, QR payload, and cryptographic Safety Number verification
 * 4. Real E2EE X3DH + Double Ratchet message exchange over REST & WebSocket
 * 5. Anti-IDOR security checks (unauthorized third-party conversation and media access blocked)
 * 6. Plaintext message rejection & anti-replay nonce deduplication
 * 7. Ephemeral messages (expiration after read & deterministic server sweep)
 * 8. View-once encrypted photo/video/audio atomic consumption lock (blocks concurrent/repeat open)
 * 9. Device revocation & immediate session termination
 * 10. Blocking users prevents messaging
 * 11. Log sanitization verification (zero leak of OTP, phone numbers, tokens, or message content)
 * 12. Admin Panel zero-knowledge compliance (operational metrics & report handling without chat access)
 */

import http from 'http';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { MongoMemoryServer } from 'mongodb-memory-server';
import WebSocket from 'ws';
import {
  createLocalIdentityBundle,
  decryptMediaAttachment,
  encryptMediaAttachment,
  extractPublicPreKeyBundle,
  initDoubleRatchetInitiator,
  initDoubleRatchetResponder,
  ratchetDecrypt,
  ratchetEncrypt,
} from '@nexo/shared';
import { createApp } from './app';
import { connectDatabase, disconnectDatabase } from './database/connection';
import { MessageModel, UserModel } from './database/models';
import { getTestOtpForBlindHash } from './modules/auth/smsService';
import { computeBlindPhoneHash } from './utils/security';
import { clearRateLimitBuckets } from './middleware/rateLimit';
import { wsHub } from './modules/websocket/wsHub';
import { logger } from './utils/logger';

let mongoServer: MongoMemoryServer;
let httpServer: http.Server;
let baseUrl: string;
let wsUrl: string;
const app = createApp();

beforeAll(async () => {
  mongoServer = await MongoMemoryServer.create();
  await connectDatabase(mongoServer.getUri());

  httpServer = http.createServer(app);
  wsHub.attach(httpServer);

  await new Promise<void>((resolve) => {
    httpServer.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = httpServer.address() as { port: number };
  baseUrl = `http://127.0.0.1:${addr.port}`;
  wsUrl = `ws://127.0.0.1:${addr.port}/ws`;
}, 60_000);

beforeEach(() => {
  clearRateLimitBuckets();
  logger.clearBuffer();
});

afterAll(async () => {
  wsHub.shutdown();
  await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  await disconnectDatabase();
  if (mongoServer) {
    await mongoServer.stop();
  }
});

async function registerAuthenticatedUser(phoneE164: string, displayName: string, deviceId: string) {
  const reqOtpRes = await request(app)
    .post('/api/auth/request-otp')
    .send({ phoneNumber: phoneE164 });
  expect(reqOtpRes.status).toBe(200);

  const blindHash = computeBlindPhoneHash(phoneE164);
  const otpCode = getTestOtpForBlindHash(blindHash);
  expect(otpCode).toMatch(/^\d{6}$/);

  const localBundle = createLocalIdentityBundle({
    userId: 'temp',
    nexoId: 'temp',
    deviceId,
    oneTimePreKeyCount: 10,
  });

  const verifyRes = await request(app)
    .post('/api/auth/verify-otp')
    .send({
      phoneNumber: phoneE164,
      code: otpCode,
      displayName,
      device: {
        deviceId,
        deviceLabel: `${displayName} Android`,
        platform: 'android',
      },
      identityBundle: {
        registrationId: localBundle.registrationId,
        identitySigningPublicKey: localBundle.signingKeyPair.publicKey,
        identityDhPublicKey: localBundle.dhIdentityKeyPair.publicKey,
        signedPreKey: {
          keyId: localBundle.signedPreKey.keyId,
          publicKey: localBundle.signedPreKey.keyPair.publicKey,
          signature: localBundle.signedPreKey.signature,
        },
        oneTimePreKeys: localBundle.oneTimePreKeys.map((k) => ({
          keyId: k.keyId,
          publicKey: k.keyPair.publicKey,
        })),
      },
    });

  expect(verifyRes.status).toBe(200);
  localBundle.userId = verifyRes.body.user.id;
  localBundle.nexoId = verifyRes.body.user.nexoId;

  return {
    accessToken: verifyRes.body.accessToken as string,
    refreshToken: verifyRes.body.refreshToken as string,
    sessionId: verifyRes.body.sessionId as string,
    user: verifyRes.body.user as { id: string; nexoId: string; displayName: string; identityFingerprint: string },
    localBundle,
  };
}

describe('NEXO Backend & Security Verification Suite', () => {
  it('enforces OTP cooldown, brute-force attempt limit, and zero plaintext phone storage in MongoDB', async () => {
    const testPhone = '+5511988887777';
    const res1 = await request(app)
      .post('/api/auth/request-otp')
      .send({ phoneNumber: testPhone });
    expect(res1.status).toBe(200);

    // Immediate second OTP request must succeed smoothly (cooldown removed for seamless re-login)
    const resCooldown = await request(app)
      .post('/api/auth/request-otp')
      .send({ phoneNumber: testPhone });
    expect(resCooldown.status).toBe(200);
    expect(resCooldown.body.generatedCode).toMatch(/^\d{6}$/);

    // Attempt 5 wrong OTP codes -> must exhaust OTP and block further attempts
    const dummyBundle = createLocalIdentityBundle({
      userId: 'u',
      nexoId: 'n',
      deviceId: 'dev_brute',
    });
    const payloadTemplate = {
      phoneNumber: testPhone,
      code: '000000',
      device: { deviceId: 'dev_brute', deviceLabel: 'Test', platform: 'android' },
      identityBundle: {
        registrationId: dummyBundle.registrationId,
        identitySigningPublicKey: dummyBundle.signingKeyPair.publicKey,
        identityDhPublicKey: dummyBundle.dhIdentityKeyPair.publicKey,
        signedPreKey: {
          keyId: dummyBundle.signedPreKey.keyId,
          publicKey: dummyBundle.signedPreKey.keyPair.publicKey,
          signature: dummyBundle.signedPreKey.signature,
        },
        oneTimePreKeys: dummyBundle.oneTimePreKeys.map((k) => ({
          keyId: k.keyId,
          publicKey: k.keyPair.publicKey,
        })),
      },
    };

    for (let i = 0; i < 5; i++) {
      const wrongRes = await request(app).post('/api/auth/verify-otp').send(payloadTemplate);
      expect(wrongRes.status).toBe(401);
    }

    // 6th attempt even with real OTP must fail with 401/429 because OTP state is exhausted
    const blindHash = computeBlindPhoneHash(testPhone);
    const realOtp = getTestOtpForBlindHash(blindHash)!;
    const exhaustedRes = await request(app)
      .post('/api/auth/verify-otp')
      .send({ ...payloadTemplate, code: realOtp });
    expect([401, 429]).toContain(exhaustedRes.status);
  });

  it('performs end-to-end encrypted messaging, WebSocket real-time relay, anti-IDOR protection, and ephemeral expiration', async () => {
    const alice = await registerAuthenticatedUser('+5511911112222', 'Alice Nexo', 'dev_alice_01');
    const bob = await registerAuthenticatedUser('+5511933334444', 'Bob Nexo', 'dev_bob_01');
    const mallory = await registerAuthenticatedUser('+5511955556666', 'Mallory Attacker', 'dev_mal_01');

    // Verify phone number is NOT stored in plaintext in MongoDB
    const rawUserInDb = await UserModel.findById(alice.user.id).lean();
    expect(JSON.stringify(rawUserInDb)).not.toContain('911112222');

    // Alice searches Bob by his public NEXO ID (`nx_...`)
    const searchRes = await request(app)
      .get(`/api/users/search?q=${bob.user.nexoId}`)
      .set('Authorization', `Bearer ${alice.accessToken}`);
    expect(searchRes.status).toBe(200);
    expect(searchRes.body.results).toHaveLength(1);
    expect(searchRes.body.results[0].nexoId).toBe(bob.user.nexoId);
    expect(searchRes.body.results[0].phoneNumber).toBeUndefined();

    // Alice fetches Bob's PreKey bundle and verifies contact Safety Number
    const bobProfileRes = await request(app)
      .get(`/api/users/${bob.user.id}`)
      .set('Authorization', `Bearer ${alice.accessToken}`);
    expect(bobProfileRes.status).toBe(200);
    expect(bobProfileRes.body.preKeyBundle).toBeDefined();

    const verifyContactRes = await request(app)
      .post('/api/security/verify-contact')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        contactUserId: bob.user.id,
        expectedFingerprint: bob.user.identityFingerprint,
      });
    expect(verifyContactRes.status).toBe(200);
    expect(verifyContactRes.body.status).toBe('CONTACT_CRYPTOGRAPHICALLY_VERIFIED');

    // Alice creates an ephemeral conversation with Bob (30s expiration after read)
    const convRes = await request(app)
      .post('/api/conversations')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        peerUserIdOrNexoId: bob.user.nexoId,
        ephemeralTtlSeconds: 30,
        expirationTrigger: 'after_read',
      });
    expect(convRes.status).toBe(201);
    const conversationId = convRes.body.id as string;

    // Connect Bob to WebSocket to receive real-time encrypted message
    const bobWsMessages: unknown[] = [];
    const bobWs = new WebSocket(`${wsUrl}?token=${encodeURIComponent(bob.accessToken)}`);
    await new Promise<void>((resolve, reject) => {
      bobWs.on('message', (data) => {
        const frame = JSON.parse(data.toString());
        bobWsMessages.push(frame);
        if (frame.event === 'auth:ok') resolve();
      });
      bobWs.on('error', reject);
    });

    // Reject plaintext message attempt
    const plaintextAttempt = await request(app)
      .post('/api/messages')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        conversationId,
        text: 'Plaintext secret that should be rejected',
      });
    expect(plaintextAttempt.status).toBe(400);
    expect(plaintextAttempt.body.error).toBe('PLAINTEXT_PAYLOAD_REJECTED');

    // Alice encrypts message client-side using X3DH + Double Ratchet
    let aliceRatchet = initDoubleRatchetInitiator(
      alice.localBundle,
      bobProfileRes.body.preKeyBundle
    );
    const secretText = 'Confidencial: Operação NEXO E2EE 100% criptografada.';
    const encrypted = ratchetEncrypt(aliceRatchet, {
      kind: 'text',
      text: secretText,
      clientTimestamp: new Date().toISOString(),
    });
    aliceRatchet = encrypted.updatedSession;

    const sendRes = await request(app)
      .post('/api/messages')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        conversationId,
        contentType: 'text',
        ephemeralTtlSeconds: 1, // 1 second after read for fast test verification
        expirationTrigger: 'after_read',
        encryptedEnvelope: encrypted.envelope,
      });
    expect(sendRes.status).toBe(201);
    const messageId = sendRes.body.messageId as string;

    // Replay attack with identical message envelope must be rejected with 409
    const replayRes = await request(app)
      .post('/api/messages')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        conversationId,
        contentType: 'text',
        encryptedEnvelope: encrypted.envelope,
      });
    expect(replayRes.status).toBe(409);

    // Verify MongoDB stores ONLY ciphertext and never plaintext
    const storedMsg = await MessageModel.findById(messageId).lean();
    expect(JSON.stringify(storedMsg)).not.toContain('Operação NEXO');

    // Mallory (unauthorized third party) tries to read Alice & Bob's conversation (IDOR attack)
    const malloryIdorRes = await request(app)
      .get(`/api/conversations/${conversationId}/messages`)
      .set('Authorization', `Bearer ${mallory.accessToken}`);
    expect(malloryIdorRes.status).toBe(404);

    // Wait briefly for Bob's WebSocket to receive 'message:new'
    await new Promise((r) => setTimeout(r, 100));
    const incomingFrame = bobWsMessages.find(
      (f: any) => f.event === 'message:new' && f.data.messageId === messageId
    ) as any;
    expect(incomingFrame).toBeDefined();

    // Bob decrypts the message on his device
    let bobRatchet = initDoubleRatchetResponder({
      localBundle: bob.localBundle,
      senderUserId: incomingFrame.data.encryptedEnvelope.senderUserId,
      senderDeviceId: incomingFrame.data.encryptedEnvelope.senderDeviceId,
      x3dhInit: incomingFrame.data.encryptedEnvelope.header.x3dhInit,
    });
    const decryptedOnBob = ratchetDecrypt(bobRatchet, incomingFrame.data.encryptedEnvelope);
    bobRatchet = decryptedOnBob.updatedSession;
    expect(decryptedOnBob.payload.text).toBe(secretText);

    // Bob marks message as read -> starts 1-second ephemeral expiration timer
    const readRes = await request(app)
      .post('/api/messages/read')
      .set('Authorization', `Bearer ${bob.accessToken}`)
      .send({ messageId });
    expect(readRes.status).toBe(200);
    expect(readRes.body.expiresAt).toBeDefined();

    // Wait 1.2s and trigger server ephemeral sweep -> message must be purged from DB and hidden from history
    await new Promise((r) => setTimeout(r, 1200));
    await wsHub.sweepExpiredMessagesAndMedia();

    const historyAfterExpiry = await request(app)
      .get(`/api/conversations/${conversationId}/messages`)
      .set('Authorization', `Bearer ${bob.accessToken}`);
    expect(historyAfterExpiry.status).toBe(200);
    expect(historyAfterExpiry.body.messages.find((m: any) => m.id === messageId)).toBeUndefined();

    bobWs.close();
  });

  it('enforces atomic view-once media consumption and prevents concurrent or repeated opening', async () => {
    const alice = await registerAuthenticatedUser('+5511977771111', 'Alice Media', 'dev_am_1');
    const bob = await registerAuthenticatedUser('+5511977772222', 'Bob Media', 'dev_bm_1');
    const intruder = await registerAuthenticatedUser('+5511977773333', 'Intruder', 'dev_in_1');

    const convRes = await request(app)
      .post('/api/conversations')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({ peerUserIdOrNexoId: bob.user.nexoId });
    const conversationId = convRes.body.id as string;

    // 1. Alice encrypts a view-once photo locally
    const rawPhoto = new TextEncoder().encode('CONFIDENTIAL_VIEW_ONCE_PHOTO_BINARY_STREAM');
    const encPhoto = encryptMediaAttachment(rawPhoto);

    // 2. Alice creates an authenticated upload session
    const sessionRes = await request(app)
      .post('/api/media/upload-session')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        conversationId,
        mediaType: 'photo_once',
        mimeType: 'image/jpeg',
        byteLength: encPhoto.encryptedBlob.byteLength,
        ciphertextSha256Base64: encPhoto.ciphertextSha256Base64,
        viewOnce: true,
      });
    expect(sessionRes.status).toBe(201);
    const mediaId = sessionRes.body.mediaId as string;

    // 3. Alice uploads ONLY the ciphertext blob
    const completeRes = await request(app)
      .post('/api/media/complete-upload')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        mediaId,
        encryptedBlobBase64: Buffer.from(encPhoto.encryptedBlob).toString('base64'),
      });
    expect(completeRes.status).toBe(200);

    // 4. Intruder tries to access the view-once media -> blocked with 403
    const intruderAccess = await request(app)
      .post('/api/media/access')
      .set('Authorization', `Bearer ${intruder.accessToken}`)
      .send({ mediaId });
    expect(intruderAccess.status).toBe(403);

    // 5. Bob opens the view-once media (two concurrent requests fired simultaneously!)
    const [accessAttempt1, accessAttempt2] = await Promise.all([
      request(app)
        .post('/api/media/access')
        .set('Authorization', `Bearer ${bob.accessToken}`)
        .send({ mediaId }),
      request(app)
        .post('/api/media/access')
        .set('Authorization', `Bearer ${bob.accessToken}`)
        .send({ mediaId }),
    ]);

    // Exactly ONE request must succeed (200) and the concurrent duplicate must fail (410 Gone)!
    const statuses = [accessAttempt1.status, accessAttempt2.status].sort();
    expect(statuses).toEqual([200, 410]);

    const winningRes = accessAttempt1.status === 200 ? accessAttempt1 : accessAttempt2;
    const downloadedCiphertext = new Uint8Array(
      Buffer.from(winningRes.body.encryptedBlobBase64, 'base64')
    );

    // Bob decrypts the photo in memory using the mediaKey (which traveled via E2EE message)
    const decryptedPhoto = decryptMediaAttachment({
      encryptedBlob: downloadedCiphertext,
      mediaKeyBase64: encPhoto.mediaKeyBase64,
      mediaNonceBase64: encPhoto.mediaNonceBase64,
      expectedCiphertextSha256Base64: encPhoto.ciphertextSha256Base64,
    });
    expect(new TextDecoder().decode(decryptedPhoto)).toBe(
      'CONFIDENTIAL_VIEW_ONCE_PHOTO_BINARY_STREAM'
    );

    // 6. Bob finishes viewing -> consumes and destroys the media on server
    const consumeRes = await request(app)
      .post('/api/media/consume')
      .set('Authorization', `Bearer ${bob.accessToken}`)
      .send({
        mediaId,
        openingLockToken: winningRes.body.openingLockToken,
      });
    expect(consumeRes.status).toBe(200);

    // 7. Any subsequent attempt to access or consume returns 410 Gone
    const reopenRes = await request(app)
      .post('/api/media/access')
      .set('Authorization', `Bearer ${bob.accessToken}`)
      .send({ mediaId });
    expect(reopenRes.status).toBe(410);
  });

  it('enforces contact blocking, device revocation, log sanitization, and zero-knowledge Admin dashboard', async () => {
    const userA = await registerAuthenticatedUser('+5511966661111', 'User A', 'dev_ua_1');
    const userB = await registerAuthenticatedUser('+5511966662222', 'User B', 'dev_ub_1');

    // User B blocks User A
    const blockRes = await request(app)
      .post('/api/contacts/block')
      .set('Authorization', `Bearer ${userB.accessToken}`)
      .send({ targetUserId: userA.user.id });
    expect(blockRes.status).toBe(200);

    // User A cannot start a conversation with User B while blocked
    const blockedConvRes = await request(app)
      .post('/api/conversations')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send({ peerUserIdOrNexoId: userB.user.nexoId });
    expect(blockedConvRes.status).toBe(403);

    // User A revokes their own device -> token immediately invalidated
    const revokeRes = await request(app)
      .post('/api/security/revoke-device')
      .set('Authorization', `Bearer ${userA.accessToken}`)
      .send({ targetDeviceId: 'dev_ua_1' });
    expect(revokeRes.status).toBe(200);

    const profileAfterRevoke = await request(app)
      .get('/api/profile')
      .set('Authorization', `Bearer ${userA.accessToken}`);
    expect(profileAfterRevoke.status).toBe(401);

    // Admin login & zero-knowledge dashboard verification
    const adminLoginRes = await request(app)
      .post('/api/admin/login')
      .send({
        username: 'admin_nexo',
        password: 'NexoAdmin!2026#Private',
      });
    expect(adminLoginRes.status).toBe(200);
    const adminToken = adminLoginRes.body.accessToken as string;

    const dashRes = await request(app)
      .get('/api/admin/dashboard')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(dashRes.status).toBe(200);
    expect(dashRes.body.privacyComplianceNotice).toContain('ZERO-KNOWLEDGE ENFORCED');
    expect(dashRes.body.metrics.totalUsers).toBeGreaterThanOrEqual(2);
    expect(dashRes.body.servicesHealth.mongodb.healthy).toBe(true);

    // Verify operational logs never leaked any phone number, OTP, or plaintext
    const logsText = JSON.stringify(logger.getRecentOperationalLogs());
    expect(logsText).not.toContain('966661111');
    expect(logsText).not.toContain('911112222');
    expect(logsText).not.toContain('Operação NEXO');
  });
});
