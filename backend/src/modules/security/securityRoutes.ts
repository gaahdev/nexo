/**
 * NEXO Security, Device Management, Contact Verification, Reports & Admin Panel Routes
 *
 * Endpoints (Section 20, 24):
 * - GET /api/security/devices
 * - POST /api/security/revoke-device
 * - GET /api/security/identity
 * - POST /api/security/rotate-prekey
 * - POST /api/security/verify-contact
 * - POST /api/reports
 * - POST /api/admin/login
 * - GET /api/admin/dashboard
 * - GET /api/admin/reports
 * - PUT /api/admin/reports/:id
 * - POST /api/admin/users/:id/status
 * - PUT /api/admin/settings/sms-provider
 *
 * Admin Privacy Guarantee (Section 24):
 * - The Admin Panel has ZERO endpoints or database queries that expose conversations, message ciphertexts,
 *   contacts, or private user media.
 * - Reports are strictly opt-in and only contain metadata explicitly submitted by the reporting user.
 */

import { Router } from 'express';
import mongoose from 'mongoose';
import { z } from 'zod';
import { computeIdentityFingerprint, computeSafetyNumber, verifyRemotePreKeyBundle } from '@nexo/shared';
import {
  AdminModel,
  ContactModel,
  DeviceModel,
  IdentityModel,
  MediaModel,
  MessageModel,
  ReportModel,
  SecurityEventModel,
  SessionModel,
  UserModel,
} from '../../database/models';
import { requireAdminAuth, requireAuth, signAdminAccessToken } from '../../middleware/auth';
import { verifySecretScrypt } from '../../utils/security';
import { wsHub } from '../websocket/wsHub';
import { storageAdapter } from '../media/storageAdapter';
import { smsService } from '../auth/smsService';
import { logger } from '../../utils/logger';

export const securityRouter = Router();
export const reportsRouter = Router();
export const adminRouter = Router();

// ----------------------------------------------------------------------------
// /api/security
// ----------------------------------------------------------------------------
securityRouter.get('/devices', requireAuth, async (req, res, next) => {
  try {
    const userId = req.auth!.userId;
    const [devices, sessions] = await Promise.all([
      DeviceModel.find({ userId }).sort({ lastActiveAt: -1 }).lean(),
      SessionModel.find({ userId, state: 'active', expiresAt: { $gt: new Date() } }).lean(),
    ]);

    res.status(200).json({
      currentDeviceId: req.auth!.deviceId,
      devices: devices.map((d) => ({
        deviceId: d.deviceId,
        deviceLabel: d.deviceLabel,
        platform: d.platform,
        publicIdentityFingerprint: d.publicIdentityFingerprint,
        state: d.state,
        isCurrentDevice: d.deviceId === req.auth!.deviceId,
        lastActiveAt: d.lastActiveAt,
        revokedAt: d.revokedAt,
      })),
      activeSessions: sessions.map((s) => ({
        sessionId: String(s._id),
        deviceId: s.deviceId,
        isCurrentSession: String(s._id) === req.auth!.sessionId,
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
      })),
    });
  } catch (err) {
    next(err);
  }
});

securityRouter.post('/revoke-device', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      targetDeviceId: z.string().min(4),
      reason: z.string().max(120).optional(),
    });
    const { targetDeviceId, reason } = schema.parse(req.body);
    const userId = req.auth!.userId;

    const device = await DeviceModel.findOneAndUpdate(
      { userId, deviceId: targetDeviceId },
      {
        $set: {
          state: 'revoked',
          revokedAt: new Date(),
          revocationReason: reason || 'Revogado manualmente pelo titular da conta',
        },
      },
      { new: true }
    );

    if (!device) {
      res.status(404).json({ error: 'DEVICE_NOT_FOUND' });
      return;
    }

    await Promise.all([
      SessionModel.updateMany(
        { userId, deviceId: targetDeviceId, state: 'active' },
        { $set: { state: 'revoked', revokedAt: new Date() } }
      ),
      IdentityModel.deleteOne({ userId, deviceId: targetDeviceId }),
      SecurityEventModel.create({
        userId,
        deviceId: targetDeviceId,
        eventType: 'DEVICE_REVOKED',
        severity: 'warning',
      }),
    ]);

    wsHub.disconnectDevice(userId, targetDeviceId);

    res.status(200).json({
      status: 'DEVICE_REVOKED',
      deviceId: targetDeviceId,
    });
  } catch (err) {
    next(err);
  }
});

securityRouter.get('/identity', requireAuth, async (req, res, next) => {
  try {
    const identity = await IdentityModel.findOne({
      userId: req.auth!.userId,
      deviceId: req.auth!.deviceId,
    }).lean();

    if (!identity) {
      res.status(404).json({ error: 'IDENTITY_NOT_FOUND' });
      return;
    }

    res.status(200).json({
      userId: req.auth!.userId,
      nexoId: req.auth!.nexoId,
      deviceId: identity.deviceId,
      registrationId: identity.registrationId,
      identitySigningPublicKey: identity.identitySigningPublicKey,
      identityDhPublicKey: identity.identityDhPublicKey,
      identityFingerprint: identity.identityFingerprint,
      signedPreKeyId: identity.signedPreKey.keyId,
      signedPreKeyUpdatedAt: identity.signedPreKey.updatedAt,
      remainingOneTimePreKeysCount: identity.oneTimePreKeys.length,
      keyVersion: identity.keyVersion,
      protocolSpec: {
        keyAgreement: 'X3DH (Extended Triple Diffie-Hellman over Curve25519)',
        sessionRatchet: 'Signal Double Ratchet (HKDF-SHA256 + HMAC-SHA256)',
        messageCipher: 'XChaCha20-Poly1305 AEAD (256-bit key, 192-bit nonce)',
        identitySignature: 'Ed25519 (RFC 8032)',
        safetyNumberDerivation: 'Iterated SHA-512 (1024 rounds, 60-digit Safety Number)',
      },
    });
  } catch (err) {
    next(err);
  }
});

securityRouter.post('/rotate-prekey', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      signedPreKey: z.object({
        keyId: z.number().int().min(1),
        publicKey: z.string().min(32).max(128),
        signature: z.string().min(64).max(256),
      }),
      replenishOneTimePreKeys: z
        .array(
          z.object({
            keyId: z.number().int().min(1),
            publicKey: z.string().min(32).max(128),
          })
        )
        .max(100)
        .optional(),
    });
    const parsed = schema.parse(req.body);

    const identity = await IdentityModel.findOne({
      userId: req.auth!.userId,
      deviceId: req.auth!.deviceId,
    });
    if (!identity) {
      res.status(404).json({ error: 'IDENTITY_NOT_FOUND' });
      return;
    }

    const validSig = verifyRemotePreKeyBundle({
      userId: req.auth!.userId,
      nexoId: req.auth!.nexoId,
      deviceId: identity.deviceId,
      registrationId: identity.registrationId,
      identitySigningPublicKey: identity.identitySigningPublicKey,
      identityDhPublicKey: identity.identityDhPublicKey,
      signedPreKey: parsed.signedPreKey,
      identityFingerprint: computeIdentityFingerprint(
        identity.identitySigningPublicKey,
        identity.identityDhPublicKey
      ),
      updatedAt: new Date().toISOString(),
    });

    if (!validSig) {
      res.status(400).json({ error: 'INVALID_SIGNED_PREKEY_SIGNATURE' });
      return;
    }

    identity.signedPreKey = {
      ...parsed.signedPreKey,
      updatedAt: new Date(),
    };
    if (parsed.replenishOneTimePreKeys && parsed.replenishOneTimePreKeys.length > 0) {
      const existingIds = new Set(identity.oneTimePreKeys.map((k) => k.keyId));
      for (const otpk of parsed.replenishOneTimePreKeys) {
        if (!existingIds.has(otpk.keyId)) {
          identity.oneTimePreKeys.push(otpk);
        }
      }
    }
    await identity.save();

    res.status(200).json({
      status: 'SIGNED_PREKEY_ROTATED',
      signedPreKeyId: identity.signedPreKey.keyId,
      remainingOneTimePreKeysCount: identity.oneTimePreKeys.length,
    });
  } catch (err) {
    next(err);
  }
});

securityRouter.post('/verify-contact', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      contactUserId: z.string().min(8),
      expectedFingerprint: z.string().min(32).optional(),
      expectedSafetyNumber: z.string().min(30).optional(),
    });
    const parsed = schema.parse(req.body);
    const userId = req.auth!.userId;

    const [myIdentity, peerIdentity] = await Promise.all([
      IdentityModel.findOne({ userId, deviceId: req.auth!.deviceId }).lean(),
      IdentityModel.findOne({ userId: parsed.contactUserId }).sort({ updatedAt: -1 }).lean(),
    ]);

    if (!myIdentity || !peerIdentity) {
      res.status(404).json({ error: 'IDENTITY_NOT_FOUND' });
      return;
    }

    const safety = computeSafetyNumber(
      userId,
      myIdentity.identityDhPublicKey,
      parsed.contactUserId,
      peerIdentity.identityDhPublicKey
    );

    if (
      parsed.expectedFingerprint &&
      parsed.expectedFingerprint.toUpperCase() !== peerIdentity.identityFingerprint.toUpperCase()
    ) {
      res.status(409).json({
        error: 'IDENTITY_FINGERPRINT_MISMATCH',
        message: 'Alerta de Segurança: A impressão digital criptográfica do contato mudou!',
        actualFingerprint: peerIdentity.identityFingerprint,
        safetyNumber: safety.numericCode,
      });
      return;
    }

    if (
      parsed.expectedSafetyNumber &&
      parsed.expectedSafetyNumber.replace(/\s+/g, '') !== safety.numericCode.replace(/\s+/g, '')
    ) {
      res.status(409).json({
        error: 'SAFETY_NUMBER_MISMATCH',
        message: 'Alerta de Segurança: O código de segurança de 60 dígitos não coincide!',
        safetyNumber: safety.numericCode,
      });
      return;
    }

    await ContactModel.findOneAndUpdate(
      { ownerUserId: userId, contactUserId: parsed.contactUserId },
      {
        $set: {
          state: 'active',
          verifiedFingerprint: peerIdentity.identityFingerprint,
          verifiedAt: new Date(),
        },
      },
      { upsert: true }
    );

    await SecurityEventModel.create({
      userId,
      deviceId: req.auth!.deviceId,
      eventType: 'CONTACT_VERIFIED',
      severity: 'info',
    });

    res.status(200).json({
      status: 'CONTACT_CRYPTOGRAPHICALLY_VERIFIED',
      contactUserId: parsed.contactUserId,
      verifiedFingerprint: peerIdentity.identityFingerprint,
      safetyNumber: safety.numericCode,
      qrPayload: safety.qrPayload,
      verifiedAt: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------------------
// /api/reports (Consent-based abuse reporting without breaking E2EE)
// ----------------------------------------------------------------------------
reportsRouter.post('/', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      reportedUserId: z.string().min(8),
      conversationId: z.string().optional(),
      reasonCategory: z.enum(['spam', 'harassment', 'impersonation', 'illegal_content', 'other']),
      explicitConsentToShareMetadata: z.literal(true),
      userConsentedEvidenceSummary: z.string().max(500).optional(),
    });
    const parsed = schema.parse(req.body);

    if (parsed.reportedUserId === req.auth!.userId) {
      res.status(400).json({ error: 'CANNOT_REPORT_SELF' });
      return;
    }

    const report = await ReportModel.create({
      reporterUserId: req.auth!.userId,
      reportedUserId: parsed.reportedUserId,
      ...(parsed.conversationId && mongoose.Types.ObjectId.isValid(parsed.conversationId)
        ? { conversationId: new mongoose.Types.ObjectId(parsed.conversationId) }
        : {}),
      reasonCategory: parsed.reasonCategory,
      userConsentedEvidenceSummary: parsed.userConsentedEvidenceSummary,
      state: 'open',
    });

    res.status(201).json({
      status: 'REPORT_SUBMITTED',
      reportId: String(report._id),
      createdAt: report.createdAt,
    });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------------------
// /api/admin (Separate Admin Panel API - Zero Access to Private Messages)
// ----------------------------------------------------------------------------
adminRouter.post('/login', async (req, res, next) => {
  try {
    const schema = z.object({
      username: z.string().min(3).max(64),
      password: z.string().min(8).max(128),
    });
    const { username, password } = schema.parse(req.body);

    const admin = await AdminModel.findOne({ username, active: true });
    if (!admin || !verifySecretScrypt(password, admin.passwordHash)) {
      res.status(401).json({
        error: 'INVALID_ADMIN_CREDENTIALS',
        message: 'Credenciais administrativas inválidas.',
      });
      return;
    }

    admin.lastLoginAt = new Date();
    await admin.save();

    const token = signAdminAccessToken({
      adminId: String(admin._id),
      username: admin.username,
      role: admin.role,
    });

    res.status(200).json({
      accessToken: token,
      admin: {
        id: String(admin._id),
        username: admin.username,
        role: admin.role,
      },
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/dashboard', requireAdminAuth, async (_req, res, next) => {
  try {
    const [
      totalUsers,
      activeUsers,
      suspendedUsers,
      activeDevices,
      encryptedMessagesQueuedCount,
      encryptedMediaBlobsCount,
      openReportsCount,
      recentSecurityEvents,
      storageHealth,
    ] = await Promise.all([
      UserModel.countDocuments(),
      UserModel.countDocuments({ accountStatus: 'active' }),
      UserModel.countDocuments({ accountStatus: 'suspended' }),
      DeviceModel.countDocuments({ state: 'active' }),
      MessageModel.countDocuments(),
      MediaModel.countDocuments({ consumptionState: { $in: ['ready', 'opening'] } }),
      ReportModel.countDocuments({ state: { $in: ['open', 'investigating'] } }),
      SecurityEventModel.find()
        .sort({ createdAt: -1 })
        .limit(20)
        .select('eventType severity createdAt')
        .lean(),
      storageAdapter.checkHealth(),
    ]);

    const wsStats = wsHub.getStats();
    const mongoReady = mongoose.connection.readyState === 1;

    res.status(200).json({
      privacyComplianceNotice:
        'ZERO-KNOWLEDGE ENFORCED: Administradores não possuem acesso a chaves privadas, conteúdo de mensagens, mídias ou lista de contatos dos usuários.',
      metrics: {
        totalUsers,
        activeUsers,
        suspendedUsers,
        activeDevices,
        onlineWebSocketUsers: wsStats.onlineUsers,
        activeWebSocketConnections: wsStats.activeConnections,
        encryptedMessagesInTransitOrTTL: encryptedMessagesQueuedCount,
        encryptedMediaBlobsInTTL: encryptedMediaBlobsCount,
        openReportsCount,
      },
      servicesHealth: {
        api: { healthy: true, uptimeSeconds: Math.floor(process.uptime()) },
        mongodb: { healthy: mongoReady, state: mongoReady ? 'connected' : 'disconnected' },
        websocket: { healthy: wsStats.healthy, activeConnections: wsStats.activeConnections },
        storage: storageHealth,
        smsProvider: smsService.getProviderStatus(),
      },
      recentSecurityEvents,
      recentSanitizedLogs: logger.getRecentOperationalLogs().slice(-25),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/reports', requireAdminAuth, async (_req, res, next) => {
  try {
    const reports = await ReportModel.find()
      .sort({ createdAt: -1 })
      .limit(100)
      .populate('reporterUserId', 'nexoId accountStatus')
      .populate('reportedUserId', 'nexoId accountStatus createdAt')
      .lean();

    res.status(200).json({
      reports: reports.map((r) => ({
        id: String(r._id),
        reporter: r.reporterUserId,
        reported: r.reportedUserId,
        reasonCategory: r.reasonCategory,
        userConsentedEvidenceSummary: r.userConsentedEvidenceSummary,
        state: r.state,
        adminNotes: r.adminNotes,
        createdAt: r.createdAt,
      })),
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.put('/reports/:id', requireAdminAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      state: z.enum(['open', 'investigating', 'resolved_action_taken', 'dismissed']),
      adminNotes: z.string().max(500).optional(),
      suspendReportedAccount: z.boolean().optional(),
    });
    const parsed = schema.parse(req.body);

    const report = await ReportModel.findByIdAndUpdate(
      req.params.id,
      {
        $set: {
          state: parsed.state,
          ...(parsed.adminNotes !== undefined ? { adminNotes: parsed.adminNotes } : {}),
        },
      },
      { new: true }
    );

    if (!report) {
      res.status(404).json({ error: 'REPORT_NOT_FOUND' });
      return;
    }

    if (parsed.suspendReportedAccount) {
      await UserModel.updateOne(
        { _id: report.reportedUserId },
        { $set: { accountStatus: 'suspended' } }
      );
      await SessionModel.updateMany(
        { userId: report.reportedUserId },
        { $set: { state: 'revoked', revokedAt: new Date() } }
      );
      await SecurityEventModel.create({
        userId: report.reportedUserId,
        eventType: 'ACCOUNT_SUSPENDED',
        severity: 'critical',
      });
    }

    res.status(200).json({ report });
  } catch (err) {
    next(err);
  }
});

adminRouter.post('/users/:id/status', requireAdminAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      accountStatus: z.enum(['active', 'suspended']),
    });
    const { accountStatus } = schema.parse(req.body);

    const user = await UserModel.findByIdAndUpdate(
      req.params.id,
      { $set: { accountStatus } },
      { new: true }
    ).select('nexoId accountStatus updatedAt');

    if (!user) {
      res.status(404).json({ error: 'USER_NOT_FOUND' });
      return;
    }

    if (accountStatus === 'suspended') {
      await SessionModel.updateMany(
        { userId: user._id },
        { $set: { state: 'revoked', revokedAt: new Date() } }
      );
    }

    res.status(200).json({
      userId: String(user._id),
      nexoId: user.nexoId,
      accountStatus: user.accountStatus,
    });
  } catch (err) {
    next(err);
  }
});

adminRouter.put('/settings/sms-provider', requireAdminAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      provider: z.enum(['console', 'twilio', 'webhook']),
    });
    const { provider } = schema.parse(req.body);
    smsService.setProvider(provider);
    res.status(200).json({ smsProvider: smsService.getProviderStatus() });
  } catch (err) {
    next(err);
  }
});
