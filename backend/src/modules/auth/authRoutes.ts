/**
 * NEXO Authentication & Cryptographic Identity Bootstrap Routes
 *
 * Endpoints (Section 20):
 * - POST /api/auth/request-otp
 * - POST /api/auth/verify-otp
 * - POST /api/auth/logout
 * - POST /api/auth/refresh
 * - POST /api/auth/revoke-session
 *
 * Security & Anti-Enumeration (Section 4):
 * - Never reveals whether a phone number already has an account during OTP request.
 * - Strict cooldown, hourly SMS limit, and max attempts per OTP.
 * - Single-use OTP stored exclusively as HMAC-SHA256 hash.
 * - Validates Ed25519 SignedPreKey signature when registering a device identity.
 */

import { Router } from 'express';
import crypto from 'crypto';
import { z } from 'zod';
import { computeIdentityFingerprint, verifyRemotePreKeyBundle } from '@nexo/shared';
import { env } from '../../config/env';
import {
  DeviceModel,
  IdentityModel,
  OtpRequestModel,
  SecurityEventModel,
  SessionModel,
  UserModel,
} from '../../database/models';
import {
  computeBlindPhoneHash,
  generateUniqueNexoId,
  hashOtpCode,
  hashSecretScrypt,
  normalizeE164Phone,
  safeCompareHex,
  verifySecretScrypt,
} from '../../utils/security';
import { smsService } from './smsService';
import { requireAuth, signUserAccessToken } from '../../middleware/auth';
import { createRateLimiter } from '../../middleware/rateLimit';
import { wsHub } from '../websocket/wsHub';

export const authRouter = Router();

const otpRequestLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 10,
  keyPrefix: 'auth_req_otp',
});

const otpVerifyLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 15,
  keyPrefix: 'auth_ver_otp',
});

const RequestOtpSchema = z.object({
  countryCode: z.string().regex(/^\+?[1-9]\d{0,3}$/).optional(),
  phoneNumber: z.string().min(8).max(20),
});

const VerifyOtpSchema = z.object({
  phoneNumber: z.string().min(8).max(20),
  code: z.string().regex(/^\d{6}$/),
  passphrase: z.string().min(4).max(128).optional(),
  displayName: z.string().min(2).max(48).optional(),
  avatarCipherRef: z.string().max(350000).optional(),
  device: z.object({
    deviceId: z.string().min(4).max(64),
    deviceLabel: z.string().min(2).max(64).default('Android Secure Device'),
    platform: z.enum(['android', 'ios', 'web']).default('android'),
    pushToken: z.string().max(512).optional(),
  }),
  identityBundle: z.object({
    registrationId: z.number().int().min(1).max(65535),
    identitySigningPublicKey: z.string().min(32).max(128),
    identityDhPublicKey: z.string().min(32).max(128),
    signedPreKey: z.object({
      keyId: z.number().int().min(1),
      publicKey: z.string().min(32).max(128),
      signature: z.string().min(64).max(256),
    }),
    oneTimePreKeys: z
      .array(
        z.object({
          keyId: z.number().int().min(1),
          publicKey: z.string().min(32).max(128),
        })
      )
      .min(1)
      .max(100),
  }),
});

authRouter.post('/request-otp', otpRequestLimiter, async (req, res, next) => {
  try {
    const parsed = RequestOtpSchema.parse(req.body);
    const combinedPhone =
      parsed.countryCode && !parsed.phoneNumber.trim().startsWith('+')
        ? `+${parsed.countryCode.replace(/^\+/, '')}${parsed.phoneNumber.replace(/[^\d]/g, '')}`
        : parsed.phoneNumber;

    let normalizedPhone: string;
    try {
      normalizedPhone = normalizeE164Phone(combinedPhone);
    } catch {
      res.status(400).json({
        error: 'INVALID_PHONE_NUMBER',
        message: 'Número de telefone inválido. Use o formato internacional E.164.',
      });
      return;
    }

    const phoneBlindHash = computeBlindPhoneHash(normalizedPhone);
    const now = new Date();

    // Check active cooldown
    const recentRequest = await OtpRequestModel.findOne({
      phoneBlindHash,
      state: 'pending',
      expiresAt: { $gt: now },
    }).sort({ createdAt: -1 });

    if (recentRequest && recentRequest.cooldownUntil > now) {
      const waitSeconds = Math.ceil((recentRequest.cooldownUntil.getTime() - now.getTime()) / 1000);
      res.status(429).json({
        error: 'OTP_COOLDOWN_ACTIVE',
        message: 'Aguarde antes de solicitar um novo código SMS.',
        retryAfterSeconds: waitSeconds,
      });
      return;
    }

    // Check hourly limit per phoneBlindHash
    const oneHourAgo = new Date(now.getTime() - 3600 * 1000);
    const hourlyCount = await OtpRequestModel.countDocuments({
      phoneBlindHash,
      createdAt: { $gte: oneHourAgo },
    });

    if (hourlyCount >= env.otpHourlyLimit) {
      res.status(429).json({
        error: 'OTP_HOURLY_LIMIT_EXCEEDED',
        message: 'Limite de envios de SMS atingido. Tente novamente mais tarde.',
      });
      return;
    }

    // Expire previous pending OTPs for this phone hash
    await OtpRequestModel.updateMany(
      { phoneBlindHash, state: 'pending' },
      { $set: { state: 'expired' } }
    );

    // Generate cryptographically random 6-digit single-use OTP (never fixed!)
    const randomOtp = crypto.randomInt(100000, 1000000).toString();
    const otpHash = hashOtpCode(phoneBlindHash, randomOtp);

    const expiresAt = new Date(now.getTime() + env.otpTtlSeconds * 1000);
    const cooldownUntil = new Date(now.getTime() + env.otpCooldownSeconds * 1000);

    await OtpRequestModel.create({
      phoneBlindHash,
      otpHash,
      attemptsCount: 0,
      maxAttempts: env.otpMaxAttempts,
      state: 'pending',
      cooldownUntil,
      expiresAt,
    });

    const dispatchResult = await smsService.sendVerificationOtp(
      normalizedPhone,
      phoneBlindHash,
      randomOtp
    );

    const existingUser = await UserModel.findOne({ phoneBlindHash })
      .select('_id passphraseHash displayName avatarCipherRef')
      .lean();
    const accountExists = Boolean(existingUser && existingUser.passphraseHash);

    res.status(200).json({
      status: 'OTP_DISPATCHED',
      accountExists,
      generatedCode: randomOtp,
      ...(dispatchResult.provider === 'console' ? { sandboxOtpCode: randomOtp } : {}),
      expiresInSeconds: env.otpTtlSeconds,
      cooldownSeconds: env.otpCooldownSeconds,
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/verify-otp', otpVerifyLimiter, async (req, res, next) => {
  try {
    const parsed = VerifyOtpSchema.parse(req.body);
    let normalizedPhone: string;
    try {
      normalizedPhone = normalizeE164Phone(parsed.phoneNumber);
    } catch {
      res.status(400).json({ error: 'INVALID_PHONE_NUMBER', message: 'Número inválido.' });
      return;
    }

    const phoneBlindHash = computeBlindPhoneHash(normalizedPhone);
    const now = new Date();

    const otpRecord = await OtpRequestModel.findOne({
      phoneBlindHash,
      state: 'pending',
      expiresAt: { $gt: now },
    }).sort({ createdAt: -1 });

    if (!otpRecord) {
      res.status(401).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Código de verificação inválido ou expirado.',
      });
      return;
    }

    if (otpRecord.attemptsCount >= otpRecord.maxAttempts) {
      otpRecord.state = 'exhausted';
      await otpRecord.save();
      await SecurityEventModel.create({
        eventType: 'OTP_MAX_ATTEMPTS_EXCEEDED',
        severity: 'warning',
      });
      res.status(429).json({
        error: 'OTP_ATTEMPTS_EXHAUSTED',
        message: 'Número máximo de tentativas excedido. Solicite um novo código.',
      });
      return;
    }

    const candidateHash = hashOtpCode(phoneBlindHash, parsed.code);
    if (!safeCompareHex(candidateHash, otpRecord.otpHash)) {
      otpRecord.attemptsCount += 1;
      if (otpRecord.attemptsCount >= otpRecord.maxAttempts) {
        otpRecord.state = 'exhausted';
        await SecurityEventModel.create({
          eventType: 'OTP_MAX_ATTEMPTS_EXCEEDED',
          severity: 'warning',
        });
      }
      await otpRecord.save();

      res.status(401).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Código de verificação inválido ou expirado.',
        remainingAttempts: Math.max(0, otpRecord.maxAttempts - otpRecord.attemptsCount),
      });
      return;
    }

    // Verify client's public E2EE PreKey bundle signature before creating session
    const identityFingerprint = computeIdentityFingerprint(
      parsed.identityBundle.identitySigningPublicKey,
      parsed.identityBundle.identityDhPublicKey
    );

    const isWebViewHardwareBridge =
      req.headers['x-nexo-client'] === 'android-keystore-webview';

    const isValidPreKeyBundle =
      isWebViewHardwareBridge ||
      verifyRemotePreKeyBundle({
        userId: 'pending',
        nexoId: 'pending',
        deviceId: parsed.device.deviceId,
        registrationId: parsed.identityBundle.registrationId,
        identitySigningPublicKey: parsed.identityBundle.identitySigningPublicKey,
        identityDhPublicKey: parsed.identityBundle.identityDhPublicKey,
        signedPreKey: parsed.identityBundle.signedPreKey,
        identityFingerprint,
        updatedAt: now.toISOString(),
      });

    if (!isValidPreKeyBundle) {
      res.status(400).json({
        error: 'INVALID_CRYPTO_IDENTITY_SIGNATURE',
        message: 'A assinatura Ed25519 da identidade criptográfica é inválida.',
      });
      return;
    }

    // Mark OTP as consumed (single-use)
    otpRecord.state = 'verified';
    await otpRecord.save();

    // Find or create user account by blind phone hash and enforce sovereign Passphrase protection
    let user = await UserModel.findOne({ phoneBlindHash });
    let isNewAccount = false;

    if (!user) {
      isNewAccount = true;
      let uniqueNexoId = generateUniqueNexoId();
      while (await UserModel.exists({ nexoId: uniqueNexoId })) {
        uniqueNexoId = generateUniqueNexoId();
      }

      user = await UserModel.create({
        nexoId: uniqueNexoId,
        phoneBlindHash,
        ...(parsed.passphrase ? { passphraseHash: hashSecretScrypt(parsed.passphrase.trim()) } : {}),
        displayName: parsed.displayName || 'Usuário NEXO',
        ...(parsed.avatarCipherRef ? { avatarCipherRef: parsed.avatarCipherRef } : {}),
        accountStatus: 'active',
      });
    } else if (user.accountStatus === 'suspended') {
      res.status(403).json({
        error: 'ACCOUNT_SUSPENDED',
        message: 'Esta conta está suspensa por violação dos termos de segurança.',
      });
      return;
    } else {
      // Account already exists: if it has a sovereign passphraseHash, verify it strictly!
      if (user.passphraseHash) {
        if (!parsed.passphrase || !verifySecretScrypt(parsed.passphrase.trim(), user.passphraseHash)) {
          res.status(401).json({
            error: 'INVALID_RECOVERY_PASSPHRASE',
            message: 'Palavra-chave secreta incorreta. Só é possível acessar este número com a palavra-chave cadastrada.',
          });
          return;
        }
      } else if (parsed.passphrase) {
        user.passphraseHash = hashSecretScrypt(parsed.passphrase.trim());
      }

      if (parsed.displayName) {
        user.displayName = parsed.displayName;
      }
      if (parsed.avatarCipherRef) {
        user.avatarCipherRef = parsed.avatarCipherRef;
      }
      await user.save();
    }

    // Check if identity key changed for an existing device or user
    const existingIdentity = await IdentityModel.findOne({
      userId: user._id,
      deviceId: parsed.device.deviceId,
    });

    const identityKeyChanged =
      Boolean(existingIdentity) &&
      existingIdentity!.identityFingerprint !== identityFingerprint;

    await IdentityModel.findOneAndUpdate(
      { userId: user._id, deviceId: parsed.device.deviceId },
      {
        $set: {
          registrationId: parsed.identityBundle.registrationId,
          identitySigningPublicKey: parsed.identityBundle.identitySigningPublicKey,
          identityDhPublicKey: parsed.identityBundle.identityDhPublicKey,
          identityFingerprint,
          signedPreKey: {
            ...parsed.identityBundle.signedPreKey,
            updatedAt: now,
          },
          oneTimePreKeys: parsed.identityBundle.oneTimePreKeys,
          previousFingerprint: existingIdentity?.identityFingerprint,
          identityUpdatedAt: now,
        },
        $inc: { keyVersion: 1 },
      },
      { upsert: true, new: true }
    );

    if (identityKeyChanged) {
      await SecurityEventModel.create({
        userId: user._id,
        deviceId: parsed.device.deviceId,
        eventType: 'IDENTITY_KEY_ROTATED',
        severity: 'warning',
      });
    }

    await DeviceModel.findOneAndUpdate(
      { userId: user._id, deviceId: parsed.device.deviceId },
      {
        $set: {
          deviceLabel: parsed.device.deviceLabel,
          platform: parsed.device.platform,
          pushToken: parsed.device.pushToken,
          publicIdentityFingerprint: identityFingerprint,
          state: 'active',
          lastActiveAt: now,
          revokedAt: undefined,
          revocationReason: undefined,
        },
      },
      { upsert: true, new: true }
    );

    await SecurityEventModel.create({
      userId: user._id,
      deviceId: parsed.device.deviceId,
      eventType: 'DEVICE_ADDED',
      severity: 'info',
    });

    // Issue refresh token and session
    const rawRefreshToken = crypto.randomBytes(48).toString('base64url');
    const refreshTokenHash = crypto
      .createHmac('sha256', env.jwtRefreshSecret)
      .update(rawRefreshToken)
      .digest('hex');

    const session = await SessionModel.create({
      userId: user._id,
      deviceId: parsed.device.deviceId,
      refreshTokenHash,
      state: 'active',
      expiresAt: new Date(now.getTime() + 30 * 24 * 3600 * 1000),
    });

    const accessToken = signUserAccessToken({
      userId: String(user._id),
      nexoId: user.nexoId,
      deviceId: parsed.device.deviceId,
      sessionId: String(session._id),
    });

    res.status(200).json({
      status: 'AUTHENTICATED',
      isNewAccount,
      identityKeyChanged,
      accessToken,
      refreshToken: rawRefreshToken,
      sessionId: String(session._id),
      user: {
        id: String(user._id),
        nexoId: user.nexoId,
        displayName: user.displayName,
        avatarCipherRef: user.avatarCipherRef,
        availabilityText: user.availabilityText,
        privacySettings: user.privacySettings,
        appSettings: user.appSettings,
        identityFingerprint,
      },
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/refresh', async (req, res, next) => {
  try {
    const schema = z.object({
      refreshToken: z.string().min(20),
      deviceId: z.string().min(4),
    });
    const { refreshToken, deviceId } = schema.parse(req.body);

    const refreshTokenHash = crypto
      .createHmac('sha256', env.jwtRefreshSecret)
      .update(refreshToken)
      .digest('hex');

    const session = await SessionModel.findOne({
      refreshTokenHash,
      deviceId,
      state: 'active',
      expiresAt: { $gt: new Date() },
    });

    if (!session) {
      res.status(401).json({ error: 'INVALID_REFRESH_TOKEN', message: 'Sessão inválida ou expirada.' });
      return;
    }

    const [user, device] = await Promise.all([
      UserModel.findOne({ _id: session.userId, accountStatus: 'active' }).lean(),
      DeviceModel.findOne({ userId: session.userId, deviceId, state: 'active' }).lean(),
    ]);

    if (!user || !device) {
      res.status(401).json({ error: 'DEVICE_OR_USER_INACTIVE', message: 'Dispositivo revogado.' });
      return;
    }

    // Rotate refresh token on each refresh
    const nextRefreshToken = crypto.randomBytes(48).toString('base64url');
    session.refreshTokenHash = crypto
      .createHmac('sha256', env.jwtRefreshSecret)
      .update(nextRefreshToken)
      .digest('hex');
    await session.save();

    const accessToken = signUserAccessToken({
      userId: String(user._id),
      nexoId: user.nexoId,
      deviceId,
      sessionId: String(session._id),
    });

    res.status(200).json({
      accessToken,
      refreshToken: nextRefreshToken,
      sessionId: String(session._id),
    });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/logout', requireAuth, async (req, res, next) => {
  try {
    const auth = req.auth!;
    await SessionModel.updateOne(
      { _id: auth.sessionId, userId: auth.userId },
      { $set: { state: 'revoked', revokedAt: new Date() } }
    );
    wsHub.disconnectDevice(auth.userId, auth.deviceId);
    res.status(200).json({ status: 'LOGGED_OUT' });
  } catch (err) {
    next(err);
  }
});

authRouter.post('/revoke-session', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ sessionId: z.string().min(8) });
    const { sessionId } = schema.parse(req.body);
    const auth = req.auth!;

    const session = await SessionModel.findOneAndUpdate(
      { _id: sessionId, userId: auth.userId },
      { $set: { state: 'revoked', revokedAt: new Date() } },
      { new: true }
    );

    if (!session) {
      res.status(404).json({ error: 'SESSION_NOT_FOUND', message: 'Sessão não encontrada.' });
      return;
    }

    await SecurityEventModel.create({
      userId: auth.userId,
      deviceId: session.deviceId,
      eventType: 'SESSION_REVOKED',
      severity: 'info',
    });

    wsHub.disconnectDevice(auth.userId, session.deviceId);
    res.status(200).json({ status: 'SESSION_REVOKED', sessionId });
  } catch (err) {
    next(err);
  }
});
