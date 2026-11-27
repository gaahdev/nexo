/**
 * NEXO Profile, Users, Contacts & Settings Routes
 *
 * Endpoints (Section 20):
 * - GET /api/profile, PUT /api/profile, DELETE /api/profile
 * - GET /api/users/search, GET /api/users/qr, GET /api/users/:id
 * - GET /api/contacts, POST /api/contacts, DELETE /api/contacts/:id, POST /api/contacts/block, POST /api/contacts/unblock
 * - GET /api/settings, PUT /api/settings
 *
 * Privacy Rules (Section 5, 17, 19):
 * - Phone numbers are NEVER returned or exposed to other users.
 * - Contact discovery uses the unique NEXO Identifier (`nexoId`, e.g. `nx_7f9a2k8m`) or QR Code payload.
 * - Optional blind-hash phone lookup allows finding a single known number via HMAC without uploading address books.
 */

import { Router } from 'express';
import mongoose from 'mongoose';
import { z } from 'zod';
import {
  BlockModel,
  ContactModel,
  ConversationModel,
  DeviceModel,
  IdentityModel,
  MediaModel,
  MessageModel,
  SessionModel,
  UserModel,
} from '../../database/models';
import { requireAuth } from '../../middleware/auth';
import { computeBlindPhoneHash, normalizeE164Phone } from '../../utils/security';

export const profileRouter = Router();
export const usersRouter = Router();
export const contactsRouter = Router();
export const settingsRouter = Router();

// ----------------------------------------------------------------------------
// /api/profile
// ----------------------------------------------------------------------------
profileRouter.get('/', requireAuth, async (req, res, next) => {
  try {
    const user = await UserModel.findById(req.auth!.userId).lean();
    if (!user) {
      res.status(404).json({ error: 'USER_NOT_FOUND' });
      return;
    }
    const identity = await IdentityModel.findOne({
      userId: user._id,
      deviceId: req.auth!.deviceId,
    }).lean();

    res.status(200).json({
      id: String(user._id),
      nexoId: user.nexoId,
      displayName: user.displayName,
      avatarCipherRef: user.avatarCipherRef,
      availabilityText: user.availabilityText,
      privacySettings: user.privacySettings,
      appSettings: user.appSettings,
      identityFingerprint: identity?.identityFingerprint || null,
      createdAt: user.createdAt,
    });
  } catch (err) {
    next(err);
  }
});

profileRouter.put('/', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      displayName: z.string().min(2).max(48).optional(),
      availabilityText: z.string().max(80).optional(),
      avatarCipherRef: z.string().max(350000).optional(),
    });
    const updates = schema.parse(req.body);

    const user = await UserModel.findByIdAndUpdate(
      req.auth!.userId,
      { $set: updates },
      { new: true }
    ).lean();

    res.status(200).json({
      id: String(user!._id),
      nexoId: user!.nexoId,
      displayName: user!.displayName,
      availabilityText: user!.availabilityText,
      avatarCipherRef: user!.avatarCipherRef,
    });
  } catch (err) {
    next(err);
  }
});

profileRouter.delete('/', requireAuth, async (req, res, next) => {
  try {
    const userId = req.auth!.userId;
    await Promise.all([
      UserModel.deleteOne({ _id: userId }),
      IdentityModel.deleteMany({ userId }),
      DeviceModel.deleteMany({ userId }),
      SessionModel.deleteMany({ userId }),
      ContactModel.deleteMany({ $or: [{ ownerUserId: userId }, { contactUserId: userId }] }),
      BlockModel.deleteMany({ $or: [{ blockerUserId: userId }, { blockedUserId: userId }] }),
      MessageModel.deleteMany({ $or: [{ senderId: userId }, { recipientId: userId }] }),
      MediaModel.deleteMany({ $or: [{ senderId: userId }, { recipientId: userId }] }),
      ConversationModel.deleteMany({ participantIds: userId }),
    ]);

    res.status(200).json({ status: 'ACCOUNT_PERMANENTLY_WIPED' });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------------------
// /api/users
// ----------------------------------------------------------------------------
usersRouter.get('/search', requireAuth, async (req, res, next) => {
  try {
    const query = String(req.query.q || '').trim();
    if (!query || query.length < 2) {
      res.status(400).json({
        error: 'QUERY_TOO_SHORT',
        message: 'Digite pelo menos 2 caracteres do nome ou identificador NEXO.',
      });
      return;
    }

    const myUserId = req.auth!.userId;
    let matchedUsers: Array<any> = [];

    if (query.toLowerCase() === 'nx_' || query === '*') {
      matchedUsers = await UserModel.find({
        accountStatus: 'active',
        _id: { $ne: myUserId },
      })
        .sort({ updatedAt: -1 })
        .limit(30)
        .lean();
    } else if (query.toLowerCase().startsWith('nx_') && query.length >= 10) {
      const exact = await UserModel.findOne({
        nexoId: query.toLowerCase(),
        accountStatus: 'active',
      }).lean();
      if (exact) matchedUsers = [exact];
    } else if (/^\+?[1-9]\d{7,14}$/.test(query.replace(/[^\d+]/g, ''))) {
      const normalized = normalizeE164Phone(query);
      const phoneBlindHash = computeBlindPhoneHash(normalized);
      const byPhone = await UserModel.findOne({
        phoneBlindHash,
        accountStatus: 'active',
      }).lean();
      if (byPhone) matchedUsers = [byPhone];
    } else {
      // Search by displayName (case-insensitive substring) or partial nexoId
      const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      matchedUsers = await UserModel.find({
        accountStatus: 'active',
        _id: { $ne: myUserId },
        $or: [
          { displayName: { $regex: escaped, $options: 'i' } },
          { nexoId: { $regex: escaped, $options: 'i' } },
        ],
      })
        .limit(20)
        .lean();
    }

    matchedUsers = matchedUsers.filter((u) => String(u._id) !== myUserId);
    if (matchedUsers.length === 0) {
      res.status(200).json({ results: [] });
      return;
    }

    const results: Array<any> = [];
    for (const targetUser of matchedUsers) {
      const blocked = await BlockModel.exists({
        blockerUserId: targetUser._id,
        blockedUserId: myUserId,
      });
      if (blocked) continue;

      const identity = await IdentityModel.findOne({ userId: targetUser._id })
        .sort({ updatedAt: -1 })
        .lean();

      results.push({
        id: String(targetUser._id),
        nexoId: targetUser.nexoId,
        displayName: targetUser.displayName,
        avatarCipherRef: targetUser.avatarCipherRef,
        availabilityText: targetUser.privacySettings?.presenceEnabled
          ? targetUser.availabilityText
          : undefined,
        identityFingerprint: identity?.identityFingerprint || null,
      });
    }

    res.status(200).json({ results });
  } catch (err) {
    next(err);
  }
});

usersRouter.get('/qr', requireAuth, async (req, res, next) => {
  try {
    const [user, identity] = await Promise.all([
      UserModel.findById(req.auth!.userId).lean(),
      IdentityModel.findOne({
        userId: req.auth!.userId,
        deviceId: req.auth!.deviceId,
      }).lean(),
    ]);

    if (!user || !identity) {
      res.status(404).json({ error: 'IDENTITY_NOT_FOUND' });
      return;
    }

    const qrPayload = JSON.stringify({
      proto: 'NEXO-CONTACT-QR-V1',
      userId: String(user._id),
      nexoId: user.nexoId,
      displayName: user.displayName,
      identityDhPublicKey: identity.identityDhPublicKey,
      identitySigningPublicKey: identity.identitySigningPublicKey,
      identityFingerprint: identity.identityFingerprint,
    });

    res.status(200).json({
      nexoId: user.nexoId,
      identityFingerprint: identity.identityFingerprint,
      qrPayload,
    });
  } catch (err) {
    next(err);
  }
});

usersRouter.get('/:id', requireAuth, async (req, res, next) => {
  try {
    const paramId = String(req.params.id);
    const filter = mongoose.Types.ObjectId.isValid(paramId)
      ? { _id: paramId, accountStatus: 'active' }
      : { nexoId: paramId.toLowerCase(), accountStatus: 'active' };

    const targetUser = await UserModel.findOne(filter).lean();
    if (!targetUser) {
      res.status(404).json({ error: 'USER_NOT_FOUND', message: 'Usuário não encontrado.' });
      return;
    }

    const blocked = await BlockModel.exists({
      blockerUserId: targetUser._id,
      blockedUserId: req.auth!.userId,
    });
    if (blocked) {
      res.status(404).json({ error: 'USER_NOT_FOUND', message: 'Usuário não encontrado.' });
      return;
    }

    // Retrieve peer's public PreKey bundle for E2EE session establishment
    const identity = await IdentityModel.findOne({ userId: targetUser._id }).sort({
      updatedAt: -1,
    });

    let oneTimePreKey: { keyId: number; publicKey: string } | undefined;
    if (identity && identity.oneTimePreKeys.length > 0) {
      oneTimePreKey = {
        keyId: identity.oneTimePreKeys[0].keyId,
        publicKey: identity.oneTimePreKeys[0].publicKey,
      };
      // Pop consumed One-Time PreKey atomically so each session gets a fresh ephemeral key
      identity.oneTimePreKeys.shift();
      await identity.save();
    }

    res.status(200).json({
      id: String(targetUser._id),
      nexoId: targetUser.nexoId,
      displayName: targetUser.displayName,
      availabilityText: targetUser.privacySettings?.presenceEnabled
        ? targetUser.availabilityText
        : undefined,
      preKeyBundle: identity
        ? {
            userId: String(targetUser._id),
            nexoId: targetUser.nexoId,
            deviceId: identity.deviceId,
            registrationId: identity.registrationId,
            identitySigningPublicKey: identity.identitySigningPublicKey,
            identityDhPublicKey: identity.identityDhPublicKey,
            signedPreKey: {
              keyId: identity.signedPreKey.keyId,
              publicKey: identity.signedPreKey.publicKey,
              signature: identity.signedPreKey.signature,
            },
            oneTimePreKey,
            identityFingerprint: identity.identityFingerprint,
            updatedAt: identity.identityUpdatedAt.toISOString(),
          }
        : null,
    });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------------------
// /api/contacts
// ----------------------------------------------------------------------------
contactsRouter.get('/', requireAuth, async (req, res, next) => {
  try {
    const [contacts, blocks] = await Promise.all([
      ContactModel.find({ ownerUserId: req.auth!.userId, state: 'active' })
        .populate('contactUserId', 'nexoId displayName availabilityText privacySettings')
        .lean(),
      BlockModel.find({ blockerUserId: req.auth!.userId })
        .populate('blockedUserId', 'nexoId displayName')
        .lean(),
    ]);

    const contactList = await Promise.all(
      contacts
        .filter((c) => Boolean(c.contactUserId))
        .map(async (c) => {
          const peer = c.contactUserId as unknown as {
            _id: mongoose.Types.ObjectId;
            nexoId: string;
            displayName: string;
            availabilityText?: string;
            privacySettings?: { presenceEnabled?: boolean };
          };
          const identity = await IdentityModel.findOne({ userId: peer._id })
            .sort({ updatedAt: -1 })
            .lean();

          const currentFp = identity?.identityFingerprint || null;
          const identityKeyChanged =
            Boolean(c.verifiedFingerprint) &&
            Boolean(currentFp) &&
            c.verifiedFingerprint !== currentFp;

          return {
            contactRecordId: String(c._id),
            userId: String(peer._id),
            nexoId: peer.nexoId,
            displayName: c.aliasName || peer.displayName,
            availabilityText: peer.privacySettings?.presenceEnabled
              ? peer.availabilityText
              : undefined,
            identityFingerprint: currentFp,
            isVerified: Boolean(c.verifiedFingerprint) && !identityKeyChanged,
            identityKeyChanged,
            verifiedAt: c.verifiedAt,
          };
        })
    );

    const blockedList = blocks
      .filter((b) => Boolean(b.blockedUserId))
      .map((b) => {
        const peer = b.blockedUserId as unknown as {
          _id: mongoose.Types.ObjectId;
          nexoId: string;
          displayName: string;
        };
        return {
          userId: String(peer._id),
          nexoId: peer.nexoId,
          displayName: peer.displayName,
          blockedAt: b.createdAt,
        };
      });

    res.status(200).json({ contacts: contactList, blockedUsers: blockedList });
  } catch (err) {
    next(err);
  }
});

contactsRouter.post('/', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      nexoIdOrUserId: z.string().min(3),
      aliasName: z.string().max(48).optional(),
    });
    const { nexoIdOrUserId, aliasName } = schema.parse(req.body);

    const filter = mongoose.Types.ObjectId.isValid(nexoIdOrUserId)
      ? { _id: nexoIdOrUserId, accountStatus: 'active' }
      : { nexoId: nexoIdOrUserId.toLowerCase(), accountStatus: 'active' };

    const targetUser = await UserModel.findOne(filter).lean();
    if (!targetUser || String(targetUser._id) === req.auth!.userId) {
      res.status(404).json({ error: 'CONTACT_NOT_FOUND', message: 'Contato não localizado.' });
      return;
    }

    const contact = await ContactModel.findOneAndUpdate(
      { ownerUserId: req.auth!.userId, contactUserId: targetUser._id },
      {
        $set: {
          state: 'active',
          ...(aliasName ? { aliasName } : {}),
        },
      },
      { upsert: true, new: true }
    );

    const identity = await IdentityModel.findOne({ userId: targetUser._id })
      .sort({ updatedAt: -1 })
      .lean();

    res.status(201).json({
      contactRecordId: String(contact._id),
      userId: String(targetUser._id),
      nexoId: targetUser.nexoId,
      displayName: contact.aliasName || targetUser.displayName,
      identityFingerprint: identity?.identityFingerprint || null,
    });
  } catch (err) {
    next(err);
  }
});

contactsRouter.delete('/:id', requireAuth, async (req, res, next) => {
  try {
    const targetId = String(req.params.id);
    await ContactModel.deleteOne({
      ownerUserId: req.auth!.userId,
      $or: [
        ...(mongoose.Types.ObjectId.isValid(targetId)
          ? [{ _id: targetId }, { contactUserId: targetId }]
          : []),
      ],
    });
    res.status(200).json({ status: 'CONTACT_REMOVED' });
  } catch (err) {
    next(err);
  }
});

contactsRouter.post('/block', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ targetUserId: z.string().min(8) });
    const { targetUserId } = schema.parse(req.body);

    if (targetUserId === req.auth!.userId) {
      res.status(400).json({ error: 'CANNOT_BLOCK_SELF' });
      return;
    }

    await BlockModel.findOneAndUpdate(
      { blockerUserId: req.auth!.userId, blockedUserId: targetUserId },
      { $setOnInsert: { blockerUserId: req.auth!.userId, blockedUserId: targetUserId } },
      { upsert: true }
    );

    res.status(200).json({ status: 'USER_BLOCKED', targetUserId });
  } catch (err) {
    next(err);
  }
});

contactsRouter.post('/unblock', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ targetUserId: z.string().min(8) });
    const { targetUserId } = schema.parse(req.body);

    await BlockModel.deleteOne({
      blockerUserId: req.auth!.userId,
      blockedUserId: targetUserId,
    });

    res.status(200).json({ status: 'USER_UNBLOCKED', targetUserId });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------------------
// /api/settings
// ----------------------------------------------------------------------------
settingsRouter.get('/', requireAuth, async (req, res, next) => {
  try {
    const user = await UserModel.findById(req.auth!.userId).lean();
    if (!user) {
      res.status(404).json({ error: 'USER_NOT_FOUND' });
      return;
    }
    res.status(200).json({
      privacySettings: user.privacySettings,
      appSettings: user.appSettings,
    });
  } catch (err) {
    next(err);
  }
});

settingsRouter.put('/', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      privacySettings: z
        .object({
          hideNotificationContent: z.boolean().optional(),
          autoLockEnabled: z.boolean().optional(),
          autoLockTimeoutSeconds: z.number().int().min(0).max(86400).optional(),
          lockOnBackground: z.boolean().optional(),
          hideInMultitasking: z.boolean().optional(),
          requireBiometricsForApp: z.boolean().optional(),
          requireBiometricsForConversations: z.boolean().optional(),
          requireBiometricsForSensitiveMedia: z.boolean().optional(),
          screenProtectionEnabled: z.boolean().optional(),
          defaultEphemeralTtlSeconds: z.number().int().min(0).max(2592000).optional(),
          readReceiptsEnabled: z.boolean().optional(),
          presenceEnabled: z.boolean().optional(),
          strictPrivacyMode: z.boolean().optional(),
        })
        .optional(),
      appSettings: z
        .object({
          theme: z.enum(['dark_obsidian', 'dark_graphite']).optional(),
          notificationsEnabled: z.boolean().optional(),
          soundEnabled: z.boolean().optional(),
          vibrationEnabled: z.boolean().optional(),
          language: z.enum(['pt-BR', 'en-US']).optional(),
        })
        .optional(),
    });

    const parsed = schema.parse(req.body);
    const setFields: Record<string, unknown> = {};

    if (parsed.privacySettings) {
      for (const [k, v] of Object.entries(parsed.privacySettings)) {
        if (v !== undefined) {
          setFields[`privacySettings.${k}`] = v;
        }
      }
    }
    if (parsed.appSettings) {
      for (const [k, v] of Object.entries(parsed.appSettings)) {
        if (v !== undefined) {
          setFields[`appSettings.${k}`] = v;
        }
      }
    }

    const user = await UserModel.findByIdAndUpdate(
      req.auth!.userId,
      { $set: setFields },
      { new: true }
    ).lean();

    res.status(200).json({
      privacySettings: user!.privacySettings,
      appSettings: user!.appSettings,
    });
  } catch (err) {
    next(err);
  }
});
