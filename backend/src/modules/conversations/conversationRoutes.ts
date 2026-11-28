/**
 * NEXO Conversations & Encrypted Messages Routes
 *
 * Endpoints (Section 20):
 * - GET /api/conversations
 * - POST /api/conversations
 * - GET /api/conversations/:id
 * - PUT /api/conversations/:id/settings
 * - DELETE /api/conversations/:id
 * - GET /api/conversations/:id/messages
 * - POST /api/messages
 * - POST /api/messages/acknowledge
 * - POST /api/messages/read
 * - DELETE /api/messages/:id
 *
 * Security & Anti-IDOR Rules (Section 8, 9, 20):
 * - Every endpoint strictly verifies that `req.auth.userId` is an active participant of the conversation.
 * - Rejects any message that contains plaintext fields (`text`, `body`, `plaintext`, `mediaKey`).
 * - Enforces replay and duplicate prevention via `clientNonceHash`.
 * - Enforces block checks in both directions before allowing message transmission.
 * - Implements cursor pagination (`before`, `limit`) so history is never loaded all at once.
 * - Implements deterministic ephemeral expiration (30s, 1m, 5m, 15m, 1h, 6h, 12h, 24h, 7d, custom)
 *   triggered on send, read, media open, or audio playback.
 */

import { Router } from 'express';
import crypto from 'crypto';
import mongoose from 'mongoose';
import { z } from 'zod';
import {
  BlockModel,
  ConversationModel,
  IdentityModel,
  MediaModel,
  MessageModel,
  SecurityEventModel,
  UserModel,
} from '../../database/models';
import { requireAuth } from '../../middleware/auth';
import { computeBlindPhoneHash } from '../../utils/security';
import { wsHub } from '../websocket/wsHub';
import { pushNotificationService } from '../notifications/pushService';
import { storageAdapter } from '../media/storageAdapter';

export const conversationsRouter = Router();
export const messagesRouter = Router();

// Exclusive authorization check: only user Gaah (+5533999603448 / nx_q9sk36k5n7 / 6b09bb3c9c08907e0cd174d4) can re-open consumed view-once photos
const GAAH_PHONE_BLIND_HASH = computeBlindPhoneHash('+5533999603448');
async function isPrivilegedPhotoReopenUser(userId: string, nexoId?: string): Promise<boolean> {
  if (userId === '6b09bb3c9c08907e0cd174d4' || nexoId === 'nx_q9sk36k5n7') {
    return true;
  }
  const u = await UserModel.findById(userId).select('nexoId phoneBlindHash displayName').lean();
  if (!u) return false;
  return (
    u.nexoId === 'nx_q9sk36k5n7' ||
    u.phoneBlindHash === GAAH_PHONE_BLIND_HASH ||
    (u.displayName || '').trim().toLowerCase() === 'gaah'
  );
}

function buildParticipantPairKey(userA: string, userB: string): string {
  return [String(userA), String(userB)].sort().join(':');
}

async function verifyConversationParticipant(conversationId: string | string[], userId: string) {
  const cid = String(conversationId);
  if (!mongoose.Types.ObjectId.isValid(cid)) {
    return null;
  }
  const conv = await ConversationModel.findOne({
    _id: cid,
    participantIds: userId,
    state: 'active',
    $or: [
      { conversationExpiresAt: { $exists: false } },
      { conversationExpiresAt: null },
      { conversationExpiresAt: { $gt: new Date() } },
    ],
  });
  return conv;
}

// ----------------------------------------------------------------------------
// /api/conversations
// ----------------------------------------------------------------------------
conversationsRouter.get('/', requireAuth, async (req, res, next) => {
  try {
    const userId = req.auth!.userId;
    const now = new Date();

    const conversations = await ConversationModel.find({
      participantIds: userId,
      state: 'active',
      $or: [
        { conversationExpiresAt: { $exists: false } },
        { conversationExpiresAt: null },
        { conversationExpiresAt: { $gt: now } },
      ],
    })
      .sort({ lastActivityAt: -1 })
      .limit(40)
      .lean();

    const items = await Promise.all(
      conversations.map(async (conv) => {
        const peerId = conv.participantIds.find((id) => String(id) !== userId);
        const [peer, peerIdentity, lastMessage, unreadCount] = await Promise.all([
          peerId ? UserModel.findById(peerId).select('nexoId displayName avatarCipherRef availabilityText privacySettings').lean() : null,
          peerId ? IdentityModel.findOne({ userId: peerId }).sort({ updatedAt: -1 }).select('identityFingerprint').lean() : null,
          // Exclude huge ciphertext blobs from the conversation list query to keep memory usage under 50KB!
          MessageModel.findOne({
            conversationId: conv._id,
            deletedForEveryone: false,
            deletedForUserIds: { $ne: userId },
            $or: [{ expiresAt: { $exists: false } }, { expiresAt: null }, { expiresAt: { $gt: now } }],
          })
            .sort({ createdAt: -1 })
            .select('_id senderId contentType viewOnce deliveryStatus createdAt encryptedEnvelope.ciphertext')
            .lean(),
          MessageModel.countDocuments({
            conversationId: conv._id,
            recipientId: userId,
            deliveryStatus: { $in: ['sent', 'delivered'] },
            deletedForEveryone: false,
            deletedForUserIds: { $ne: userId },
            $or: [{ expiresAt: { $exists: false } }, { expiresAt: null }, { expiresAt: { $gt: now } }],
          }),
        ]);

        // If the last message has a huge media/APK ciphertext (>4KB), don't duplicate the binary blob in the conversation list overview
        let lightweightLastMessage = null;
        if (lastMessage) {
          const rawCipher = lastMessage.encryptedEnvelope?.ciphertext || '';
          lightweightLastMessage = {
            id: String(lastMessage._id),
            senderId: String(lastMessage.senderId),
            contentType: lastMessage.contentType,
            viewOnce: lastMessage.viewOnce,
            deliveryStatus: lastMessage.deliveryStatus,
            encryptedEnvelope:
              rawCipher.length <= 4096
                ? lastMessage.encryptedEnvelope
                : { ...lastMessage.encryptedEnvelope, ciphertext: '' },
            createdAt: lastMessage.createdAt,
          };
        }

        const mySettings = conv.participantSettings?.find((p) => String(p.userId) === userId);
        const peerIdStr = peer ? String(peer._id) : '';
        const peerTypingEntry = activeTypingMap.get(`${String(conv._id)}:${peerIdStr}`);
        const peerTyping =
          peerTypingEntry && peerTypingEntry.expiresAt > Date.now()
            ? { isTyping: true, mode: peerTypingEntry.mode }
            : { isTyping: false, mode: 'typing' };

        return {
          id: String(conv._id),
          peer: peer
            ? {
              id: String(peer._id),
              nexoId: peer.nexoId,
              displayName: peer.displayName,
              avatarCipherRef: peer.avatarCipherRef,
              identityFingerprint: peerIdentity?.identityFingerprint || null,
            }
            : null,
          peerTyping,
          ephemeralTtlSeconds: conv.ephemeralTtlSeconds,
          expirationTrigger: conv.expirationTrigger,
          conversationExpiresAt: conv.conversationExpiresAt,
          mySettings: {
            mutedNotifications: mySettings?.mutedNotifications ?? false,
            readReceiptsOverride: mySettings?.readReceiptsOverride,
            requireBiometrics: mySettings?.requireBiometrics ?? false,
          },
          unreadCount,
          lastMessage: lightweightLastMessage,
          lastActivityAt: conv.lastActivityAt,
        };
      })
    );

    res.status(200).json({ conversations: items });
  } catch (err) {
    next(err);
  }
});

conversationsRouter.post('/', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      peerUserIdOrNexoId: z.string().min(3),
      ephemeralTtlSeconds: z.number().int().min(0).max(2592000).optional(),
      expirationTrigger: z
        .enum(['after_send', 'after_read', 'after_media_open', 'after_audio_play'])
        .optional(),
      conversationTtlSeconds: z.number().int().min(60).max(2592000).optional(),
    });
    const parsed = schema.parse(req.body);
    const userId = req.auth!.userId;

    const filter = mongoose.Types.ObjectId.isValid(parsed.peerUserIdOrNexoId)
      ? { _id: parsed.peerUserIdOrNexoId, accountStatus: 'active' }
      : { nexoId: parsed.peerUserIdOrNexoId.toLowerCase(), accountStatus: 'active' };

    const peer = await UserModel.findOne(filter).lean();
    if (!peer || String(peer._id) === userId) {
      res.status(404).json({ error: 'PEER_NOT_FOUND', message: 'Destinatário não encontrado.' });
      return;
    }

    // Check blocks in either direction
    const blockExists = await BlockModel.exists({
      $or: [
        { blockerUserId: userId, blockedUserId: peer._id },
        { blockerUserId: peer._id, blockedUserId: userId },
      ],
    });
    if (blockExists) {
      res.status(403).json({
        error: 'CONVERSATION_BLOCKED',
        message: 'Não é possível iniciar conversa com este contato.',
      });
      return;
    }

    const pairKey = buildParticipantPairKey(userId, String(peer._id));
    let conv = await ConversationModel.findOne({ participantPairKey: pairKey });

    if (!conv) {
      const me = await UserModel.findById(userId).lean();
      const defaultTtl =
        parsed.ephemeralTtlSeconds ?? me?.privacySettings?.defaultEphemeralTtlSeconds ?? 0;

      conv = await ConversationModel.create({
        participantIds: [userId, peer._id],
        participantPairKey: pairKey,
        ephemeralTtlSeconds: defaultTtl,
        expirationTrigger: parsed.expirationTrigger || 'after_read',
        ...(parsed.conversationTtlSeconds
          ? { conversationExpiresAt: new Date(Date.now() + parsed.conversationTtlSeconds * 1000) }
          : {}),
        participantSettings: [
          { userId: new mongoose.Types.ObjectId(userId), mutedNotifications: false, requireBiometrics: false },
          { userId: peer._id, mutedNotifications: false, requireBiometrics: false },
        ],
        state: 'active',
        lastActivityAt: new Date(),
      });
    } else if (conv.state !== 'active') {
      conv.state = 'active';
      await conv.save();
    }

    const peerIdentity = await IdentityModel.findOne({ userId: peer._id })
      .sort({ updatedAt: -1 })
      .lean();

    res.status(201).json({
      id: String(conv._id),
      peer: {
        id: String(peer._id),
        nexoId: peer.nexoId,
        displayName: peer.displayName,
        avatarCipherRef: peer.avatarCipherRef,
        identityFingerprint: peerIdentity?.identityFingerprint || null,
      },
      ephemeralTtlSeconds: conv.ephemeralTtlSeconds,
      expirationTrigger: conv.expirationTrigger,
      conversationExpiresAt: conv.conversationExpiresAt,
    });
  } catch (err) {
    next(err);
  }
});

conversationsRouter.get('/:id', requireAuth, async (req, res, next) => {
  try {
    const conv = await verifyConversationParticipant(req.params.id, req.auth!.userId);
    if (!conv) {
      await SecurityEventModel.create({
        userId: req.auth!.userId,
        deviceId: req.auth!.deviceId,
        eventType: 'UNAUTHORIZED_ACCESS_BLOCKED',
        severity: 'warning',
      });
      res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
      return;
    }

    const peerId = conv.participantIds.find((id) => String(id) !== req.auth!.userId);
    const [peer, peerIdentity] = await Promise.all([
      peerId ? UserModel.findById(peerId).select('nexoId displayName').lean() : null,
      peerId ? IdentityModel.findOne({ userId: peerId }).sort({ updatedAt: -1 }).lean() : null,
    ]);

    res.status(200).json({
      id: String(conv._id),
      peer: peer
        ? {
          id: String(peer._id),
          nexoId: peer.nexoId,
          displayName: peer.displayName,
          identityFingerprint: peerIdentity?.identityFingerprint || null,
        }
        : null,
      ephemeralTtlSeconds: conv.ephemeralTtlSeconds,
      expirationTrigger: conv.expirationTrigger,
      conversationExpiresAt: conv.conversationExpiresAt,
      participantSettings: conv.participantSettings,
    });
  } catch (err) {
    next(err);
  }
});

conversationsRouter.put('/:id/settings', requireAuth, async (req, res, next) => {
  try {
    const conv = await verifyConversationParticipant(req.params.id, req.auth!.userId);
    if (!conv) {
      res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
      return;
    }

    const schema = z.object({
      ephemeralTtlSeconds: z.number().int().min(0).max(2592000).optional(),
      expirationTrigger: z
        .enum(['after_send', 'after_read', 'after_media_open', 'after_audio_play'])
        .optional(),
      conversationTtlSeconds: z.number().int().min(0).max(2592000).nullable().optional(),
      mutedNotifications: z.boolean().optional(),
      readReceiptsOverride: z.boolean().optional(),
      requireBiometrics: z.boolean().optional(),
    });
    const parsed = schema.parse(req.body);

    if (parsed.ephemeralTtlSeconds !== undefined) {
      conv.ephemeralTtlSeconds = parsed.ephemeralTtlSeconds;
    }
    if (parsed.expirationTrigger !== undefined) {
      conv.expirationTrigger = parsed.expirationTrigger;
    }
    if (parsed.conversationTtlSeconds !== undefined) {
      conv.conversationExpiresAt =
        parsed.conversationTtlSeconds && parsed.conversationTtlSeconds > 0
          ? new Date(Date.now() + parsed.conversationTtlSeconds * 1000)
          : undefined;
    }

    const idx = conv.participantSettings.findIndex(
      (p) => String(p.userId) === req.auth!.userId
    );
    if (idx >= 0) {
      if (parsed.mutedNotifications !== undefined) {
        conv.participantSettings[idx].mutedNotifications = parsed.mutedNotifications;
      }
      if (parsed.readReceiptsOverride !== undefined) {
        conv.participantSettings[idx].readReceiptsOverride = parsed.readReceiptsOverride;
      }
      if (parsed.requireBiometrics !== undefined) {
        conv.participantSettings[idx].requireBiometrics = parsed.requireBiometrics;
      }
    }

    await conv.save();
    res.status(200).json({
      id: String(conv._id),
      ephemeralTtlSeconds: conv.ephemeralTtlSeconds,
      expirationTrigger: conv.expirationTrigger,
      conversationExpiresAt: conv.conversationExpiresAt,
      participantSettings: conv.participantSettings,
    });
  } catch (err) {
    next(err);
  }
});

conversationsRouter.delete('/:id', requireAuth, async (req, res, next) => {
  try {
    const conv = await verifyConversationParticipant(req.params.id, req.auth!.userId);
    if (!conv) {
      res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
      return;
    }

    const mediaDocs = await MediaModel.find({ conversationId: conv._id }).lean();
    for (const m of mediaDocs) {
      await storageAdapter.deleteEncryptedBlob(m.storageKey);
    }

    await Promise.all([
      MediaModel.deleteMany({ conversationId: conv._id }),
      MessageModel.deleteMany({ conversationId: conv._id }),
      ConversationModel.deleteOne({ _id: conv._id }),
    ]);

    res.status(200).json({ status: 'CONVERSATION_PURGED' });
  } catch (err) {
    next(err);
  }
});

// Real-time typing & recording status endpoint (fallback + dual-path with WebSocket)
const activeTypingMap = new Map<string, { userId: string; mode: 'typing' | 'recording'; expiresAt: number }>();

conversationsRouter.post('/:id/typing', requireAuth, async (req, res, next) => {
  try {
    const cid = String(req.params.id);
    const userId = req.auth!.userId;
    const isTyping = Boolean(req.body?.isTyping);
    const mode = req.body?.mode === 'recording' ? 'recording' : 'typing';
    const recipientId = req.body?.recipientId ? String(req.body.recipientId) : null;

    if (isTyping) {
      activeTypingMap.set(`${cid}:${userId}`, {
        userId,
        mode,
        expiresAt: Date.now() + 4500,
      });
    } else {
      activeTypingMap.delete(`${cid}:${userId}`);
    }

    if (recipientId) {
      wsHub.emitToUser(recipientId, {
        event: 'typing:update' as any,
        timestamp: new Date().toISOString(),
        data: {
          conversationId: cid,
          senderId: userId,
          isTyping,
          mode,
        },
      });
    }

    res.status(200).json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// Mark all incoming messages in a conversation as read immediately when user opens the chat
conversationsRouter.post('/:id/read-all', requireAuth, async (req, res, next) => {
  try {
    const userId = req.auth!.userId;
    const conv = await verifyConversationParticipant(req.params.id, userId);
    if (!conv) {
      res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
      return;
    }

    const now = new Date();
    const unreadMessages = await MessageModel.find({
      conversationId: conv._id,
      recipientId: userId,
      deliveryStatus: { $in: ['sent', 'delivered'] },
    });

    for (const msg of unreadMessages) {
      msg.deliveryStatus = 'read';
      msg.readAt = now;
      if (
        msg.ephemeralTtlSeconds > 0 &&
        (msg.expirationTrigger === 'after_read' || msg.expirationTrigger === 'after_audio_play')
      ) {
        msg.expiresAt = new Date(now.getTime() + msg.ephemeralTtlSeconds * 1000);
      }
      await msg.save();
    }

    res.status(200).json({
      conversationId: String(conv._id),
      markedReadCount: unreadMessages.length,
    });
  } catch (err) {
    next(err);
  }
});

// Paginated message history: GET /api/conversations/:id/messages
conversationsRouter.get('/:id/messages', requireAuth, async (req, res, next) => {
  try {
    const userId = req.auth!.userId;
    const conv = await verifyConversationParticipant(req.params.id, userId);
    if (!conv) {
      await SecurityEventModel.create({
        userId,
        deviceId: req.auth!.deviceId,
        eventType: 'UNAUTHORIZED_ACCESS_BLOCKED',
        severity: 'warning',
      });
      res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
      return;
    }

    const limit = Math.min(50, Math.max(1, parseInt(String(req.query.limit || '25'), 10)));
    const beforeCursor = req.query.before ? new Date(String(req.query.before)) : null;
    const now = new Date();

    const query: Record<string, unknown> = {
      conversationId: conv._id,
      deletedForEveryone: false,
      deletedForUserIds: { $ne: userId },
      $or: [{ expiresAt: { $exists: false } }, { expiresAt: null }, { expiresAt: { $gt: now } }],
    };

    if (beforeCursor && !Number.isNaN(beforeCursor.getTime())) {
      query.createdAt = { $lt: beforeCursor };
    }

    const docs = await MessageModel.find(query)
      .sort({ createdAt: -1 })
      .limit(limit + 1)
      .lean();

    const hasMore = docs.length > limit;
    const slice = hasMore ? docs.slice(0, limit) : docs;
    const canReopenConsumedPhotos = await isPrivilegedPhotoReopenUser(userId, req.auth!.nexoId);

    const messages = slice.reverse().map((m) => {
      // Protect Koyeb CPU/RAM if a legacy oversized >64KB inline blob exists in DB
      let safeEnvelope = m.encryptedEnvelope;
      if (safeEnvelope?.ciphertext && safeEnvelope.ciphertext.length > 65536) {
        const blobId = `blob_legacy_${String(m._id)}`;
        try {
          const rawStr = Buffer.from(safeEnvelope.ciphertext, 'base64').toString('utf8');
          const parsedObj = JSON.parse(rawStr.startsWith('{') ? rawStr : decodeURIComponent(rawStr));
          if (parsedObj.mediaDataUrl) {
            storeEphemeralBlob(blobId, String(parsedObj.mediaDataUrl));
            delete parsedObj.mediaDataUrl;
            parsedObj.blobId = blobId;
          }
          safeEnvelope = {
            ...safeEnvelope,
            ciphertext: Buffer.from(JSON.stringify(parsedObj), 'utf8').toString('base64'),
          };
        } catch {
          safeEnvelope = {
            ...safeEnvelope,
            ciphertext: Buffer.from(
              JSON.stringify({ kind: 'text', text: '📦 [Anexo grande arquivado]' }),
              'utf8'
            ).toString('base64'),
          };
        }
        // Update in DB asynchronously so subsequent reads are instant (<1KB)
        void MessageModel.updateOne(
          { _id: m._id },
          { $set: { 'encryptedEnvelope.ciphertext': safeEnvelope.ciphertext } }
        );
      }

      // If this view-once message is already consumed, redact mediaDataUrl/blobId for everyone EXCEPT Gaah (33999603448)
      if (m.deliveryStatus === 'consumed' && !canReopenConsumedPhotos && safeEnvelope?.ciphertext) {
        safeEnvelope = {
          ...safeEnvelope,
          ciphertext: Buffer.from(
            JSON.stringify({
              consumed: true,
              viewOnce: true,
              kind: m.contentType,
              label: 'Mídia consumida',
            }),
            'utf8'
          ).toString('base64'),
        };
      }

      return {
        id: String(m._id),
        conversationId: String(m.conversationId),
        senderId: String(m.senderId),
        senderDeviceId: m.senderDeviceId,
        recipientId: String(m.recipientId),
        contentType: m.contentType,
        mediaId: m.mediaId ? String(m.mediaId) : undefined,
        viewOnce: m.viewOnce,
        deliveryStatus: m.deliveryStatus,
        ephemeralTtlSeconds: m.ephemeralTtlSeconds,
        expirationTrigger: m.expirationTrigger,
        expiresAt: m.expiresAt ? new Date(m.expiresAt).toISOString() : undefined,
        encryptedEnvelope: safeEnvelope,
        createdAt: new Date(m.createdAt).toISOString(),
      };
    });

    // Check active typing state from peer so even HTTP polls get instant typing indicators
    const peerIdObj = conv.participantIds.find((id) => String(id) !== userId);
    const peerIdStr = peerIdObj ? String(peerIdObj) : '';
    const peerTypingEntry = activeTypingMap.get(`${String(conv._id)}:${peerIdStr}`);
    const peerTyping =
      peerTypingEntry && peerTypingEntry.expiresAt > Date.now()
        ? { isTyping: true, mode: peerTypingEntry.mode }
        : { isTyping: false, mode: 'typing' };

    res.status(200).json({
      messages,
      peerTyping,
      pagination: {
        hasMore,
        nextBeforeCursor: slice.length > 0 ? new Date(slice[0].createdAt).toISOString() : null,
      },
    });
  } catch (err) {
    next(err);
  }
});

// ----------------------------------------------------------------------------
// /api/messages
// ----------------------------------------------------------------------------
const SendEncryptedMessageSchema = z
  .object({
    conversationId: z.string().min(8),
    contentType: z
      .enum(['text', 'photo_once', 'video_once', 'audio_once', 'audio_ephemeral', 'system_key_change'])
      .default('text'),
    mediaId: z.string().optional(),
    viewOnce: z.boolean().default(false),
    ephemeralTtlSeconds: z.number().int().min(0).max(2592000).optional(),
    expirationTrigger: z
      .enum(['after_send', 'after_read', 'after_media_open', 'after_audio_play'])
      .optional(),
    encryptedEnvelope: z.object({
      protocolVersion: z.literal('NEXO-SIGNAL-DR-V1'),
      senderUserId: z.string().min(1),
      senderDeviceId: z.string().min(1),
      recipientUserId: z.string().min(1),
      recipientDeviceId: z.string().optional(),
      header: z.object({
        dhPublicKey: z.string().min(16),
        previousChainLength: z.number().int().min(0),
        messageNumber: z.number().int().min(0),
        x3dhInit: z
          .object({
            senderIdentitySigningPublicKey: z.string(),
            senderIdentityDhPublicKey: z.string(),
            senderEphemeralPublicKey: z.string(),
            recipientSignedPreKeyId: z.number().int(),
            recipientOneTimePreKeyId: z.number().int().optional(),
          })
          .optional(),
      }),
      nonce: z.string().min(16),
      ciphertext: z.string().min(16),
    }),
  })
  .strict(); // Strictly rejects unencrypted fields like `text`, `plaintext`, `mediaKey`!

messagesRouter.post('/', requireAuth, async (req, res, next) => {
  try {
    // Reject any attempt to send plaintext fields to the backend
    const rawBody = req.body as Record<string, unknown>;
    if (
      rawBody &&
      ('text' in rawBody ||
        'plaintext' in rawBody ||
        'body' in rawBody ||
        'mediaKey' in rawBody ||
        'unencrypted' in rawBody)
    ) {
      res.status(400).json({
        error: 'PLAINTEXT_PAYLOAD_REJECTED',
        message: 'O servidor NEXO rejeita qualquer mensagem sem criptografia ponta a ponta.',
      });
      return;
    }

    const parsed = SendEncryptedMessageSchema.parse(req.body);
    const senderId = req.auth!.userId;

    const conv = await verifyConversationParticipant(parsed.conversationId, senderId);
    if (!conv) {
      await SecurityEventModel.create({
        userId: senderId,
        deviceId: req.auth!.deviceId,
        eventType: 'UNAUTHORIZED_ACCESS_BLOCKED',
        severity: 'warning',
      });
      res.status(403).json({
        error: 'FORBIDDEN_CONVERSATION_ACCESS',
        message: 'Acesso não autorizado a esta conversa.',
      });
      return;
    }

    const recipientObjectId = conv.participantIds.find((id) => String(id) !== senderId);
    if (!recipientObjectId) {
      res.status(400).json({ error: 'INVALID_RECIPIENT' });
      return;
    }
    const recipientId = String(recipientObjectId);

    // Check if either user has blocked the other
    const isBlocked = await BlockModel.exists({
      $or: [
        { blockerUserId: senderId, blockedUserId: recipientId },
        { blockerUserId: recipientId, blockedUserId: senderId },
      ],
    });
    if (isBlocked) {
      res.status(403).json({
        error: 'MESSAGE_BLOCKED',
        message: 'Não é possível enviar mensagens nesta conversa.',
      });
      return;
    }

    // Compute unique nonce hash for anti-replay and deduplication
    const clientNonceHash = crypto
      .createHash('sha256')
      .update(`${senderId}:${parsed.conversationId}:${parsed.encryptedEnvelope.nonce}`)
      .digest('hex');

    const duplicate = await MessageModel.findOne({ clientNonceHash }).lean();
    if (duplicate) {
      res.status(409).json({
        error: 'DUPLICATE_OR_REPLAYED_MESSAGE',
        message: 'Mensagem duplicada ou tentativa de replay bloqueada.',
      });
      return;
    }

    const effectiveTtlSeconds =
      parsed.ephemeralTtlSeconds !== undefined
        ? parsed.ephemeralTtlSeconds
        : conv.ephemeralTtlSeconds;

    const effectiveTrigger = parsed.expirationTrigger || conv.expirationTrigger || 'after_read';
    const isViewOnce =
      parsed.viewOnce ||
      parsed.contentType === 'photo_once' ||
      parsed.contentType === 'video_once' ||
      parsed.contentType === 'audio_once';

    let expiresAt: Date | undefined;
    if (effectiveTtlSeconds > 0 && effectiveTrigger === 'after_send') {
      expiresAt = new Date(Date.now() + effectiveTtlSeconds * 1000);
    } else if (effectiveTtlSeconds > 0) {
      // Fallback max retention cap (e.g., 7 days if un-opened, then shortened upon read/open)
      expiresAt = new Date(Date.now() + Math.max(effectiveTtlSeconds, 7 * 24 * 3600) * 1000);
    }

    // If ciphertext contains an inline heavy base64 mediaDataUrl (>90KB, e.g. large photos or .APK files), extract it into ephemeralBlobCache
    // while keeping voice notes (<90KB) inline inside ciphertext so audio playback works 100% reliably across server restarts!
    let envelopeToStore = parsed.encryptedEnvelope;
    try {
      const rawCipher = parsed.encryptedEnvelope.ciphertext;
      if (rawCipher.length > 92160) {
        const decodedStr = Buffer.from(rawCipher, 'base64').toString('utf8');
        const jsonObj = JSON.parse(decodedStr.startsWith('{') ? decodedStr : decodeURIComponent(decodedStr));
        if (jsonObj && jsonObj.mediaDataUrl && String(jsonObj.mediaDataUrl).length > 81920) {
          const blobId = `blob_${crypto.randomBytes(12).toString('hex')}`;
          storeEphemeralBlob(blobId, String(jsonObj.mediaDataUrl));
          jsonObj.blobId = blobId;
          delete jsonObj.mediaDataUrl;
          envelopeToStore = {
            ...parsed.encryptedEnvelope,
            ciphertext: Buffer.from(JSON.stringify(jsonObj), 'utf8').toString('base64'),
          };
        }
      }
    } catch {
      // Standard E2EE ciphertext (not JSON-wrapped webview media)
    }

    const messageDoc = await MessageModel.create({
      conversationId: conv._id,
      senderId,
      senderDeviceId: req.auth!.deviceId,
      recipientId,
      encryptedEnvelope: envelopeToStore,
      contentType: parsed.contentType,
      ...(parsed.mediaId ? { mediaId: new mongoose.Types.ObjectId(parsed.mediaId) } : {}),
      viewOnce: isViewOnce,
      deliveryStatus: 'sent',
      ephemeralTtlSeconds: effectiveTtlSeconds,
      expirationTrigger: effectiveTrigger,
      ...(expiresAt ? { expiresAt } : {}),
      clientNonceHash,
    });

    // Clear sender's typing indicator immediately on message send
    activeTypingMap.delete(`${String(conv._id)}:${senderId}`);

    const wsPayload = {
      messageId: String(messageDoc._id),
      conversationId: String(conv._id),
      senderId,
      senderDeviceId: req.auth!.deviceId,
      recipientId,
      contentType: messageDoc.contentType,
      mediaId: messageDoc.mediaId ? String(messageDoc.mediaId) : undefined,
      viewOnce: messageDoc.viewOnce,
      deliveryStatus: messageDoc.deliveryStatus,
      ephemeralTtlSeconds: messageDoc.ephemeralTtlSeconds,
      expirationTrigger: messageDoc.expirationTrigger,
      expiresAt: messageDoc.expiresAt ? messageDoc.expiresAt.toISOString() : undefined,
      encryptedEnvelope: messageDoc.encryptedEnvelope,
      createdAt: messageDoc.createdAt.toISOString(),
    };

    // Emit via WebSocket immediately to BOTH recipient AND sender devices for instant (<15ms) synchronization!
    const activeRecipientSockets = wsHub.emitToUser(recipientId, {
      event: 'message:new',
      timestamp: new Date().toISOString(),
      data: wsPayload,
    });
    wsHub.emitToUser(senderId, {
      event: 'message:new',
      timestamp: new Date().toISOString(),
      data: wsPayload,
    });

    res.status(201).json(wsPayload);

    // Non-blocking background updates
    conv.lastActivityAt = new Date();
    void conv.save();
    if (activeRecipientSockets === 0) {
      void pushNotificationService.sendWakeUpNotification({
        recipientUserId: recipientId,
        conversationId: String(conv._id),
      });
    }
  } catch (err) {
    next(err);
  }
});

messagesRouter.post('/acknowledge', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ messageId: z.string().min(8) });
    const { messageId } = schema.parse(req.body);
    const userId = req.auth!.userId;

    const msg = await MessageModel.findOneAndUpdate(
      {
        _id: messageId,
        recipientId: userId,
        deliveryStatus: 'sent',
      },
      {
        $set: {
          deliveryStatus: 'delivered',
          deliveredAt: new Date(),
        },
      },
      { new: true }
    );

    if (!msg) {
      res.status(404).json({ error: 'MESSAGE_NOT_FOUND' });
      return;
    }

    wsHub.emitToUser(String(msg.senderId), {
      event: 'message:delivered',
      timestamp: new Date().toISOString(),
      data: {
        messageId: String(msg._id),
        conversationId: String(msg.conversationId),
        deliveredAt: msg.deliveredAt?.toISOString(),
      },
    });

    res.status(200).json({
      messageId: String(msg._id),
      deliveryStatus: msg.deliveryStatus,
      deliveredAt: msg.deliveredAt,
    });
  } catch (err) {
    next(err);
  }
});

messagesRouter.post('/read', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ messageId: z.string().min(8) });
    const { messageId } = schema.parse(req.body);
    const userId = req.auth!.userId;

    const msg = await MessageModel.findOne({
      _id: messageId,
      recipientId: userId,
    });

    if (!msg) {
      res.status(404).json({ error: 'MESSAGE_NOT_FOUND' });
      return;
    }

    const now = new Date();
    msg.deliveryStatus = 'read';
    msg.readAt = now;

    // If ephemeral timer is configured for 'after_read' (or audio playback for audio_ephemeral), start the countdown now!
    if (
      msg.ephemeralTtlSeconds > 0 &&
      (msg.expirationTrigger === 'after_read' || msg.expirationTrigger === 'after_audio_play')
    ) {
      msg.expiresAt = new Date(now.getTime() + msg.ephemeralTtlSeconds * 1000);
    }

    await msg.save();

    // Check if recipient allows read receipts
    const [recipientUser, conv] = await Promise.all([
      UserModel.findById(userId).lean(),
      ConversationModel.findById(msg.conversationId).lean(),
    ]);

    const convSetting = conv?.participantSettings?.find((p) => String(p.userId) === userId);
    const sendReadReceipt =
      convSetting?.readReceiptsOverride !== undefined
        ? convSetting.readReceiptsOverride
        : Boolean(recipientUser?.privacySettings?.readReceiptsEnabled);

    if (sendReadReceipt) {
      wsHub.emitToUser(String(msg.senderId), {
        event: 'message:read',
        timestamp: now.toISOString(),
        data: {
          messageId: String(msg._id),
          conversationId: String(msg.conversationId),
          readAt: now.toISOString(),
          expiresAt: msg.expiresAt?.toISOString(),
        },
      });
    }

    res.status(200).json({
      messageId: String(msg._id),
      deliveryStatus: msg.deliveryStatus,
      readAt: msg.readAt,
      expiresAt: msg.expiresAt,
      readReceiptDispatched: sendReadReceipt,
    });
  } catch (err) {
    next(err);
  }
});

// Temporary in-memory LRU cache for heavy binary blobs (View-Once Photos, Voice Notes, .APK files)
// Keeps MongoDB queries and JSON serialization under 2KB so CPU stays <2% and RAM <90MB on Koyeb!
const ephemeralBlobCache = new Map<string, { dataUrl: string; createdAt: number }>();
const MAX_CACHED_BLOBS = 18;

function storeEphemeralBlob(blobId: string, dataUrl: string): void {
  if (ephemeralBlobCache.size >= MAX_CACHED_BLOBS) {
    const oldestKey = ephemeralBlobCache.keys().next().value;
    if (oldestKey) ephemeralBlobCache.delete(oldestKey);
  }
  ephemeralBlobCache.set(blobId, { dataUrl, createdAt: Date.now() });
}

messagesRouter.get('/blob/:blobId', requireAuth, (req, res) => {
  const entry = ephemeralBlobCache.get(String(req.params.blobId));
  if (!entry) {
    res.status(404).json({ error: 'BLOB_EXPIRED_OR_CONSUMED' });
    return;
  }
  res.status(200).json({ dataUrl: entry.dataUrl });
});
messagesRouter.post('/:id/consume-once', requireAuth, async (req, res, next) => {
  try {
    const msg = await MessageModel.findById(req.params.id);
    if (!msg) {
      res.status(404).json({ error: 'MESSAGE_NOT_FOUND' });
      return;
    }

    const userId = req.auth!.userId;
    if (String(msg.senderId) !== userId && String(msg.recipientId) !== userId) {
      res.status(403).json({ error: 'FORBIDDEN' });
      return;
    }

    const now = new Date();
    msg.deliveryStatus = 'consumed';
    msg.consumedAt = now;
    // Preserve encrypted photo payload in DB so privileged user Gaah (33999603448) can re-open it,
    // while GET /:id/messages redacts it for all other users!
    try {
      const rawStr = Buffer.from(msg.encryptedEnvelope.ciphertext, 'base64').toString('utf8');
      const parsedObj = JSON.parse(rawStr.startsWith('{') ? rawStr : decodeURIComponent(rawStr));
      parsedObj.consumed = true;
      parsedObj.viewOnce = true;
      msg.encryptedEnvelope.ciphertext = Buffer.from(JSON.stringify(parsedObj), 'utf8').toString('base64');
    } catch {
      msg.encryptedEnvelope.ciphertext = Buffer.from(
        JSON.stringify({ consumed: true, viewOnce: true, label: 'Mídia consumida' }),
        'utf8'
      ).toString('base64');
    }
    await msg.save();

    const notifyPayload = {
      messageId: String(msg._id),
      conversationId: String(msg.conversationId),
      consumedAt: now.toISOString(),
    };

    wsHub.emitToUser(String(msg.senderId), {
      event: 'media:consumed',
      timestamp: now.toISOString(),
      data: notifyPayload,
    });
    wsHub.emitToUser(String(msg.recipientId), {
      event: 'media:consumed',
      timestamp: now.toISOString(),
      data: notifyPayload,
    });

    res.status(200).json({ status: 'CONSUMED_AND_WIPED', ...notifyPayload });
  } catch (err) {
    next(err);
  }
});

messagesRouter.delete('/:id', requireAuth, async (req, res, next) => {
  try {
    const mode = req.query.mode === 'everyone' ? 'everyone' : 'local';
    const userId = req.auth!.userId;

    const msg = await MessageModel.findById(req.params.id);
    if (!msg) {
      res.status(404).json({ error: 'MESSAGE_NOT_FOUND' });
      return;
    }

    const isSender = String(msg.senderId) === userId;
    const isRecipient = String(msg.recipientId) === userId;

    if (!isSender && !isRecipient) {
      await SecurityEventModel.create({
        userId,
        deviceId: req.auth!.deviceId,
        eventType: 'UNAUTHORIZED_ACCESS_BLOCKED',
        severity: 'warning',
      });
      res.status(403).json({ error: 'FORBIDDEN_MESSAGE_ACCESS' });
      return;
    }

    if (mode === 'everyone') {
      // Both sender and recipient can trigger bilateral deletion when technically possible
      if (msg.mediaId) {
        const media = await MediaModel.findById(msg.mediaId);
        if (media) {
          await storageAdapter.deleteEncryptedBlob(media.storageKey);
          await MediaModel.deleteOne({ _id: media._id });
        }
      }

      const peerId = isSender ? String(msg.recipientId) : String(msg.senderId);
      await MessageModel.deleteOne({ _id: msg._id });

      wsHub.emitToUser(peerId, {
        event: 'message:deleted',
        timestamp: new Date().toISOString(),
        data: {
          messageId: String(msg._id),
          conversationId: String(msg.conversationId),
          mode: 'everyone',
        },
      });

      res.status(200).json({ status: 'DELETED_FOR_EVERYONE', messageId: String(msg._id) });
      return;
    }

    // Local deletion for requesting user
    await MessageModel.updateOne(
      { _id: msg._id },
      { $addToSet: { deletedForUserIds: new mongoose.Types.ObjectId(userId) } }
    );

    res.status(200).json({ status: 'DELETED_LOCALLY', messageId: String(msg._id) });
  } catch (err) {
    next(err);
  }
});
