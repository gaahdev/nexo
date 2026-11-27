/**
 * NEXO View-Once & Ephemeral Encrypted Media Routes
 *
 * Endpoints (Section 10, 11, 12, 15, 20):
 * - POST /api/media/upload-session
 * - POST /api/media/complete-upload
 * - POST /api/media/access
 * - POST /api/media/consume
 * - DELETE /api/media/:id
 *
 * Security & Concurrency Guarantees:
 * - Only accepts encrypted ciphertext blobs and verifies the SHA-256 hash before marking `ready`.
 * - Atomic concurrency control (`findOneAndUpdate` on `consumptionState: 'ready' -> 'opening'` or `'consumed'`)
 *   guarantees that two concurrent requests or two devices can NEVER open a view-once photo, video, or audio twice.
 * - Immediately wipes the encrypted blob from storage and overwrites local bytes upon consumption.
 */

import { Router } from 'express';
import crypto from 'crypto';
import mongoose from 'mongoose';
import { z } from 'zod';
import {
  ConversationModel,
  MediaModel,
  MessageModel,
  SecurityEventModel,
} from '../../database/models';
import { requireAuth } from '../../middleware/auth';
import { storageAdapter, validateMediaUploadMetadata } from './storageAdapter';
import { wsHub } from '../websocket/wsHub';

export const mediaRouter = Router();

const UploadSessionSchema = z.object({
  conversationId: z.string().min(8),
  mediaType: z.enum(['photo_once', 'video_once', 'audio_once', 'audio_ephemeral']),
  mimeType: z.string().min(3).max(64),
  byteLength: z.number().int().min(16),
  ciphertextSha256Base64: z.string().min(32).max(88),
  viewOnce: z.boolean().default(true),
  ttlSeconds: z.number().int().min(30).max(604800).default(86400),
});

mediaRouter.post('/upload-session', requireAuth, async (req, res, next) => {
  try {
    const parsed = UploadSessionSchema.parse(req.body);
    const senderId = req.auth!.userId;

    try {
      validateMediaUploadMetadata({
        mimeType: parsed.mimeType,
        byteLength: parsed.byteLength,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'INVALID_MEDIA_METADATA',
        message: 'Formato ou tamanho de mídia inválido.',
      });
      return;
    }

    if (!mongoose.Types.ObjectId.isValid(parsed.conversationId)) {
      res.status(404).json({ error: 'CONVERSATION_NOT_FOUND' });
      return;
    }

    const conv = await ConversationModel.findOne({
      _id: parsed.conversationId,
      participantIds: senderId,
      state: 'active',
    }).lean();

    if (!conv) {
      await SecurityEventModel.create({
        userId: senderId,
        deviceId: req.auth!.deviceId,
        eventType: 'UNAUTHORIZED_ACCESS_BLOCKED',
        severity: 'warning',
      });
      res.status(403).json({ error: 'FORBIDDEN_CONVERSATION_ACCESS' });
      return;
    }

    const recipientObjectId = conv.participantIds.find((id) => String(id) !== senderId);
    if (!recipientObjectId) {
      res.status(400).json({ error: 'INVALID_RECIPIENT' });
      return;
    }

    const storageKey = `nexo_enc_${crypto.randomBytes(24).toString('hex')}.bin`;
    const expiresAt = new Date(Date.now() + parsed.ttlSeconds * 1000);

    const mediaDoc = await MediaModel.create({
      conversationId: conv._id,
      senderId,
      recipientId: recipientObjectId,
      mediaType: parsed.mediaType,
      mimeType: parsed.mimeType,
      byteLength: parsed.byteLength,
      ciphertextSha256: parsed.ciphertextSha256Base64,
      storageProvider: storageAdapter.providerName,
      storageKey,
      viewOnce:
        parsed.viewOnce ||
        parsed.mediaType === 'photo_once' ||
        parsed.mediaType === 'video_once' ||
        parsed.mediaType === 'audio_once',
      consumptionState: 'uploading',
      expiresAt,
    });

    res.status(201).json({
      mediaId: String(mediaDoc._id),
      uploadEndpoint: '/api/media/complete-upload',
      expiresAt: expiresAt.toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

const CompleteUploadSchema = z.object({
  mediaId: z.string().min(8),
  encryptedBlobBase64: z.string().min(16),
});

mediaRouter.post('/complete-upload', requireAuth, async (req, res, next) => {
  try {
    const parsed = CompleteUploadSchema.parse(req.body);
    const senderId = req.auth!.userId;

    const media = await MediaModel.findOne({
      _id: parsed.mediaId,
      senderId,
      consumptionState: 'uploading',
    });

    if (!media) {
      res.status(404).json({ error: 'UPLOAD_SESSION_NOT_FOUND' });
      return;
    }

    const ciphertextBuffer = Buffer.from(parsed.encryptedBlobBase64, 'base64');
    if (ciphertextBuffer.length !== media.byteLength) {
      res.status(400).json({
        error: 'MEDIA_BYTE_LENGTH_MISMATCH',
        message: 'O tamanho do blob criptografado não corresponde à sessão iniciada.',
      });
      return;
    }

    const actualSha256Base64 = crypto
      .createHash('sha256')
      .update(ciphertextBuffer)
      .digest('base64');

    if (actualSha256Base64 !== media.ciphertextSha256) {
      res.status(400).json({
        error: 'MEDIA_CIPHERTEXT_HASH_MISMATCH',
        message: 'Falha na verificação de integridade SHA-256 da mídia criptografada.',
      });
      return;
    }

    await storageAdapter.putEncryptedBlob(media.storageKey, ciphertextBuffer);
    media.consumptionState = 'ready';
    await media.save();

    res.status(200).json({
      mediaId: String(media._id),
      consumptionState: media.consumptionState,
      ciphertextSha256Base64: media.ciphertextSha256,
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/media/access
 * Grants temporary one-time access to download the encrypted blob.
 * For view-once media (`viewOnce: true`), atomically transitions state from `ready` -> `opening`
 * and binds a single-use `openingLockToken` to prevent concurrent tabs/devices from opening it simultaneously.
 */
mediaRouter.post('/access', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ mediaId: z.string().min(8) });
    const { mediaId } = schema.parse(req.body);
    const userId = req.auth!.userId;

    if (!mongoose.Types.ObjectId.isValid(mediaId)) {
      res.status(404).json({ error: 'MEDIA_NOT_FOUND' });
      return;
    }

    const existing = await MediaModel.findById(mediaId).lean();
    if (!existing) {
      res.status(404).json({ error: 'MEDIA_NOT_FOUND_OR_EXPIRED' });
      return;
    }

    // Strict authorization check: only intended recipient (or sender for non-view-once ephemeral audio)
    const isRecipient = String(existing.recipientId) === userId;
    const isSender = String(existing.senderId) === userId;

    if (!isRecipient && !(isSender && !existing.viewOnce)) {
      await SecurityEventModel.create({
        userId,
        deviceId: req.auth!.deviceId,
        eventType: 'UNAUTHORIZED_ACCESS_BLOCKED',
        severity: 'warning',
      });
      res.status(403).json({
        error: 'FORBIDDEN_MEDIA_ACCESS',
        message: 'Acesso negado a esta mídia criptografada.',
      });
      return;
    }

    if (existing.expiresAt <= new Date()) {
      await storageAdapter.deleteEncryptedBlob(existing.storageKey);
      await MediaModel.deleteOne({ _id: existing._id });
      res.status(410).json({
        error: 'MEDIA_EXPIRED',
        message: 'Esta mídia temporária expirou e foi destruída.',
      });
      return;
    }

    const openingLockToken = crypto.randomBytes(24).toString('hex');

    if (existing.viewOnce) {
      // Atomic state transition: ONLY succeeds if consumptionState is currently 'ready'
      const lockedMedia = await MediaModel.findOneAndUpdate(
        {
          _id: mediaId,
          recipientId: userId,
          consumptionState: 'ready',
          expiresAt: { $gt: new Date() },
        },
        {
          $set: {
            consumptionState: 'opening',
            openingLockToken,
            consumedByDeviceId: req.auth!.deviceId,
          },
        },
        { new: true }
      );

      if (!lockedMedia) {
        await SecurityEventModel.create({
          userId,
          deviceId: req.auth!.deviceId,
          eventType: 'MEDIA_CONCURRENT_CONSUME_BLOCKED',
          severity: 'warning',
        });
        res.status(410).json({
          error: 'MEDIA_ALREADY_CONSUMED_OR_LOCKED',
          message: 'Esta mídia de visualização única já foi aberta ou consumida.',
        });
        return;
      }

      const encryptedBuffer = await storageAdapter.getEncryptedBlob(lockedMedia.storageKey);
      res.status(200).json({
        mediaId: String(lockedMedia._id),
        mediaType: lockedMedia.mediaType,
        mimeType: lockedMedia.mimeType,
        viewOnce: true,
        openingLockToken,
        ciphertextSha256Base64: lockedMedia.ciphertextSha256,
        encryptedBlobBase64: encryptedBuffer.toString('base64'),
      });
      return;
    }

    // Non-view-once ephemeral audio
    if (existing.consumptionState !== 'ready' && existing.consumptionState !== 'opening') {
      res.status(410).json({ error: 'MEDIA_UNAVAILABLE' });
      return;
    }

    const encryptedBuffer = await storageAdapter.getEncryptedBlob(existing.storageKey);
    res.status(200).json({
      mediaId: String(existing._id),
      mediaType: existing.mediaType,
      mimeType: existing.mimeType,
      viewOnce: false,
      openingLockToken,
      ciphertextSha256Base64: existing.ciphertextSha256,
      encryptedBlobBase64: encryptedBuffer.toString('base64'),
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/media/consume
 * Permanently marks a view-once photo, video, or audio as consumed, immediately destroys
 * the encrypted blob from storage, updates the parent message state, and notifies the sender via WebSocket.
 */
mediaRouter.post('/consume', requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      mediaId: z.string().min(8),
      openingLockToken: z.string().min(16).optional(),
    });
    const { mediaId, openingLockToken } = schema.parse(req.body);
    const userId = req.auth!.userId;

    const filter: Record<string, unknown> = {
      _id: mediaId,
      recipientId: userId,
      consumptionState: { $in: ['ready', 'opening'] },
    };
    if (openingLockToken) {
      filter.openingLockToken = openingLockToken;
    }

    const consumedMedia = await MediaModel.findOneAndUpdate(
      filter,
      {
        $set: {
          consumptionState: 'consumed',
          consumedAt: new Date(),
          consumedByDeviceId: req.auth!.deviceId,
        },
        $unset: {
          openingLockToken: 1,
        },
      },
      { new: true }
    );

    if (!consumedMedia) {
      res.status(410).json({
        error: 'MEDIA_ALREADY_CONSUMED',
        message: 'Esta mídia já foi consumida e destruída.',
      });
      return;
    }

    // Immediately overwrite and delete the encrypted blob from storage
    await storageAdapter.deleteEncryptedBlob(consumedMedia.storageKey);

    const now = new Date();
    const parentMessage = await MessageModel.findOne({ mediaId: consumedMedia._id });
    if (parentMessage) {
      parentMessage.deliveryStatus = 'consumed';
      parentMessage.consumedAt = now;

      if (parentMessage.viewOnce) {
        // Erase ciphertext payload on the message record as well so it can never be fetched again
        parentMessage.encryptedEnvelope.ciphertext = '[CONSUMED_VIEW_ONCE_PURGED]';
      } else if (
        parentMessage.ephemeralTtlSeconds > 0 &&
        (parentMessage.expirationTrigger === 'after_media_open' ||
          parentMessage.expirationTrigger === 'after_audio_play')
      ) {
        parentMessage.expiresAt = new Date(
          now.getTime() + parentMessage.ephemeralTtlSeconds * 1000
        );
      }
      await parentMessage.save();
    }

    const wsNotification = {
      mediaId: String(consumedMedia._id),
      messageId: parentMessage ? String(parentMessage._id) : undefined,
      conversationId: String(consumedMedia.conversationId),
      consumedAt: now.toISOString(),
    };

    wsHub.emitToUser(String(consumedMedia.senderId), {
      event: 'media:consumed',
      timestamp: now.toISOString(),
      data: wsNotification,
    });

    res.status(200).json({
      status: 'MEDIA_CONSUMED_AND_DESTROYED',
      ...wsNotification,
    });
  } catch (err) {
    next(err);
  }
});

mediaRouter.delete('/:id', requireAuth, async (req, res, next) => {
  try {
    const userId = req.auth!.userId;
    const media = await MediaModel.findById(req.params.id);
    if (!media) {
      res.status(404).json({ error: 'MEDIA_NOT_FOUND' });
      return;
    }

    if (String(media.senderId) !== userId && String(media.recipientId) !== userId) {
      res.status(403).json({ error: 'FORBIDDEN_MEDIA_ACCESS' });
      return;
    }

    await storageAdapter.deleteEncryptedBlob(media.storageKey);
    await MediaModel.deleteOne({ _id: media._id });

    res.status(200).json({ status: 'MEDIA_DELETED' });
  } catch (err) {
    next(err);
  }
});
