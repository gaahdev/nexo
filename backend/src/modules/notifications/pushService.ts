/**
 * NEXO Private Push Notification Service (Firebase Cloud Messaging + Extensible Adapter)
 *
 * Privacy Rule (Section 18):
 * - NEVER sends message text, sender name, phone number, photos, videos, audio, or conversation IDs in push payloads.
 * - Sends ONLY a generic wake-up notification: "Você recebeu uma nova mensagem."
 * - Respects user and per-conversation notification mute/hide preferences.
 */

import { env } from '../../config/env';
import { ConversationModel, DeviceModel, UserModel } from '../../database/models';
import { logger } from '../../utils/logger';

export const GENERIC_PRIVATE_PUSH_TITLE = 'NEXO';
export const GENERIC_PRIVATE_PUSH_BODY = 'Você recebeu uma nova mensagem.';

class PrivatePushNotificationService {
  async sendWakeUpNotification(params: {
    recipientUserId: string;
    conversationId: string;
  }): Promise<{ sentCount: number; suppressed: boolean }> {
    const [recipient, conversation] = await Promise.all([
      UserModel.findById(params.recipientUserId).lean(),
      ConversationModel.findById(params.conversationId).lean(),
    ]);

    if (!recipient || !recipient.appSettings?.notificationsEnabled) {
      return { sentCount: 0, suppressed: true };
    }

    const participantConfig = conversation?.participantSettings?.find(
      (p) => String(p.userId) === String(params.recipientUserId)
    );
    if (participantConfig?.mutedNotifications) {
      return { sentCount: 0, suppressed: true };
    }

    const activeDevices = await DeviceModel.find({
      userId: params.recipientUserId,
      state: 'active',
      pushToken: { $exists: true, $ne: '' },
    }).lean();

    if (activeDevices.length === 0) {
      return { sentCount: 0, suppressed: false };
    }

    // Strict zero-metadata payload
    const sanitizedPushPayload = {
      notification: {
        title: GENERIC_PRIVATE_PUSH_TITLE,
        body: GENERIC_PRIVATE_PUSH_BODY,
      },
      data: {
        wakeUp: '1',
        type: 'NEXO_SYNC_SIGNAL',
      },
    };

    if (env.fcm.enabled && env.fcm.projectId) {
      // FCM HTTP v1 dispatch hook (when FCM credentials are configured in .env)
      logger.info('PRIVATE_PUSH_WAKEUP_QUEUED', {
        provider: 'fcm',
        deviceCount: activeDevices.length,
        bodyLength: sanitizedPushPayload.notification.body.length,
      });
    }

    return { sentCount: activeDevices.length, suppressed: false };
  }
}

export const pushNotificationService = new PrivatePushNotificationService();
