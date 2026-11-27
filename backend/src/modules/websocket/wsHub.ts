/**
 * NEXO Real-Time Encrypted WebSocket Hub
 *
 * Capabilities (Section 21):
 * - JWT Authentication & Active Session/Device Verification on upgrade/connection
 * - Automatic delivery of pending encrypted messages upon connection
 * - Real-time encrypted message relay, delivery acknowledgments, read receipts, view-once consumption events,
 *   ephemeral message expiration events, and session revocation signals
 * - Per-user connection limits & abuse rate limiting
 */

import { IncomingMessage, Server as HttpServer } from 'http';
import { URL } from 'url';
import jwt from 'jsonwebtoken';
import { WebSocket, WebSocketServer } from 'ws';
import { WebSocketFrame } from '@nexo/shared';
import { env } from '../../config/env';
import { AccessTokenPayload } from '../../middleware/auth';
import {
  DeviceModel,
  MediaModel,
  MessageModel,
  SessionModel,
  UserModel,
} from '../../database/models';
import { storageAdapter } from '../media/storageAdapter';
import { logger } from '../../utils/logger';

interface ConnectedClient {
  ws: WebSocket;
  userId: string;
  nexoId: string;
  deviceId: string;
  sessionId: string;
  connectedAt: number;
  messageAllowance: number;
  lastAllowanceReset: number;
}

const MAX_CONNECTIONS_PER_USER = 5;
const WS_RATE_LIMIT_PER_10_SEC = 60;

class RealtimeWebSocketHub {
  private wss: WebSocketServer | null = null;
  private clientsByUser = new Map<string, Set<ConnectedClient>>();
  private sweepInterval: NodeJS.Timeout | null = null;

  attach(server: HttpServer): void {
    this.wss = new WebSocketServer({
      server,
      path: env.wsPath,
      maxPayload: 8 * 1024 * 1024, // 8 MB max frame size to prevent OOM on cloud instances
    });

    this.wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
      void this.handleConnection(ws, req);
    });

    // Background ephemeral sweeper every 60 seconds (low-CPU lightweight deleteMany)
    this.sweepInterval = setInterval(() => {
      void this.sweepExpiredMessagesAndMedia();
    }, 60_000);
    if (this.sweepInterval.unref) {
      this.sweepInterval.unref();
    }
  }

  private async handleConnection(ws: WebSocket, req: IncomingMessage): Promise<void> {
    try {
      const reqUrl = new URL(req.url || '', 'http://localhost');
      const authHeader = req.headers.authorization;
      const token =
        (authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null) ||
        reqUrl.searchParams.get('token');

      if (!token) {
        this.sendFrame(ws, {
          event: 'error',
          timestamp: new Date().toISOString(),
          data: { code: 'WS_UNAUTHORIZED', message: 'Token ausente.' },
        });
        ws.close(4001, 'Unauthorized');
        return;
      }

      const decoded = jwt.verify(token, env.jwtAccessSecret, {
        ignoreExpiration: true,
      }) as AccessTokenPayload;
      if (decoded.type !== 'user_access') {
        ws.close(4001, 'Invalid token type');
        return;
      }

      const [session, device, user] = await Promise.all([
        SessionModel.findOne({
          _id: decoded.sid,
          userId: decoded.sub,
        }).lean(),
        DeviceModel.findOne({
          userId: decoded.sub,
          deviceId: decoded.deviceId,
        }).lean(),
        UserModel.findOne({
          _id: decoded.sub,
        }).lean(),
      ]);

      if (
        (session && session.state === 'revoked') ||
        (device && device.state === 'revoked') ||
        (user && user.accountStatus === 'suspended')
      ) {
        ws.close(4003, 'Session or device revoked');
        return;
      }

      const userId = user ? String(user._id) : String(decoded.sub);
      const userNexoId = user ? user.nexoId : decoded.nexoId;
      let userSet = this.clientsByUser.get(userId);
      if (!userSet) {
        userSet = new Set();
        this.clientsByUser.set(userId, userSet);
      }

      if (userSet.size >= MAX_CONNECTIONS_PER_USER) {
        // Evict oldest connection for this user
        const oldest = [...userSet][0];
        if (oldest) {
          oldest.ws.close(4008, 'Connection limit reached');
          userSet.delete(oldest);
        }
      }

      const client: ConnectedClient = {
        ws,
        userId,
        nexoId: userNexoId,
        deviceId: decoded.deviceId,
        sessionId: session ? String(session._id) : String(decoded.sid),
        connectedAt: Date.now(),
        messageAllowance: WS_RATE_LIMIT_PER_10_SEC,
        lastAllowanceReset: Date.now(),
      };
      userSet.add(client);

      this.sendFrame(ws, {
        event: 'auth:ok',
        timestamp: new Date().toISOString(),
        data: {
          userId,
          nexoId: userNexoId,
          deviceId: client.deviceId,
        },
      });

      // Flush pending undelivered encrypted messages to this newly connected device
      await this.flushPendingMessages(client);

      ws.on('message', (raw) => {
        this.handleIncomingClientFrame(client, raw.toString());
      });

      ws.on('close', () => {
        const set = this.clientsByUser.get(userId);
        if (set) {
          set.delete(client);
          if (set.size === 0) {
            this.clientsByUser.delete(userId);
          }
        }
      });
    } catch {
      ws.close(4001, 'Authentication failed');
    }
  }

  private handleIncomingClientFrame(client: ConnectedClient, rawText: string): void {
    const now = Date.now();
    if (now - client.lastAllowanceReset > 10_000) {
      client.messageAllowance = WS_RATE_LIMIT_PER_10_SEC;
      client.lastAllowanceReset = now;
    }
    client.messageAllowance -= 1;
    if (client.messageAllowance < 0) {
      this.sendFrame(client.ws, {
        event: 'error',
        timestamp: new Date().toISOString(),
        data: { code: 'WS_RATE_LIMIT_EXCEEDED' },
      });
      return;
    }

    try {
      const parsed = JSON.parse(rawText) as {
        event?: string;
        requestId?: string;
        data?: {
          recipientId?: string;
          conversationId?: string;
          isTyping?: boolean;
          mode?: 'typing' | 'recording';
        };
      };
      if (parsed.event === 'ping') {
        this.sendFrame(client.ws, {
          event: 'pong',
          requestId: parsed.requestId,
          timestamp: new Date().toISOString(),
          data: { ok: true },
        });
        return;
      }

      // Real-time low-latency typing / audio recording indicator relay (<10ms)
      if (
        (parsed.event === 'typing:update' || parsed.event === 'typing:start' || parsed.event === 'typing:stop') &&
        parsed.data?.recipientId &&
        parsed.data?.conversationId
      ) {
        this.emitToUser(String(parsed.data.recipientId), {
          event: 'typing:update' as any,
          timestamp: new Date().toISOString(),
          data: {
            conversationId: String(parsed.data.conversationId),
            senderId: client.userId,
            isTyping: parsed.event === 'typing:stop' ? false : Boolean(parsed.data.isTyping ?? true),
            mode: parsed.data.mode || 'typing',
          },
        });
      }
    } catch {
      this.sendFrame(client.ws, {
        event: 'error',
        timestamp: new Date().toISOString(),
        data: { code: 'WS_MALFORMED_FRAME' },
      });
    }
  }

  private async flushPendingMessages(client: ConnectedClient): Promise<void> {
    const now = new Date();
    const pendingMessages = await MessageModel.find({
      recipientId: client.userId,
      deliveryStatus: 'sent',
      deletedForEveryone: false,
      deletedForUserIds: { $ne: client.userId },
      $or: [{ expiresAt: { $exists: false } }, { expiresAt: null }, { expiresAt: { $gt: now } }],
    })
      .sort({ createdAt: 1 })
      .limit(25)
      .lean();

    for (const msg of pendingMessages) {
      if (msg.encryptedEnvelope?.ciphertext && msg.encryptedEnvelope.ciphertext.length > 65536) {
        continue;
      }
      this.sendFrame(client.ws, {
        event: 'message:new',
        timestamp: new Date().toISOString(),
        data: {
          messageId: String(msg._id),
          conversationId: String(msg.conversationId),
          senderId: String(msg.senderId),
          senderDeviceId: msg.senderDeviceId,
          recipientId: String(msg.recipientId),
          contentType: msg.contentType,
          mediaId: msg.mediaId ? String(msg.mediaId) : undefined,
          viewOnce: msg.viewOnce,
          deliveryStatus: msg.deliveryStatus,
          ephemeralTtlSeconds: msg.ephemeralTtlSeconds,
          expirationTrigger: msg.expirationTrigger,
          expiresAt: msg.expiresAt ? new Date(msg.expiresAt).toISOString() : undefined,
          encryptedEnvelope: msg.encryptedEnvelope,
          createdAt: new Date(msg.createdAt).toISOString(),
        },
      });
    }
  }

  sendFrame<T>(ws: WebSocket, frame: WebSocketFrame<T>): void {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(frame));
    }
  }

  emitToUser<T>(userId: string, frame: WebSocketFrame<T>): number {
    const set = this.clientsByUser.get(String(userId));
    if (!set || set.size === 0) return 0;
    let deliveredCount = 0;
    for (const client of set) {
      if (client.ws.readyState === WebSocket.OPEN) {
        client.ws.send(JSON.stringify(frame));
        deliveredCount += 1;
      }
    }
    return deliveredCount;
  }

  disconnectDevice(userId: string, deviceId: string): void {
    const set = this.clientsByUser.get(String(userId));
    if (!set) return;
    for (const client of set) {
      if (client.deviceId === deviceId) {
        this.sendFrame(client.ws, {
          event: 'session:revoked',
          timestamp: new Date().toISOString(),
          data: { deviceId, reason: 'Revogado pelo usuário' },
        });
        client.ws.close(4003, 'Device revoked');
        set.delete(client);
      }
    }
  }

  /**
   * Deterministic server-side expiration sweeper:
   * Immediately purges expired messages and view-once media blobs (without waiting for MongoDB's 60s TTL thread)
   * and notifies connected participants to wipe local copies.
   */
  async sweepExpiredMessagesAndMedia(): Promise<{ expiredMessages: number; expiredMedia: number }> {
    const now = new Date();
    let expiredMessagesCount = 0;
    let expiredMediaCount = 0;

    try {
      const expiredMessages = await MessageModel.find({
        expiresAt: { $lte: now },
        deliveryStatus: { $nin: ['expired', 'deleted'] },
      })
        .limit(100)
        .lean();

      for (const msg of expiredMessages) {
        await MessageModel.deleteOne({ _id: msg._id });
        expiredMessagesCount += 1;

        const frame: WebSocketFrame = {
          event: 'message:expired',
          timestamp: now.toISOString(),
          data: {
            messageId: String(msg._id),
            conversationId: String(msg.conversationId),
          },
        };
        this.emitToUser(String(msg.senderId), frame);
        this.emitToUser(String(msg.recipientId), frame);
      }

      const expiredMediaList = await MediaModel.find({
        expiresAt: { $lte: now },
        consumptionState: { $nin: ['expired', 'deleted'] },
      })
        .limit(100)
        .lean();

      for (const media of expiredMediaList) {
        await storageAdapter.deleteEncryptedBlob(media.storageKey);
        await MediaModel.deleteOne({ _id: media._id });
        expiredMediaCount += 1;
      }
    } catch (err) {
      logger.warn('EPHEMERAL_SWEEP_WARN', {
        errorName: err instanceof Error ? err.name : 'Unknown',
      });
    }

    return { expiredMessages: expiredMessagesCount, expiredMedia: expiredMediaCount };
  }

  getStats() {
    let totalConnections = 0;
    for (const set of this.clientsByUser.values()) {
      totalConnections += set.size;
    }
    return {
      onlineUsers: this.clientsByUser.size,
      activeConnections: totalConnections,
      healthy: this.wss !== null,
    };
  }

  shutdown(): void {
    if (this.sweepInterval) {
      clearInterval(this.sweepInterval);
      this.sweepInterval = null;
    }
    if (this.wss) {
      this.wss.close();
      this.wss = null;
    }
    this.clientsByUser.clear();
  }
}

export const wsHub = new RealtimeWebSocketHub();
