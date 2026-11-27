import mongoose from 'mongoose';
import { env } from '../config/env';
import { logger } from '../utils/logger';
import {
  AdminModel,
  BlockModel,
  ContactModel,
  ConversationModel,
  DeviceModel,
  IdentityModel,
  MediaModel,
  MessageModel,
  OtpRequestModel,
  ReportModel,
  SecurityEventModel,
  SessionModel,
  UserModel,
} from './models';
import { hashSecretScrypt } from '../utils/security';

let embeddedMongoInstance: { getUri: () => string; stop: () => Promise<boolean> } | null = null;

export async function connectDatabase(uri?: string): Promise<typeof mongoose> {
  const targetUri = (uri || env.mongodbUri || '').trim();
  mongoose.set('strictQuery', true);

  if (targetUri) {
    const isProd = env.nodeEnv === 'production';
    const conn = await mongoose.connect(targetUri, {
      // Avoid heavy simultaneous index creation spikes on low-RAM cloud containers
      autoIndex: !isProd,
      maxPoolSize: isProd ? 5 : 10,
      minPoolSize: 1,
      serverSelectionTimeoutMS: 8000,
      socketTimeoutMS: 30000,
    });
    if (!isProd) {
      await ensureIndexesAndBootstrapAdmin();
    } else {
      // Purge any legacy oversized >250KB inline message documents in MongoDB that caused OOM on Koyeb
      try {
        await MessageModel.deleteMany({
          $expr: { $gt: [{ $strLenBytes: '$encryptedEnvelope.ciphertext' }, 250000] },
        });
      } catch {
        // Ignore if $strLenBytes unsupported on tier
      }
    }
    logger.info('MONGODB_CONNECTED', { readyState: conn.connection.readyState, mode: 'external' });
    return conn;
  }

  // Fallback for local/unit tests only
  const { MongoMemoryServer } = await import('mongodb-memory-server');
  embeddedMongoInstance = await MongoMemoryServer.create();
  const memUri = embeddedMongoInstance.getUri();
  const conn = await mongoose.connect(memUri, { autoIndex: true, maxPoolSize: 5 });
  await ensureIndexesAndBootstrapAdmin();
  logger.info('MONGODB_CONNECTED', { readyState: conn.connection.readyState, mode: 'embedded_fallback' });
  return conn;
}

export async function ensureIndexesAndBootstrapAdmin(): Promise<void> {
  await Promise.all([
    UserModel.createIndexes(),
    IdentityModel.createIndexes(),
    DeviceModel.createIndexes(),
    ConversationModel.createIndexes(),
    MessageModel.createIndexes(),
    MediaModel.createIndexes(),
    ContactModel.createIndexes(),
    BlockModel.createIndexes(),
    OtpRequestModel.createIndexes(),
    SessionModel.createIndexes(),
    ReportModel.createIndexes(),
    SecurityEventModel.createIndexes(),
    AdminModel.createIndexes(),
  ]);

  const existingAdmin = await AdminModel.findOne({ username: env.adminBootstrap.username });
  if (!existingAdmin) {
    const passwordHash =
      env.adminBootstrap.passwordHash || hashSecretScrypt('NexoAdmin!2026#Private');
    await AdminModel.create({
      username: env.adminBootstrap.username,
      passwordHash,
      role: 'superadmin',
      active: true,
    });
    logger.info('ADMIN_ACCOUNT_BOOTSTRAPPED', { username: env.adminBootstrap.username });
  }
}

export async function disconnectDatabase(): Promise<void> {
  await mongoose.disconnect();
}
