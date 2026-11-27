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
  let targetUri = (uri || env.mongodbUri || '').trim();
  mongoose.set('strictQuery', true);

  if (targetUri) {
    try {
      const conn = await mongoose.connect(targetUri, {
        autoIndex: true,
        maxPoolSize: 20,
        serverSelectionTimeoutMS: 6000,
      });
      await ensureIndexesAndBootstrapAdmin();
      logger.info('MONGODB_CONNECTED', { readyState: conn.connection.readyState, mode: 'external' });
      return conn;
    } catch (err) {
      logger.warn('EXTERNAL_MONGODB_UNREACHABLE_FALLING_BACK', {
        errorName: err instanceof Error ? err.name : 'MongoError',
      });
    }
  }

  // Fallback to embedded MongoMemoryServer if MONGODB_URI is not configured yet in Koyeb
  const { MongoMemoryServer } = await import('mongodb-memory-server');
  embeddedMongoInstance = await MongoMemoryServer.create();
  targetUri = embeddedMongoInstance.getUri();

  const conn = await mongoose.connect(targetUri, {
    autoIndex: true,
    maxPoolSize: 10,
  });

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
