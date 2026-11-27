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

export async function connectDatabase(uri?: string): Promise<typeof mongoose> {
  const targetUri = uri || env.mongodbUri;
  mongoose.set('strictQuery', true);
  const conn = await mongoose.connect(targetUri, {
    autoIndex: true,
    maxPoolSize: 20,
    serverSelectionTimeoutMS: 5000,
  });

  await ensureIndexesAndBootstrapAdmin();
  logger.info('MONGODB_CONNECTED', { readyState: conn.connection.readyState });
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
