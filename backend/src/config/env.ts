import dotenv from 'dotenv';
import crypto from 'crypto';
import path from 'path';

dotenv.config({ path: path.resolve(process.cwd(), '../.env') });
dotenv.config();

const RUNTIME_INSTANCE_SEED = crypto.randomBytes(64).toString('hex');

function getSecretOrAutoGenerate(envVar: string, fallbackLabel: string): string {
  const val = process.env[envVar];
  if (val && val.trim().length >= 32 && !val.startsWith('CHANGE_ME_')) {
    return val.trim();
  }
  // Automatically derive a cryptographically strong 64-byte secret so container deployments
  // (e.g., Koyeb zero-config startup) never crash on boot if env vars were not pasted yet.
  return crypto
    .createHmac('sha512', RUNTIME_INSTANCE_SEED)
    .update(`NEXO_AUTO_SECRET_V1:${envVar}:${fallbackLabel}`)
    .digest('hex');
}

export const env = {
  nodeEnv: (process.env.NODE_ENV || 'development') as 'development' | 'test' | 'production',
  port: parseInt(process.env.PORT || '8000', 10),
  wsPath: process.env.WS_PATH || '/ws',
  corsOrigins: (process.env.CORS_ORIGINS || '*')
    .split(',')
    .map((o) => o.trim()),
  mongodbUri: process.env.MONGODB_URI || '',
  jwtAccessSecret: getSecretOrAutoGenerate('JWT_ACCESS_SECRET', 'jwt_access'),
  jwtRefreshSecret: getSecretOrAutoGenerate('JWT_REFRESH_SECRET', 'jwt_refresh'),
  adminJwtSecret: getSecretOrAutoGenerate('ADMIN_JWT_SECRET', 'jwt_admin'),
  phoneHmacPepper: getSecretOrAutoGenerate('PHONE_HMAC_PEPPER', 'phone_hmac_pepper'),
  otpHmacSecret: getSecretOrAutoGenerate('OTP_HMAC_SECRET', 'otp_hmac_secret'),
  jwtAccessExpiresIn: process.env.JWT_ACCESS_EXPIRES_IN || '3650d',
  jwtRefreshExpiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '3650d',
  otpTtlSeconds: parseInt(process.env.OTP_TTL_SECONDS || '300', 10),
  otpMaxAttempts: parseInt(process.env.OTP_MAX_ATTEMPTS || '5', 10),
  otpCooldownSeconds: parseInt(process.env.OTP_COOLDOWN_SECONDS || '60', 10),
  otpHourlyLimit: parseInt(process.env.OTP_HOURLY_LIMIT || '5', 10),
  smsProvider: (process.env.SMS_PROVIDER || 'console') as 'console' | 'twilio' | 'webhook',
  twilio: {
    accountSid: process.env.TWILIO_ACCOUNT_SID || '',
    authToken: process.env.TWILIO_AUTH_TOKEN || '',
    fromNumber: process.env.TWILIO_FROM_NUMBER || '',
  },
  smsWebhook: {
    url: process.env.SMS_WEBHOOK_URL || '',
    bearerToken: process.env.SMS_WEBHOOK_BEARER_TOKEN || '',
  },
  storageProvider: (process.env.STORAGE_PROVIDER || 'local_encrypted') as 'local_encrypted' | 's3',
  localStorageDir: path.resolve(process.cwd(), process.env.LOCAL_STORAGE_DIR || './uploads_encrypted'),
  maxMediaBytes: parseInt(process.env.MAX_MEDIA_BYTES || '26214400', 10), // 25 MB max
  mediaUrlTtlSeconds: parseInt(process.env.MEDIA_URL_TTL_SECONDS || '120', 10),
  s3: {
    endpoint: process.env.S3_ENDPOINT || '',
    region: process.env.S3_REGION || 'auto',
    bucket: process.env.S3_BUCKET || 'nexo-encrypted-blobs',
    accessKeyId: process.env.S3_ACCESS_KEY_ID || '',
    secretAccessKey: process.env.S3_SECRET_ACCESS_KEY || '',
    forcePathStyle: process.env.S3_FORCE_PATH_STYLE !== 'false',
  },
  fcm: {
    enabled: process.env.FCM_ENABLED === 'true',
    projectId: process.env.FCM_PROJECT_ID || '',
    clientEmail: process.env.FCM_CLIENT_EMAIL || '',
    privateKey: (process.env.FCM_PRIVATE_KEY || '').replace(/\\n/g, '\n'),
  },
  adminBootstrap: {
    username: process.env.ADMIN_BOOTSTRAP_USERNAME || 'admin_nexo',
    passwordHash: process.env.ADMIN_BOOTSTRAP_PASSWORD_HASH || '',
  },
};
