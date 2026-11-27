/**
 * NEXO MongoDB Collections & Strict Privacy Schemas
 *
 * Collections implemented per Section 16:
 * 1. users
 * 2. identities
 * 3. devices
 * 4. conversations
 * 5. messages
 * 6. media
 * 7. contacts
 * 8. blocks
 * 9. otp_requests
 * 10. sessions
 * 11. reports
 * 12. security_events
 * 13. admins (for separate privacy-preserving admin panel)
 *
 * ZERO PLAINTEXT GUARANTEE:
 * - Phone numbers are stored ONLY as HMAC-SHA256 blind indexes (`phoneBlindHash`).
 * - Messages store ONLY the `encryptedEnvelope` (XChaCha20-Poly1305 AEAD ciphertext + Double Ratchet header).
 * - Media stores ONLY an opaque storage reference (`storageKey`) to a client-encrypted ciphertext blob.
 * - OTP codes are stored ONLY as HMAC-SHA256 hashes (`otpHash`).
 */

import mongoose, { Document, Schema } from 'mongoose';
import {
  EncryptedMessageEnvelope,
  ExpirationTriggerMode,
  MediaConsumptionState,
  MessageContentType,
  MessageDeliveryStatus,
  UserAppSettings,
  UserPrivacySettings,
} from '@nexo/shared';

// ----------------------------------------------------------------------------
// 1. users
// ----------------------------------------------------------------------------
export interface IUser extends Document {
  nexoId: string;
  phoneBlindHash: string;
  passphraseHash?: string;
  displayName: string;
  avatarCipherRef?: string;
  availabilityText?: string;
  accountStatus: 'active' | 'suspended' | 'deleted';
  privacySettings: UserPrivacySettings;
  appSettings: UserAppSettings;
  createdAt: Date;
  updatedAt: Date;
}

const UserSchema = new Schema<IUser>(
  {
    nexoId: { type: String, required: true, unique: true, index: true },
    phoneBlindHash: { type: String, required: true, unique: true, index: true },
    passphraseHash: { type: String },
    displayName: { type: String, required: true, trim: true, maxlength: 48, default: 'Usuário NEXO', index: true },
    avatarCipherRef: { type: String, maxlength: 350000 },
    availabilityText: { type: String, maxlength: 80, default: 'Criptografia ponta a ponta ativa' },
    accountStatus: {
      type: String,
      enum: ['active', 'suspended', 'deleted'],
      default: 'active',
      index: true,
    },
    privacySettings: {
      hideNotificationContent: { type: Boolean, default: true },
      autoLockEnabled: { type: Boolean, default: true },
      autoLockTimeoutSeconds: { type: Number, default: 60 },
      lockOnBackground: { type: Boolean, default: true },
      hideInMultitasking: { type: Boolean, default: true },
      requireBiometricsForApp: { type: Boolean, default: false },
      requireBiometricsForConversations: { type: Boolean, default: false },
      requireBiometricsForSensitiveMedia: { type: Boolean, default: false },
      screenProtectionEnabled: { type: Boolean, default: true },
      defaultEphemeralTtlSeconds: { type: Number, default: 0 },
      readReceiptsEnabled: { type: Boolean, default: false },
      presenceEnabled: { type: Boolean, default: false },
      strictPrivacyMode: { type: Boolean, default: true },
    },
    appSettings: {
      theme: { type: String, enum: ['dark_obsidian', 'dark_graphite'], default: 'dark_obsidian' },
      notificationsEnabled: { type: Boolean, default: true },
      soundEnabled: { type: Boolean, default: true },
      vibrationEnabled: { type: Boolean, default: true },
      language: { type: String, enum: ['pt-BR', 'en-US'], default: 'pt-BR' },
    },
  },
  { timestamps: true, collection: 'users' }
);

// ----------------------------------------------------------------------------
// 2. identities (Public Cryptographic Keys ONLY - Never stores private keys)
// ----------------------------------------------------------------------------
export interface IIdentity extends Document {
  userId: mongoose.Types.ObjectId;
  deviceId: string;
  registrationId: number;
  identitySigningPublicKey: string;
  identityDhPublicKey: string;
  identityFingerprint: string;
  signedPreKey: {
    keyId: number;
    publicKey: string;
    signature: string;
    updatedAt: Date;
  };
  oneTimePreKeys: Array<{
    keyId: number;
    publicKey: string;
  }>;
  keyVersion: number;
  previousFingerprint?: string;
  identityUpdatedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

const IdentitySchema = new Schema<IIdentity>(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    deviceId: { type: String, required: true },
    registrationId: { type: Number, required: true },
    identitySigningPublicKey: { type: String, required: true },
    identityDhPublicKey: { type: String, required: true },
    identityFingerprint: { type: String, required: true },
    signedPreKey: {
      keyId: { type: Number, required: true },
      publicKey: { type: String, required: true },
      signature: { type: String, required: true },
      updatedAt: { type: Date, default: Date.now },
    },
    oneTimePreKeys: [
      {
        keyId: { type: Number, required: true },
        publicKey: { type: String, required: true },
      },
    ],
    keyVersion: { type: Number, default: 1 },
    previousFingerprint: { type: String },
    identityUpdatedAt: { type: Date, default: Date.now },
  },
  { timestamps: true, collection: 'identities' }
);
IdentitySchema.index({ userId: 1, deviceId: 1 }, { unique: true });

// ----------------------------------------------------------------------------
// 3. devices
// ----------------------------------------------------------------------------
export interface IDevice extends Document {
  deviceId: string;
  userId: mongoose.Types.ObjectId;
  deviceLabel: string;
  platform: 'android' | 'ios' | 'web';
  pushToken?: string;
  publicIdentityFingerprint: string;
  state: 'active' | 'revoked';
  lastActiveAt: Date;
  revokedAt?: Date;
  revocationReason?: string;
  createdAt: Date;
  updatedAt: Date;
}

const DeviceSchema = new Schema<IDevice>(
  {
    deviceId: { type: String, required: true },
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    deviceLabel: { type: String, required: true, maxlength: 64, default: 'Android Device' },
    platform: { type: String, enum: ['android', 'ios', 'web'], default: 'android' },
    pushToken: { type: String },
    publicIdentityFingerprint: { type: String, required: true },
    state: { type: String, enum: ['active', 'revoked'], default: 'active', index: true },
    lastActiveAt: { type: Date, default: Date.now },
    revokedAt: { type: Date },
    revocationReason: { type: String },
  },
  { timestamps: true, collection: 'devices' }
);
DeviceSchema.index({ userId: 1, deviceId: 1 }, { unique: true });

// ----------------------------------------------------------------------------
// 4. conversations
// ----------------------------------------------------------------------------
export interface IConversation extends Document {
  participantIds: mongoose.Types.ObjectId[];
  participantPairKey: string;
  ephemeralTtlSeconds: number;
  expirationTrigger: ExpirationTriggerMode;
  conversationExpiresAt?: Date;
  participantSettings: Array<{
    userId: mongoose.Types.ObjectId;
    mutedNotifications: boolean;
    readReceiptsOverride?: boolean;
    requireBiometrics: boolean;
  }>;
  state: 'active' | 'expired' | 'deleted';
  lastActivityAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

const ConversationSchema = new Schema<IConversation>(
  {
    participantIds: [{ type: Schema.Types.ObjectId, ref: 'User', required: true, index: true }],
    participantPairKey: { type: String, required: true, unique: true, index: true },
    ephemeralTtlSeconds: { type: Number, default: 0 },
    expirationTrigger: {
      type: String,
      enum: ['after_send', 'after_read', 'after_media_open', 'after_audio_play'],
      default: 'after_read',
    },
    conversationExpiresAt: { type: Date },
    participantSettings: [
      {
        userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
        mutedNotifications: { type: Boolean, default: false },
        readReceiptsOverride: { type: Boolean },
        requireBiometrics: { type: Boolean, default: false },
      },
    ],
    state: { type: String, enum: ['active', 'expired', 'deleted'], default: 'active', index: true },
    lastActivityAt: { type: Date, default: Date.now, index: true },
  },
  { timestamps: true, collection: 'conversations' }
);
// TTL index for conversations configured with automatic expiration
ConversationSchema.index({ conversationExpiresAt: 1 }, { expireAfterSeconds: 0 });

// ----------------------------------------------------------------------------
// 5. messages (Strictly Encrypted Envelope ONLY - No plaintext allowed)
// ----------------------------------------------------------------------------
export interface IMessage extends Document {
  conversationId: mongoose.Types.ObjectId;
  senderId: mongoose.Types.ObjectId;
  senderDeviceId: string;
  recipientId: mongoose.Types.ObjectId;
  encryptedEnvelope: EncryptedMessageEnvelope;
  contentType: MessageContentType;
  mediaId?: mongoose.Types.ObjectId;
  viewOnce: boolean;
  deliveryStatus: MessageDeliveryStatus;
  readAt?: Date;
  deliveredAt?: Date;
  consumedAt?: Date;
  ephemeralTtlSeconds: number;
  expirationTrigger: ExpirationTriggerMode;
  expiresAt?: Date;
  deletedForUserIds: mongoose.Types.ObjectId[];
  deletedForEveryone: boolean;
  clientNonceHash: string;
  createdAt: Date;
  updatedAt: Date;
}

const MessageSchema = new Schema<IMessage>(
  {
    conversationId: { type: Schema.Types.ObjectId, ref: 'Conversation', required: true, index: true },
    senderId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    senderDeviceId: { type: String, required: true },
    recipientId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    encryptedEnvelope: {
      protocolVersion: { type: String, required: true, enum: ['NEXO-SIGNAL-DR-V1'] },
      senderUserId: { type: String, required: true },
      senderDeviceId: { type: String, required: true },
      recipientUserId: { type: String, required: true },
      recipientDeviceId: { type: String },
      header: { type: Schema.Types.Mixed, required: true },
      nonce: { type: String, required: true },
      ciphertext: { type: String, required: true },
    },
    contentType: {
      type: String,
      enum: ['text', 'photo_once', 'video_once', 'audio_once', 'audio_ephemeral', 'system_key_change'],
      required: true,
    },
    mediaId: { type: Schema.Types.ObjectId, ref: 'Media' },
    viewOnce: { type: Boolean, default: false },
    deliveryStatus: {
      type: String,
      enum: ['sending', 'sent', 'delivered', 'read', 'consumed', 'expired', 'deleted'],
      default: 'sent',
      index: true,
    },
    readAt: { type: Date },
    deliveredAt: { type: Date },
    consumedAt: { type: Date },
    ephemeralTtlSeconds: { type: Number, default: 0 },
    expirationTrigger: {
      type: String,
      enum: ['after_send', 'after_read', 'after_media_open', 'after_audio_play'],
      default: 'after_read',
    },
    expiresAt: { type: Date },
    deletedForUserIds: [{ type: Schema.Types.ObjectId, ref: 'User' }],
    deletedForEveryone: { type: Boolean, default: false },
    clientNonceHash: { type: String, required: true, unique: true },
  },
  { timestamps: true, collection: 'messages' }
);
MessageSchema.index({ conversationId: 1, createdAt: -1 });
MessageSchema.index({ recipientId: 1, deliveryStatus: 1 });
// MongoDB TTL index as secondary garbage collection alongside deterministic app-layer expiration filter
MessageSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// ----------------------------------------------------------------------------
// 6. media (Client-encrypted binary blob metadata & atomic consumption lock)
// ----------------------------------------------------------------------------
export interface IMedia extends Document {
  conversationId: mongoose.Types.ObjectId;
  senderId: mongoose.Types.ObjectId;
  recipientId: mongoose.Types.ObjectId;
  mediaType: 'photo_once' | 'video_once' | 'audio_once' | 'audio_ephemeral';
  mimeType: string;
  byteLength: number;
  ciphertextSha256: string;
  storageProvider: 'local_encrypted' | 's3';
  storageKey: string;
  viewOnce: boolean;
  consumptionState: MediaConsumptionState;
  consumedByDeviceId?: string;
  consumedAt?: Date;
  openingLockToken?: string;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

const MediaSchema = new Schema<IMedia>(
  {
    conversationId: { type: Schema.Types.ObjectId, ref: 'Conversation', required: true, index: true },
    senderId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    recipientId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    mediaType: {
      type: String,
      enum: ['photo_once', 'video_once', 'audio_once', 'audio_ephemeral'],
      required: true,
    },
    mimeType: { type: String, required: true },
    byteLength: { type: Number, required: true },
    ciphertextSha256: { type: String, required: true },
    storageProvider: { type: String, enum: ['local_encrypted', 's3'], required: true },
    storageKey: { type: String, required: true, unique: true },
    viewOnce: { type: Boolean, default: true },
    consumptionState: {
      type: String,
      enum: ['uploading', 'ready', 'opening', 'consumed', 'expired', 'deleted'],
      default: 'uploading',
      index: true,
    },
    consumedByDeviceId: { type: String },
    consumedAt: { type: Date },
    openingLockToken: { type: String },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true, collection: 'media' }
);
MediaSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// ----------------------------------------------------------------------------
// 7. contacts
// ----------------------------------------------------------------------------
export interface IContact extends Document {
  ownerUserId: mongoose.Types.ObjectId;
  contactUserId: mongoose.Types.ObjectId;
  aliasName?: string;
  state: 'active' | 'pending' | 'removed';
  verifiedFingerprint?: string;
  verifiedAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const ContactSchema = new Schema<IContact>(
  {
    ownerUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    contactUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    aliasName: { type: String, maxlength: 48 },
    state: { type: String, enum: ['active', 'pending', 'removed'], default: 'active' },
    verifiedFingerprint: { type: String },
    verifiedAt: { type: Date },
  },
  { timestamps: true, collection: 'contacts' }
);
ContactSchema.index({ ownerUserId: 1, contactUserId: 1 }, { unique: true });

// ----------------------------------------------------------------------------
// 8. blocks
// ----------------------------------------------------------------------------
export interface IBlock extends Document {
  blockerUserId: mongoose.Types.ObjectId;
  blockedUserId: mongoose.Types.ObjectId;
  createdAt: Date;
}

const BlockSchema = new Schema<IBlock>(
  {
    blockerUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    blockedUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  },
  { timestamps: { createdAt: true, updatedAt: false }, collection: 'blocks' }
);
BlockSchema.index({ blockerUserId: 1, blockedUserId: 1 }, { unique: true });

// ----------------------------------------------------------------------------
// 9. otp_requests (Hashed OTP only - Auto-expiring via TTL index)
// ----------------------------------------------------------------------------
export interface IOtpRequest extends Document {
  phoneBlindHash: string;
  otpHash: string;
  attemptsCount: number;
  maxAttempts: number;
  state: 'pending' | 'verified' | 'exhausted' | 'expired';
  cooldownUntil: Date;
  expiresAt: Date;
  createdAt: Date;
}

const OtpRequestSchema = new Schema<IOtpRequest>(
  {
    phoneBlindHash: { type: String, required: true, index: true },
    otpHash: { type: String, required: true },
    attemptsCount: { type: Number, default: 0 },
    maxAttempts: { type: Number, default: 5 },
    state: {
      type: String,
      enum: ['pending', 'verified', 'exhausted', 'expired'],
      default: 'pending',
      index: true,
    },
    cooldownUntil: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: { createdAt: true, updatedAt: false }, collection: 'otp_requests' }
);
OtpRequestSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// ----------------------------------------------------------------------------
// 10. sessions
// ----------------------------------------------------------------------------
export interface ISession extends Document {
  userId: mongoose.Types.ObjectId;
  deviceId: string;
  refreshTokenHash: string;
  state: 'active' | 'revoked' | 'expired';
  expiresAt: Date;
  revokedAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const SessionSchema = new Schema<ISession>(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    deviceId: { type: String, required: true, index: true },
    refreshTokenHash: { type: String, required: true, index: true },
    state: { type: String, enum: ['active', 'revoked', 'expired'], default: 'active', index: true },
    expiresAt: { type: Date, required: true },
    revokedAt: { type: Date },
  },
  { timestamps: true, collection: 'sessions' }
);
SessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// ----------------------------------------------------------------------------
// 11. reports (Consent-based minimal abuse reports - Never auto-decrypts chats)
// ----------------------------------------------------------------------------
export interface IReport extends Document {
  reporterUserId: mongoose.Types.ObjectId;
  reportedUserId: mongoose.Types.ObjectId;
  conversationId?: mongoose.Types.ObjectId;
  reasonCategory: 'spam' | 'harassment' | 'impersonation' | 'illegal_content' | 'other';
  userConsentedEvidenceSummary?: string;
  state: 'open' | 'investigating' | 'resolved_action_taken' | 'dismissed';
  adminNotes?: string;
  createdAt: Date;
  updatedAt: Date;
}

const ReportSchema = new Schema<IReport>(
  {
    reporterUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    reportedUserId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    conversationId: { type: Schema.Types.ObjectId, ref: 'Conversation' },
    reasonCategory: {
      type: String,
      enum: ['spam', 'harassment', 'impersonation', 'illegal_content', 'other'],
      required: true,
    },
    userConsentedEvidenceSummary: { type: String, maxlength: 500 },
    state: {
      type: String,
      enum: ['open', 'investigating', 'resolved_action_taken', 'dismissed'],
      default: 'open',
      index: true,
    },
    adminNotes: { type: String, maxlength: 500 },
  },
  { timestamps: true, collection: 'reports' }
);

// ----------------------------------------------------------------------------
// 12. security_events (Minimal audit trail - Zero message content)
// ----------------------------------------------------------------------------
export interface ISecurityEvent extends Document {
  userId?: mongoose.Types.ObjectId;
  deviceId?: string;
  eventType:
    | 'IDENTITY_KEY_ROTATED'
    | 'DEVICE_ADDED'
    | 'DEVICE_REVOKED'
    | 'SESSION_REVOKED'
    | 'OTP_MAX_ATTEMPTS_EXCEEDED'
    | 'UNAUTHORIZED_ACCESS_BLOCKED'
    | 'MEDIA_CONCURRENT_CONSUME_BLOCKED'
    | 'CONTACT_VERIFIED'
    | 'ACCOUNT_SUSPENDED';
  severity: 'info' | 'warning' | 'critical';
  expiresAt: Date;
  createdAt: Date;
}

const SecurityEventSchema = new Schema<ISecurityEvent>(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', index: true },
    deviceId: { type: String },
    eventType: {
      type: String,
      enum: [
        'IDENTITY_KEY_ROTATED',
        'DEVICE_ADDED',
        'DEVICE_REVOKED',
        'SESSION_REVOKED',
        'OTP_MAX_ATTEMPTS_EXCEEDED',
        'UNAUTHORIZED_ACCESS_BLOCKED',
        'MEDIA_CONCURRENT_CONSUME_BLOCKED',
        'CONTACT_VERIFIED',
        'ACCOUNT_SUSPENDED',
      ],
      required: true,
      index: true,
    },
    severity: { type: String, enum: ['info', 'warning', 'critical'], default: 'info' },
    expiresAt: {
      type: Date,
      default: () => new Date(Date.now() + 30 * 24 * 3600 * 1000), // 30-day retention policy
    },
  },
  { timestamps: { createdAt: true, updatedAt: false }, collection: 'security_events' }
);
SecurityEventSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// ----------------------------------------------------------------------------
// 13. admins (Separate Admin Panel authentication - No access to messages)
// ----------------------------------------------------------------------------
export interface IAdmin extends Document {
  username: string;
  passwordHash: string;
  role: 'superadmin' | 'moderator';
  active: boolean;
  lastLoginAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const AdminSchema = new Schema<IAdmin>(
  {
    username: { type: String, required: true, unique: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ['superadmin', 'moderator'], default: 'superadmin' },
    active: { type: Boolean, default: true },
    lastLoginAt: { type: Date },
  },
  { timestamps: true, collection: 'admins' }
);

export const UserModel: mongoose.Model<IUser> =
  (mongoose.models.User as mongoose.Model<IUser>) || mongoose.model<IUser>('User', UserSchema);
export const IdentityModel: mongoose.Model<IIdentity> =
  (mongoose.models.Identity as mongoose.Model<IIdentity>) ||
  mongoose.model<IIdentity>('Identity', IdentitySchema);
export const DeviceModel: mongoose.Model<IDevice> =
  (mongoose.models.Device as mongoose.Model<IDevice>) ||
  mongoose.model<IDevice>('Device', DeviceSchema);
export const ConversationModel: mongoose.Model<IConversation> =
  (mongoose.models.Conversation as mongoose.Model<IConversation>) ||
  mongoose.model<IConversation>('Conversation', ConversationSchema);
export const MessageModel: mongoose.Model<IMessage> =
  (mongoose.models.Message as mongoose.Model<IMessage>) ||
  mongoose.model<IMessage>('Message', MessageSchema);
export const MediaModel: mongoose.Model<IMedia> =
  (mongoose.models.Media as mongoose.Model<IMedia>) ||
  mongoose.model<IMedia>('Media', MediaSchema);
export const ContactModel: mongoose.Model<IContact> =
  (mongoose.models.Contact as mongoose.Model<IContact>) ||
  mongoose.model<IContact>('Contact', ContactSchema);
export const BlockModel: mongoose.Model<IBlock> =
  (mongoose.models.Block as mongoose.Model<IBlock>) ||
  mongoose.model<IBlock>('Block', BlockSchema);
export const OtpRequestModel: mongoose.Model<IOtpRequest> =
  (mongoose.models.OtpRequest as mongoose.Model<IOtpRequest>) ||
  mongoose.model<IOtpRequest>('OtpRequest', OtpRequestSchema);
export const SessionModel: mongoose.Model<ISession> =
  (mongoose.models.Session as mongoose.Model<ISession>) ||
  mongoose.model<ISession>('Session', SessionSchema);
export const ReportModel: mongoose.Model<IReport> =
  (mongoose.models.Report as mongoose.Model<IReport>) ||
  mongoose.model<IReport>('Report', ReportSchema);
export const SecurityEventModel: mongoose.Model<ISecurityEvent> =
  (mongoose.models.SecurityEvent as mongoose.Model<ISecurityEvent>) ||
  mongoose.model<ISecurityEvent>('SecurityEvent', SecurityEventSchema);
export const AdminModel: mongoose.Model<IAdmin> =
  (mongoose.models.Admin as mongoose.Model<IAdmin>) ||
  mongoose.model<IAdmin>('Admin', AdminSchema);
