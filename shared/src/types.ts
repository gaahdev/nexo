/**
 * NEXO Shared Types & Domain Contracts
 * Privacy-by-design data structures shared across Mobile, Backend, and Admin.
 */

export type EphemeralPresetSeconds =
  | 0
  | 30
  | 60
  | 300
  | 900
  | 3600
  | 21600
  | 43200
  | 86400
  | 604800
  | number;

export const EPHEMERAL_PRESETS: ReadonlyArray<{ label: string; seconds: number }> = [
  { label: 'Desativado', seconds: 0 },
  { label: '30 segundos', seconds: 30 },
  { label: '1 minuto', seconds: 60 },
  { label: '5 minutos', seconds: 300 },
  { label: '15 minutos', seconds: 900 },
  { label: '1 hora', seconds: 3600 },
  { label: '6 horas', seconds: 21600 },
  { label: '12 horas', seconds: 43200 },
  { label: '24 horas', seconds: 86400 },
  { label: '7 dias', seconds: 604800 },
];

export type ExpirationTriggerMode =
  | 'after_send'
  | 'after_read'
  | 'after_media_open'
  | 'after_audio_play';

export type MessageContentType =
  | 'text'
  | 'photo_once'
  | 'video_once'
  | 'audio_once'
  | 'audio_ephemeral'
  | 'system_key_change';

export type MessageDeliveryStatus =
  | 'sending'
  | 'sent'
  | 'delivered'
  | 'read'
  | 'consumed'
  | 'expired'
  | 'deleted';

export type MediaConsumptionState =
  | 'uploading'
  | 'ready'
  | 'opening'
  | 'consumed'
  | 'expired'
  | 'deleted';

export interface UserPrivacySettings {
  hideNotificationContent: boolean;
  autoLockEnabled: boolean;
  autoLockTimeoutSeconds: number;
  lockOnBackground: boolean;
  hideInMultitasking: boolean;
  requireBiometricsForApp: boolean;
  requireBiometricsForConversations: boolean;
  requireBiometricsForSensitiveMedia: boolean;
  screenProtectionEnabled: boolean;
  defaultEphemeralTtlSeconds: number;
  readReceiptsEnabled: boolean;
  presenceEnabled: boolean;
  strictPrivacyMode: boolean;
}

export interface UserAppSettings {
  theme: 'dark_obsidian' | 'dark_graphite';
  notificationsEnabled: boolean;
  soundEnabled: boolean;
  vibrationEnabled: boolean;
  language: 'pt-BR' | 'en-US';
}

export interface PublicPreKeyBundle {
  userId: string;
  nexoId: string;
  deviceId: string;
  registrationId: number;
  /** Ed25519 signing public key (base64) */
  identitySigningPublicKey: string;
  /** X25519 Diffie-Hellman identity public key (base64) */
  identityDhPublicKey: string;
  signedPreKey: {
    keyId: number;
    /** X25519 public key (base64) */
    publicKey: string;
    /** Ed25519 signature over signedPreKey.publicKey (base64) */
    signature: string;
  };
  oneTimePreKey?: {
    keyId: number;
    /** X25519 public key (base64) */
    publicKey: string;
  };
  identityFingerprint: string;
  updatedAt: string;
}

export interface RatchetHeader {
  /** Sender's current ephemeral X25519 ratchet public key (base64) */
  dhPublicKey: string;
  /** Number of messages in previous sending chain */
  previousChainLength: number;
  /** Message index in current sending chain */
  messageNumber: number;
  /** Optional X3DH initialization parameters for the initial message of a session */
  x3dhInit?: {
    senderIdentitySigningPublicKey: string;
    senderIdentityDhPublicKey: string;
    senderEphemeralPublicKey: string;
    recipientSignedPreKeyId: number;
    recipientOneTimePreKeyId?: number;
  };
}

export interface EncryptedMessageEnvelope {
  protocolVersion: 'NEXO-SIGNAL-DR-V1';
  senderUserId: string;
  senderDeviceId: string;
  recipientUserId: string;
  recipientDeviceId?: string;
  header: RatchetHeader;
  /** Base64 XChaCha20-Poly1305 / AES-256-GCM nonce */
  nonce: string;
  /** Base64 authenticated ciphertext (contains message text, media keys, reply ref, etc. NEVER plaintext) */
  ciphertext: string;
}

/**
 * Decrypted payload structure that ONLY exists in client memory after E2EE decryption.
 * NEVER sent in plaintext to the backend.
 */
export interface DecryptedClientPayload {
  kind: MessageContentType;
  text?: string;
  replyToMessageId?: string;
  reaction?: string;
  mediaAttachment?: {
    mediaId: string;
    mimeType: string;
    byteLength: number;
    durationMs?: number;
    waveformPeaks?: number[];
    /** 32-byte symmetric media key (base64) - transmitted ONLY inside the E2EE message envelope */
    mediaKeyBase64: string;
    /** 24-byte/12-byte nonce used to encrypt the media blob (base64) */
    mediaNonceBase64: string;
    /** SHA-256 hash of the encrypted media ciphertext for integrity verification before decryption */
    ciphertextSha256Base64: string;
    viewOnce: boolean;
  };
  clientTimestamp: string;
}

export interface WebSocketFrame<T = unknown> {
  event:
    | 'auth:ok'
    | 'message:new'
    | 'message:delivered'
    | 'message:read'
    | 'message:expired'
    | 'message:deleted'
    | 'media:consumed'
    | 'identity:changed'
    | 'session:revoked'
    | 'ping'
    | 'pong'
    | 'error';
  requestId?: string;
  timestamp: string;
  data: T;
}
