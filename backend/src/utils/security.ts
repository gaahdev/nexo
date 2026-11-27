import crypto from 'crypto';
import { env } from '../config/env';

/**
 * Normalizes a phone number into strict E.164 format (+[country][subscriber])
 * and validates its length (8 to 15 digits).
 */
export function normalizeE164Phone(rawPhone: string): string {
  const digits = rawPhone.replace(/[^\d+]/g, '');
  const withPlus = digits.startsWith('+') ? digits : `+${digits}`;
  if (!/^\+[1-9]\d{7,14}$/.test(withPlus)) {
    throw new Error('INVALID_PHONE_NUMBER: Must be a valid E.164 international phone number');
  }
  return withPlus;
}

/**
 * Computes a blind HMAC-SHA256 index of a phone number using the server's secret pepper.
 * NEXO never stores plaintext phone numbers in the database.
 */
export function computeBlindPhoneHash(e164Phone: string): string {
  const normalized = normalizeE164Phone(e164Phone);
  return crypto
    .createHmac('sha256', env.phoneHmacPepper)
    .update(`NEXO_PHONE_BLIND_INDEX_V1:${normalized}`)
    .digest('hex');
}

/**
 * Computes an irreversible HMAC-SHA256 hash of a single-use OTP code bound to a blind phone hash.
 */
export function hashOtpCode(blindPhoneHash: string, otpCode: string): string {
  return crypto
    .createHmac('sha256', env.otpHmacSecret)
    .update(`NEXO_OTP_V1:${blindPhoneHash}:${otpCode.trim()}`)
    .digest('hex');
}

/**
 * Constant-time string comparison for hashes/tokens.
 */
export function safeCompareHex(aHex: string, bHex: string): boolean {
  try {
    const a = Buffer.from(aHex, 'hex');
    const b = Buffer.from(bHex, 'hex');
    if (a.length !== b.length || a.length === 0) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

/**
 * Generates a unique, human-friendly NEXO identifier (e.g. "nx_7f9a2k8m")
 * allowing users to add contacts without ever revealing their phone number.
 */
export function generateUniqueNexoId(): string {
  const alphabet = '23456789abcdefghjkmnpqrstuvwxyz'; // Unambiguous base31
  const bytes = crypto.randomBytes(10);
  let id = 'nx_';
  for (let i = 0; i < 10; i++) {
    id += alphabet[bytes[i] % alphabet.length];
  }
  return id;
}

/**
 * Computes a daily rotating anonymised hash of an IP address solely for abuse/rate-limiting memory buckets.
 * Never persisted in user profiles or conversation records.
 */
export function hashIpForRateLimit(ip: string | undefined): string {
  const dayBucket = new Date().toISOString().slice(0, 10);
  return crypto
    .createHmac('sha256', env.otpHmacSecret)
    .update(`RL_IP:${dayBucket}:${ip || 'unknown'}`)
    .digest('hex')
    .slice(0, 24);
}

/**
 * Password hashing with scrypt (memory-hard, built into Node crypto) for Admin and PIN backup verification.
 */
export function hashSecretScrypt(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifySecretScrypt(secret: string, storedHash: string): boolean {
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return safeCompareHex(derived, keyHex);
}
