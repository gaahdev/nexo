/**
 * NEXO Privacy-Preserving Logger
 *
 * Strictly redacts any sensitive fields (OTP codes, JWT tokens, private keys, ciphertexts,
 * phone numbers, media URLs, authorization headers, passwords) before writing logs.
 * Never logs message content or user PII.
 */

const FORBIDDEN_KEYS = new Set([
  'otp',
  'code',
  'otpcode',
  'otphash',
  'phone',
  'phonenumber',
  'rawphone',
  'token',
  'accesstoken',
  'refreshtoken',
  'authorization',
  'password',
  'passwordhash',
  'pin',
  'privatekey',
  'secret',
  'ciphertext',
  'payload',
  'encryptedpayload',
  'mediakey',
  'mediakeybase64',
  'nonce',
  'text',
  'message',
  'presignedurl',
  'uploadurl',
  'downloadurl',
]);

export function sanitizeForLog(input: unknown, depth = 0): unknown {
  if (depth > 4) return '[REDACTED_DEPTH]';
  if (input === null || input === undefined) return input;

  if (typeof input === 'string') {
    // Redact anything resembling E.164 phone numbers, JWTs, or long Base64 blobs
    return input
      .replace(/\+?[1-9]\d{9,14}/g, '[REDACTED_PHONE]')
      .replace(/eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g, '[REDACTED_JWT]');
  }

  if (typeof input !== 'object') return input;

  if (Array.isArray(input)) {
    return input.map((item) => sanitizeForLog(item, depth + 1));
  }

  const sanitized: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    const normalizedKey = k.toLowerCase().replace(/[_-]/g, '');
    if (FORBIDDEN_KEYS.has(normalizedKey)) {
      sanitized[k] = '[REDACTED_SENSITIVE]';
    } else {
      sanitized[k] = sanitizeForLog(v, depth + 1);
    }
  }
  return sanitized;
}

class PrivacyLogger {
  private logBuffer: Array<{ level: string; event: string; timestamp: string; meta?: unknown }> = [];

  private write(level: 'INFO' | 'WARN' | 'ERROR' | 'SECURITY', event: string, meta?: Record<string, unknown>) {
    const entry = {
      level,
      event,
      timestamp: new Date().toISOString(),
      ...(meta ? { meta: sanitizeForLog(meta) } : {}),
    };

    this.logBuffer.push(entry);
    if (this.logBuffer.length > 200) {
      this.logBuffer.shift();
    }

    if (process.env.NODE_ENV !== 'test') {
      const serialized = JSON.stringify(entry);
      if (level === 'ERROR') {
        console.error(serialized);
      } else {
        console.log(serialized);
      }
    }
  }

  info(event: string, meta?: Record<string, unknown>) {
    this.write('INFO', event, meta);
  }

  warn(event: string, meta?: Record<string, unknown>) {
    this.write('WARN', event, meta);
  }

  error(event: string, meta?: Record<string, unknown>) {
    this.write('ERROR', event, meta);
  }

  security(event: string, meta?: Record<string, unknown>) {
    this.write('SECURITY', event, meta);
  }

  getRecentOperationalLogs() {
    return [...this.logBuffer];
  }

  clearBuffer() {
    this.logBuffer = [];
  }
}

export const logger = new PrivacyLogger();
