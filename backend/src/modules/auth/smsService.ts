/**
 * NEXO Configurable SMS Provider Service
 *
 * Security Rules (Section 4):
 * - NEVER logs the OTP code or phone number in any environment.
 * - Supports Twilio REST API, Custom Webhook Provider, and Development/Test memory trap (only for automated tests).
 * - Credentials come strictly from environment variables (or admin runtime provider config).
 */

import { env } from '../../config/env';
import { logger } from '../../utils/logger';

export interface SmsDispatchResult {
  delivered: boolean;
  provider: 'console' | 'twilio' | 'webhook';
}

// Isolated test-only OTP trap so integration tests can verify the real flow without logging OTPs
const testOtpTrap = new Map<string, string>();

export function getTestOtpForBlindHash(phoneBlindHash: string): string | undefined {
  if (env.nodeEnv === 'production') {
    return undefined;
  }
  return testOtpTrap.get(phoneBlindHash);
}

class SmsProviderService {
  private activeProvider: 'console' | 'twilio' | 'webhook' = env.smsProvider;

  getProviderStatus() {
    return {
      activeProvider: this.activeProvider,
      twilioConfigured: Boolean(
        env.twilio.accountSid && env.twilio.authToken && env.twilio.fromNumber
      ),
      webhookConfigured: Boolean(env.smsWebhook.url),
    };
  }

  setProvider(provider: 'console' | 'twilio' | 'webhook') {
    this.activeProvider = provider;
    logger.info('SMS_PROVIDER_UPDATED', { provider });
  }

  async sendVerificationOtp(
    e164Phone: string,
    phoneBlindHash: string,
    otpCode: string
  ): Promise<SmsDispatchResult> {
    if (env.nodeEnv !== 'production') {
      testOtpTrap.set(phoneBlindHash, otpCode);
    }

    if (this.activeProvider === 'twilio') {
      const { accountSid, authToken, fromNumber } = env.twilio;
      if (!accountSid || !authToken || !fromNumber) {
        throw new Error('SMS_PROVIDER_MISCONFIGURED: Missing Twilio environment credentials');
      }

      const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(
        accountSid
      )}/Messages.json`;
      const body = new URLSearchParams({
        To: e164Phone,
        From: fromNumber,
        Body: `NEXO: Seu codigo de verificacao privado e ${otpCode}. Expira em 5 minutos. Nunca compartilhe este codigo.`,
      });

      const authHeader = Buffer.from(`${accountSid}:${authToken}`).toString('base64');
      const response = await fetch(url, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${authHeader}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: body.toString(),
      });

      if (!response.ok) {
        logger.error('SMS_TWILIO_DISPATCH_FAILED', { status: response.status });
        throw new Error('SMS_DISPATCH_FAILED');
      }

      return { delivered: true, provider: 'twilio' };
    }

    if (this.activeProvider === 'webhook') {
      if (!env.smsWebhook.url) {
        throw new Error('SMS_PROVIDER_MISCONFIGURED: Missing SMS_WEBHOOK_URL');
      }

      const response = await fetch(env.smsWebhook.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(env.smsWebhook.bearerToken
            ? { Authorization: `Bearer ${env.smsWebhook.bearerToken}` }
            : {}),
        },
        body: JSON.stringify({
          to: e164Phone,
          message: `NEXO: Seu codigo de verificacao privado e ${otpCode}.`,
        }),
      });

      if (!response.ok) {
        logger.error('SMS_WEBHOOK_DISPATCH_FAILED', { status: response.status });
        throw new Error('SMS_DISPATCH_FAILED');
      }

      return { delivered: true, provider: 'webhook' };
    }

    // Development / Console mode: never logs the OTP code or phone number to logs!
    logger.info('SMS_DISPATCHED_DEV_SANDBOX', {
      provider: 'console',
      ttlSeconds: env.otpTtlSeconds,
    });
    return { delivered: true, provider: 'console' };
  }
}

export const smsService = new SmsProviderService();
