import { NextFunction, Request, Response } from 'express';
import { hashIpForRateLimit } from '../utils/security';

interface RateBucket {
  count: number;
  resetAt: number;
}

const buckets = new Map<string, RateBucket>();

export function createRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
}) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const anonIpHash = hashIpForRateLimit(req.ip);
    const key = `${options.keyPrefix}:${anonIpHash}`;
    const now = Date.now();
    const existing = buckets.get(key);

    if (!existing || now > existing.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + options.windowMs });
      next();
      return;
    }

    existing.count += 1;
    if (existing.count > options.maxRequests) {
      const retryAfterSec = Math.ceil((existing.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'RATE_LIMIT_EXCEEDED',
        message: 'Muitas solicitações. Aguarde antes de tentar novamente.',
        retryAfterSeconds: retryAfterSec,
      });
      return;
    }

    next();
  };
}

export function clearRateLimitBuckets(): void {
  buckets.clear();
}
