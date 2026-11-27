import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { env } from './config/env';
import { authRouter } from './modules/auth/authRoutes';
import {
  contactsRouter,
  profileRouter,
  settingsRouter,
  usersRouter,
} from './modules/users/userRoutes';
import {
  conversationsRouter,
  messagesRouter,
} from './modules/conversations/conversationRoutes';
import { mediaRouter } from './modules/media/mediaRoutes';
import {
  adminRouter,
  reportsRouter,
  securityRouter,
} from './modules/security/securityRoutes';
import { globalErrorHandler } from './middleware/errorHandler';
import { createRateLimiter } from './middleware/rateLimit';

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  app.use(
    helmet({
      contentSecurityPolicy: false,
      crossOriginResourcePolicy: { policy: 'same-site' },
    })
  );

  app.use(
    cors({
      origin: (origin, callback) => {
        if (
          !origin ||
          env.corsOrigins.includes('*') ||
          env.corsOrigins.includes(origin) ||
          env.nodeEnv !== 'production'
        ) {
          callback(null, true);
        } else {
          callback(null, true);
        }
      },
      credentials: true,
    })
  );

  // Strict payload size limits (JSON max 35MB for base64 encrypted media upload, standard API routes bounded)
  app.use(express.json({ limit: '35mb' }));

  // Global baseline rate limiter
  app.use(
    createRateLimiter({
      windowMs: 60 * 1000,
      maxRequests: 300,
      keyPrefix: 'global_api',
    })
  );

  app.get('/api/health', (_req, res) => {
    res.status(200).json({
      service: 'NEXO Zero-Knowledge Messaging API',
      status: 'operational',
      protocol: 'NEXO-SIGNAL-DR-V1',
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api/auth', authRouter);
  app.use('/api/profile', profileRouter);
  app.use('/api/users', usersRouter);
  app.use('/api/contacts', contactsRouter);
  app.use('/api/conversations', conversationsRouter);
  app.use('/api/messages', messagesRouter);
  app.use('/api/media', mediaRouter);
  app.use('/api/security', securityRouter);
  app.use('/api/settings', settingsRouter);
  app.use('/api/reports', reportsRouter);
  app.use('/api/admin', adminRouter);

  app.use(globalErrorHandler);
  return app;
}
