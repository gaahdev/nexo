import http from 'http';
import { createApp } from './app';
import { connectDatabase } from './database/connection';
import { env } from './config/env';
import { wsHub } from './modules/websocket/wsHub';
import { logger } from './utils/logger';

async function bootstrap() {
  try {
    const app = createApp();
    const server = http.createServer(app);

    wsHub.attach(server);

    // Bind port immediately so Koyeb / cloud load-balancer health checks succeed without waiting on DB handshake
    server.listen(env.port, '0.0.0.0', () => {
      logger.info('NEXO_SERVER_STARTED', {
        port: env.port,
        wsPath: env.wsPath,
        nodeEnv: env.nodeEnv,
      });
    });

    await connectDatabase();
  } catch (err) {
    logger.error('NEXO_SERVER_BOOTSTRAP_FAILED', {
      errorName: err instanceof Error ? err.name : 'Unknown',
    });
  }
}

void bootstrap();
