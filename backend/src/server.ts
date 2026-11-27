import http from 'http';
import { createApp } from './app';
import { connectDatabase } from './database/connection';
import { env } from './config/env';
import { wsHub } from './modules/websocket/wsHub';
import { logger } from './utils/logger';

async function bootstrap() {
  try {
    await connectDatabase();
    const app = createApp();
    const server = http.createServer(app);

    wsHub.attach(server);

    server.listen(env.port, () => {
      logger.info('NEXO_SERVER_STARTED', {
        port: env.port,
        wsPath: env.wsPath,
        nodeEnv: env.nodeEnv,
      });
    });
  } catch (err) {
    logger.error('NEXO_SERVER_BOOTSTRAP_FAILED', {
      errorName: err instanceof Error ? err.name : 'Unknown',
    });
    process.exit(1);
  }
}

void bootstrap();
