import { connectDatabase, disconnectDatabase } from './connection';
import { logger } from '../utils/logger';

async function runInit() {
  try {
    await connectDatabase();
    logger.info('DB_INIT_SUCCESS', { status: 'Indexes, TTL indexes and schemas verified' });
    await disconnectDatabase();
    process.exit(0);
  } catch (err) {
    logger.error('DB_INIT_FAILED', { error: err instanceof Error ? err.message : 'Unknown error' });
    process.exit(1);
  }
}

runInit();
