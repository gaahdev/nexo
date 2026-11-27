import express from 'express';
import helmet from 'helmet';
import { renderAdminDashboardHtml } from './pages/dashboardPage';

const ADMIN_PORT = parseInt(process.env.ADMIN_PORT || '4100', 10);
const BACKEND_API_URL = process.env.BACKEND_API_URL || 'http://localhost:4000';

export function createAdminApp() {
  const app = express();
  app.disable('x-powered-by');
  app.use(helmet({ contentSecurityPolicy: false }));

  app.get('/', (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.status(200).send(renderAdminDashboardHtml(BACKEND_API_URL));
  });

  app.get('/health', (_req, res) => {
    res.status(200).json({ service: 'NEXO Zero-Knowledge Admin UI', status: 'ok' });
  });

  return app;
}

if (require.main === module) {
  const app = createAdminApp();
  app.listen(ADMIN_PORT, () => {
    console.log(
      JSON.stringify({
        level: 'INFO',
        event: 'NEXO_ADMIN_PANEL_STARTED',
        port: ADMIN_PORT,
        backendApiUrl: BACKEND_API_URL,
      })
    );
  });
}
