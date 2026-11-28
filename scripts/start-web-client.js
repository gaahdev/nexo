/**
 * NEXO Local Web Client Server (Exclusive Port 4555 to avoid conflicts with port 3000)
 *
 * Serves the exact NEXO WhatsApp-style Dark Mode application at http://localhost:4555
 * connected directly to the live cloud backend (https://formal-cassy-zetsu-bc1f5176.apps.mistral.run).
 */

const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = parseInt(process.env.WEB_PORT || '4555', 10);
const HTML_PATH = path.resolve(
  __dirname,
  '../mobile/android/app/src/main/assets/index.html'
);
const JS_PATH = path.resolve(
  __dirname,
  '../mobile/android/app/src/main/assets/nexo-app.js'
);

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', service: 'NEXO Local Web Client', port: PORT }));
    return;
  }

  if (req.url && req.url.startsWith('/nexo-app.js')) {
    try {
      const js = fs.readFileSync(JS_PATH, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'application/javascript; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(js);
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('// Error reading nexo-app.js: ' + err.message);
    }
    return;
  }

  try {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    const desktopEnhancedHtml = html.replace(
      '.app-shell { display: flex; flex-direction: column; height: 100vh; width: 100vw; position: relative; background: var(--wa-bg); }',
      '.app-shell { display: flex; flex-direction: column; height: 100vh; width: 100%; max-width: 480px; margin: 0 auto; border-left: 1px solid var(--wa-border); border-right: 1px solid var(--wa-border); position: relative; background: var(--wa-bg); box-shadow: 0 0 40px rgba(0,0,0,0.7); }'
    );
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(desktopEnhancedHtml);
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Erro ao carregar a interface Web do NEXO: ' + err.message);
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('================================================================');
  console.log(' NEXO WEB CLIENT ATIVO PARA TESTES (PC <-> CELULAR)');
  console.log(' Abra no navegador: http://localhost:' + PORT);
  console.log(' Conectado ao Backend: https://formal-cassy-zetsu-bc1f5176.apps.mistral.run');
  console.log('================================================================');
});
