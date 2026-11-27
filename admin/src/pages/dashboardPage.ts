import { ADMIN_API_CLIENT_SCRIPT } from '../services/adminApiService';

export function renderAdminDashboardHtml(apiBaseUrl: string): string {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NEXO | Painel Administrativo Zero-Knowledge</title>
  <style>
    :root {
      --bg: #06080c;
      --surface: #0f141c;
      --surface-elevated: #171e29;
      --border: #242f3f;
      --text: #f3f6fa;
      --muted: #94a3b8;
      --emerald: #10b981;
      --emerald-dim: rgba(16, 185, 129, 0.14);
      --cyan: #06b6d4;
      --danger: #ef4444;
      --warning: #f59e0b;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: var(--bg); color: var(--text); min-height: 100vh; padding: 24px; }
    .container { max-width: 1220px; margin: 0 auto; }
    .topbar { display: flex; justify-content: space-between; align-items: center; padding: 18px 22px; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; margin-bottom: 20px; }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 20px; letter-spacing: 1.5px; }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--emerald); box-shadow: 0 0 12px var(--emerald); }
    .zero-badge { background: var(--emerald-dim); color: var(--emerald); border: 1px solid var(--emerald); padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; }
    .notice { background: var(--surface); border-left: 4px solid var(--emerald); padding: 14px 18px; border-radius: 10px; margin-bottom: 20px; color: var(--muted); font-size: 13px; line-height: 1.5; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 22px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px; }
    .card-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 1px; font-weight: 700; }
    .card-value { font-size: 28px; font-weight: 800; margin-top: 8px; color: var(--text); }
    .status-ok { color: var(--emerald); font-weight: 700; font-size: 13px; margin-top: 6px; }
    .section-title { font-size: 18px; font-weight: 700; margin: 22px 0 12px; }
    .login-box { max-width: 420px; margin: 80px auto; background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 28px; }
    input, select { width: 100%; background: var(--surface-elevated); border: 1px solid var(--border); color: var(--text); padding: 12px 14px; border-radius: 10px; margin: 8px 0 14px; font-size: 14px; }
    button { background: var(--emerald); color: #04120e; border: none; padding: 12px 18px; border-radius: 10px; font-weight: 800; cursor: pointer; font-size: 14px; }
    button.secondary { background: var(--surface-elevated); color: var(--text); border: 1px solid var(--border); }
    button.danger { background: rgba(239,68,68,0.16); color: var(--danger); border: 1px solid var(--danger); }
    table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); font-size: 13px; }
    th { color: var(--muted); font-size: 11px; text-transform: uppercase; background: var(--surface-elevated); }
    .hidden { display: none !important; }
    .error-msg { color: var(--danger); font-size: 13px; margin-bottom: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="topbar">
      <div class="brand"><div class="dot"></div> NEXO ADMIN • OPERAÇÕES</div>
      <div class="zero-badge">ZERO-KNOWLEDGE • SEM ACESSO A MENSAGENS</div>
    </div>

    <div id="loginView" class="login-box">
      <h2 style="margin-bottom: 8px;">Autenticação Administrativa</h2>
      <p style="color: var(--muted); font-size: 13px; margin-bottom: 16px;">
        Acesso restrito ao monitoramento operacional de saúde da API, MongoDB, WebSocket, Storage e triagem de denúncias consentidas.
      </p>
      <div id="loginError" class="error-msg hidden"></div>
      <label class="card-label">Usuário</label>
      <input id="adminUser" type="text" value="admin_nexo" />
      <label class="card-label">Senha</label>
      <input id="adminPass" type="password" placeholder="Senha administrativa" />
      <button id="loginBtn" style="width: 100%;">Entrar no Painel Operacional</button>
    </div>

    <div id="dashboardView" class="hidden">
      <div class="notice" id="complianceBanner">
        ZERO-KNOWLEDGE ENFORCED: Este painel não possui chaves privadas, backdoors ou endpoints para visualizar textos de mensagens, fotos, vídeos, áudios ou números de telefone dos usuários.
      </div>

      <div style="display:flex; justify-content: flex-end; gap: 10px; margin-bottom: 14px;">
        <button class="secondary" id="refreshBtn">Atualizar Métricas</button>
        <button class="danger" id="logoutBtn">Sair</button>
      </div>

      <div class="grid">
        <div class="card">
          <div class="card-label">Total de Contas</div>
          <div class="card-value" id="mTotalUsers">0</div>
          <div class="status-ok" id="mActiveUsers">0 ativos</div>
        </div>
        <div class="card">
          <div class="card-label">Conexões WebSocket</div>
          <div class="card-value" id="mWsConns">0</div>
          <div class="status-ok" id="mWsStatus">Verificando...</div>
        </div>
        <div class="card">
          <div class="card-label">Status MongoDB & API</div>
          <div class="card-value" id="mMongoState">OK</div>
          <div class="status-ok" id="mUptime">Uptime: 0s</div>
        </div>
        <div class="card">
          <div class="card-label">Storage Criptografado</div>
          <div class="card-value" id="mStorageProvider">S3/Local</div>
          <div class="status-ok" id="mMediaBlobs">0 blobs em TTL</div>
        </div>
      </div>

      <h3 class="section-title">Configuração Operacional de Provedor SMS</h3>
      <div class="card" style="display:flex; align-items:center; justify-content:space-between; gap:16px;">
        <div>
          <div class="card-label">Provedor Ativo</div>
          <div id="smsProviderStatus" style="margin-top:6px; font-weight:700;">console</div>
        </div>
        <div style="display:flex; gap:10px; align-items:center;">
          <select id="smsProviderSelect" style="margin:0; width: 180px;">
            <option value="console">Sandbox / Console</option>
            <option value="twilio">Twilio SMS API</option>
            <option value="webhook">Custom Webhook</option>
          </select>
          <button id="saveSmsBtn">Aplicar Provedor</button>
        </div>
      </div>

      <h3 class="section-title">Gerenciamento de Denúncias Consentidas</h3>
      <table>
        <thead>
          <tr>
            <th>Data</th>
            <th>Denunciado (NEXO ID)</th>
            <th>Motivo</th>
            <th>Resumo Consentido</th>
            <th>Estado</th>
            <th>Ação</th>
          </tr>
        </thead>
        <tbody id="reportsTableBody">
          <tr><td colspan="6" style="color: var(--muted);">Nenhuma denúncia pendente.</td></tr>
        </tbody>
      </table>

      <h3 class="section-title">Eventos de Segurança Minimizado (Sem Conteúdo Privado)</h3>
      <table>
        <thead>
          <tr>
            <th>Horário</th>
            <th>Tipo de Evento</th>
            <th>Severidade</th>
          </tr>
        </thead>
        <tbody id="securityEventsBody"></tbody>
      </table>
    </div>
  </div>

  <script>
    ${ADMIN_API_CLIENT_SCRIPT}
    const adminService = new NexoAdminService(${JSON.stringify(apiBaseUrl)});

    async function loadDashboardData() {
      try {
        const [dash, rep] = await Promise.all([
          adminService.getDashboard(),
          adminService.getReports()
        ]);
        document.getElementById('loginView').classList.add('hidden');
        document.getElementById('dashboardView').classList.remove('hidden');

        document.getElementById('mTotalUsers').textContent = dash.metrics.totalUsers;
        document.getElementById('mActiveUsers').textContent = dash.metrics.activeUsers + ' ativos / ' + dash.metrics.suspendedUsers + ' suspensos';
        document.getElementById('mWsConns').textContent = dash.metrics.activeWebSocketConnections;
        document.getElementById('mWsStatus').textContent = dash.servicesHealth.websocket.healthy ? 'WebSocket Operacional' : 'Offline';
        document.getElementById('mMongoState').textContent = dash.servicesHealth.mongodb.state.toUpperCase();
        document.getElementById('mUptime').textContent = 'API Uptime: ' + dash.servicesHealth.api.uptimeSeconds + 's';
        document.getElementById('mStorageProvider').textContent = dash.servicesHealth.storage.provider;
        document.getElementById('mMediaBlobs').textContent = dash.metrics.encryptedMediaBlobsInTTL + ' blobs criptografados em TTL';
        document.getElementById('smsProviderStatus').textContent = 'Provedor Atual: ' + dash.servicesHealth.smsProvider.activeProvider;
        document.getElementById('smsProviderSelect').value = dash.servicesHealth.smsProvider.activeProvider;

        const reportsBody = document.getElementById('reportsTableBody');
        if (!rep.reports || rep.reports.length === 0) {
          reportsBody.innerHTML = '<tr><td colspan="6" style="color: var(--muted);">Nenhuma denúncia registrada.</td></tr>';
        } else {
          reportsBody.innerHTML = rep.reports.map(r => \`
            <tr>
              <td>\${new Date(r.createdAt).toLocaleString()}</td>
              <td>\${r.reported?.nexoId || 'N/A'} (\${r.reported?.accountStatus || ''})</td>
              <td>\${r.reasonCategory}</td>
              <td>\${r.userConsentedEvidenceSummary || '-'}</td>
              <td>\${r.state}</td>
              <td>
                <button class="danger" onclick="suspendReported('\${r.id}')">Suspender Conta</button>
              </td>
            </tr>
          \`).join('');
        }

        const eventsBody = document.getElementById('securityEventsBody');
        eventsBody.innerHTML = (dash.recentSecurityEvents || []).map(ev => \`
          <tr>
            <td>\${new Date(ev.createdAt).toLocaleString()}</td>
            <td>\${ev.eventType}</td>
            <td>\${ev.severity.toUpperCase()}</td>
          </tr>
        \`).join('');
      } catch (err) {
        adminService.setToken(null);
        document.getElementById('loginView').classList.remove('hidden');
        document.getElementById('dashboardView').classList.add('hidden');
      }
    }

    window.suspendReported = async function(reportId) {
      await adminService.updateReport(reportId, 'resolved_action_taken', 'Conta suspensa por violação', true);
      await loadDashboardData();
    };

    document.getElementById('loginBtn').addEventListener('click', async () => {
      const errEl = document.getElementById('loginError');
      errEl.classList.add('hidden');
      try {
        const res = await adminService.login(
          document.getElementById('adminUser').value,
          document.getElementById('adminPass').value
        );
        adminService.setToken(res.accessToken);
        await loadDashboardData();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      }
    });

    document.getElementById('refreshBtn').addEventListener('click', loadDashboardData);
    document.getElementById('logoutBtn').addEventListener('click', () => {
      adminService.setToken(null);
      location.reload();
    });
    document.getElementById('saveSmsBtn').addEventListener('click', async () => {
      const provider = document.getElementById('smsProviderSelect').value;
      await adminService.updateSmsProvider(provider);
      await loadDashboardData();
    });

    if (adminService.token) {
      loadDashboardData();
    }
  </script>
</body>
</html>`;
}
