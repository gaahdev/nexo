export const ADMIN_API_CLIENT_SCRIPT = `
class NexoAdminService {
  constructor(baseUrl) {
    this.baseUrl = baseUrl || 'http://localhost:4000';
    this.token = sessionStorage.getItem('nexo_admin_jwt') || null;
  }

  setToken(token) {
    this.token = token;
    if (token) {
      sessionStorage.setItem('nexo_admin_jwt', token);
    } else {
      sessionStorage.removeItem('nexo_admin_jwt');
    }
  }

  async request(path, options = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
    const res = await fetch(this.baseUrl + path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || 'Admin API Error');
    return data;
  }

  login(username, password) {
    return this.request('/api/admin/login', {
      method: 'POST',
      body: { username, password },
    });
  }

  getDashboard() {
    return this.request('/api/admin/dashboard');
  }

  getReports() {
    return this.request('/api/admin/reports');
  }

  updateReport(reportId, state, adminNotes, suspendReportedAccount) {
    return this.request('/api/admin/reports/' + encodeURIComponent(reportId), {
      method: 'PUT',
      body: { state, adminNotes, suspendReportedAccount },
    });
  }

  updateSmsProvider(provider) {
    return this.request('/api/admin/settings/sms-provider', {
      method: 'PUT',
      body: { provider },
    });
  }
}
`;
