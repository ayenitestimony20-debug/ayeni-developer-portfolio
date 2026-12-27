'use strict';

const state = { token: null, user: null, latest: null };
const byId = (id) => document.getElementById(id);

function setText(id, value) { byId(id).textContent = String(value); }

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set('Accept', 'application/json');
  if (options.body) headers.set('Content-Type', 'application/json');
  if (state.token) headers.set('Authorization', `Bearer ${state.token}`);
  const response = await fetch(path, { ...options, headers, cache: 'no-store' });
  const body = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    const message = body && typeof body.detail === 'string' ? body.detail : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return body;
}

function showDashboard(user) {
  state.user = user;
  state.latest = null;
  byId('results-list').replaceChildren();
  byId('history-list').replaceChildren();
  byId('empty-state').classList.remove('hidden');
  setText('metric-runs', '—');
  setText('metric-total', '—');
  setText('metric-passed', '—');
  setText('metric-failed', '—');
  setText('latest-run-label', 'No run yet');
  byId('login-panel').classList.add('hidden');
  byId('dashboard').classList.remove('hidden');
  byId('logout-button').classList.remove('hidden');
  setText('welcome-copy', `${user.display_name} · ${user.role} · ${user.tenant_id}`);
  byId('run-button').disabled = user.role !== 'admin';
  if (user.role !== 'admin') {
    setText('run-message', 'This account can inspect its workspace data. Administrator access is required for security-run history.');
    setText('metric-runs', 'Restricted');
    const history = byId('history-list');
    history.replaceChildren();
    const note = document.createElement('p');
    note.className = 'muted';
    note.textContent = 'Security-run history is restricted to administrators.';
    history.append(note);
    return;
  }
  loadHistory();
}

function renderResults(report) {
  state.latest = report;
  const { total, passed, failed } = report.summary;
  setText('metric-total', total);
  setText('metric-passed', passed);
  setText('metric-failed', failed);
  setText('latest-run-label', `${report.id} · ${new Date(report.created_at).toLocaleString()}`);
  byId('empty-state').classList.add('hidden');
  const list = byId('results-list');
  list.replaceChildren();
  for (const result of report.results) {
    const article = document.createElement('article');
    article.className = 'result-card';
    const top = document.createElement('div');
    top.className = 'result-card-top';
    const meta = document.createElement('div');
    meta.className = 'result-meta';
    for (const label of [result.id, result.owasp, result.severity]) {
      const span = document.createElement('span');
      span.textContent = label;
      meta.append(span);
    }
    const status = document.createElement('span');
    status.className = `status-chip ${result.status === 'PASS' ? 'status-pass' : 'status-fail'}`;
    status.textContent = result.status;
    top.append(meta, status);
    const title = document.createElement('h3');
    title.textContent = result.title;
    const note = document.createElement('p');
    note.textContent = `Vulnerable route: HTTP ${result.vulnerable_status} · Secure route: HTTP ${result.secure_status}`;
    const details = document.createElement('details');
    details.className = 'result-details';
    const summary = document.createElement('summary');
    summary.textContent = 'Evidence and remediation';
    const evidence = document.createElement('p');
    const evidenceLabel = document.createElement('strong');
    evidenceLabel.textContent = 'Evidence: ';
    evidence.append(evidenceLabel, document.createTextNode(result.evidence));
    const remediation = document.createElement('p');
    const remediationLabel = document.createElement('strong');
    remediationLabel.textContent = 'Remediation: ';
    remediation.append(remediationLabel, document.createTextNode(result.remediation));
    details.append(summary, evidence, remediation);
    article.append(top, title, note, details);
    list.append(article);
  }
}

async function loadHistory() {
  try {
    const data = await api('/api/v1/security/runs');
    setText('metric-runs', data.items.length);
    const history = byId('history-list');
    history.replaceChildren();
    if (!data.items.length) {
      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = 'No saved verification runs.';
      history.append(p);
      return;
    }
    for (const run of data.items) {
      const row = document.createElement('div');
      row.className = 'history-row';
      const left = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = run.id;
      const date = document.createElement('small');
      date.textContent = new Date(run.created_at).toLocaleString();
      left.append(title, date);
      const right = document.createElement('span');
      right.className = 'status-chip status-pass';
      right.textContent = `${run.summary.passed}/${run.summary.total} passed`;
      row.append(left, right);
      row.addEventListener('click', () => renderResults(run));
      row.tabIndex = 0;
      row.setAttribute('role', 'button');
      row.setAttribute('aria-label', `View run ${run.id}`);
      row.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); renderResults(run); }
      });
      history.append(row);
    }
  } catch (error) {
    setText('run-message', error.message);
  }
}

byId('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector('button[type="submit"]');
  button.disabled = true;
  setText('login-error', '');
  try {
    const credentials = {
      email: byId('email').value.trim(),
      password: byId('password').value,
    };
    const response = await api('/api/v1/auth/login', { method: 'POST', body: JSON.stringify(credentials) });
    state.token = response.access_token;
    const user = await api('/api/v1/me');
    showDashboard(user);
  } catch (error) {
    state.token = null;
    setText('login-error', error.message);
  } finally {
    button.disabled = false;
  }
});

byId('run-button').addEventListener('click', async () => {
  const button = byId('run-button');
  button.disabled = true;
  setText('run-message', 'Running controlled local API checks…');
  try {
    const report = await api('/api/v1/security/runs', { method: 'POST', body: '{}' });
    renderResults(report);
    setText('run-message', `${report.summary.passed} of ${report.summary.total} checks passed. ${report.scope}`);
    await loadHistory();
  } catch (error) {
    setText('run-message', error.message);
  } finally {
    button.disabled = state.user?.role !== 'admin';
  }
});

byId('logout-button').addEventListener('click', () => {
  state.token = null;
  state.user = null;
  state.latest = null;
  byId('dashboard').classList.add('hidden');
  byId('login-panel').classList.remove('hidden');
  byId('logout-button').classList.add('hidden');
  byId('results-list').replaceChildren();
  byId('history-list').replaceChildren();
  byId('empty-state').classList.remove('hidden');
  setText('run-message', '');
  setText('metric-total', '—');
  setText('metric-passed', '—');
  setText('metric-failed', '—');
  setText('metric-runs', '—');
  byId('password').value = '';
  byId('email').focus();
});

for (const button of document.querySelectorAll('[data-account]')) {
  button.addEventListener('click', () => {
    const admin = button.dataset.account === 'admin';
    byId('email').value = admin ? 'admin@example.com' : 'analyst@example.com';
    byId('password').value = admin ? 'AdminOnly!2026' : 'MemberOnly!2026';
    byId('password').focus();
  });
}
