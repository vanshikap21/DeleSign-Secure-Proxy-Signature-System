/* ============================================================
   utils.js  —  Shared utility functions for all pages
   ============================================================ */

const API = '';   // Flask serves frontend and backend on same origin

/* ── Toast Notifications ─────────────────────────────────── */

function showToast(message, type = 'info') {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'toast-container';
    document.body.appendChild(container);
  }
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  requestAnimationFrame(() => { requestAnimationFrame(() => toast.classList.add('show')); });
  setTimeout(() => {
    toast.classList.remove('show');
    setTimeout(() => toast.remove(), 350);
  }, 3500);
}

/* ── Session / Auth ──────────────────────────────────────── */

async function getSession() {
  try {
    const res = await fetch('/api/me');
    if (!res.ok) return null;
    return await res.json();
  } catch { return null; }
}

async function requireAuth(allowedRoles = null) {
  const user = await getSession();
  if (!user) { window.location.href = '/login.html'; return null; }
  if (allowedRoles && !allowedRoles.includes(user.role)) {
    window.location.href = '/dashboard.html';
    return null;
  }
  return user;
}

async function logout() {
  await fetch('/api/logout', { method: 'POST' });
  window.location.href = '/login.html';
}

/* ── Navbar Builder ──────────────────────────────────────── */

function buildNavbar(user, activePage = '') {
  const container = document.getElementById('navbar');
  if (!container) return;

  const links = [
    { href: '/dashboard.html', label: 'Dashboard', icon: '🏠', page: 'dashboard' },
  ];

  if (user.role === 'original_signer') {
    links.push({ href: '/delegation.html', label: 'Delegations', icon: '📜', page: 'delegation' });
    links.push({ href: '/upload.html',     label: 'Upload',      icon: '📤', page: 'upload' });
  }
  if (user.role === 'proxy_signer') {
    links.push({ href: '/sign.html',       label: 'Sign',        icon: '✍️',  page: 'sign' });
  }
  links.push({ href: '/verify.html', label: 'Verify', icon: '🔍', page: 'verify' });

  container.innerHTML = `
    <nav class="navbar">
      <div class="navbar-inner">
        <a class="navbar-brand" href="/dashboard.html">
          <span>🔐</span> ProxySign
        </a>
        <div class="nav-links">
          ${links.map(l => `
            <a href="${l.href}" class="${activePage === l.page ? 'active' : ''}">
              ${l.icon} <span>${l.label}</span>
            </a>`).join('')}
        </div>
        <div class="nav-user">
          <div>
            <strong>${escHtml(user.name)}</strong><br>
            <span>${formatRole(user.role)}</span>
          </div>
          <button class="btn-logout" onclick="logout()">Logout</button>
        </div>
      </div>
    </nav>`;
}

/* ── Helpers ─────────────────────────────────────────────── */

function escHtml(str) {
  const d = document.createElement('div');
  d.appendChild(document.createTextNode(str));
  return d.innerHTML;
}

function formatRole(role) {
  return role === 'original_signer' ? '🧑‍💼 Original Signer'
       : role === 'proxy_signer'    ? '🤝 Proxy Signer'
       : role;
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
}

function statusBadge(status) {
  const map = {
    ACTIVE:  'badge-success',
    REVOKED: 'badge-danger',
    EXPIRED: 'badge-warning',
  };
  return `<span class="badge ${map[status] || 'badge-info'}">${status}</span>`;
}

function setLoading(btn, loading, label = 'Submit') {
  if (loading) {
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Processing…`;
  } else {
    btn.disabled = false;
    btn.textContent = label;
  }
}

function showAlert(containerId, message, type = 'info') {
  const icons = { success: '✅', danger: '❌', warning: '⚠️', info: 'ℹ️' };
  const el = document.getElementById(containerId);
  if (!el) return;
  el.innerHTML = `
    <div class="alert alert-${type}">
      <span class="alert-icon">${icons[type]}</span>
      <span>${message}</span>
    </div>`;
}

function clearAlert(containerId) {
  const el = document.getElementById(containerId);
  if (el) el.innerHTML = '';
}
