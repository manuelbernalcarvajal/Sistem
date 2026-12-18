let currentTab = 'status';
const levelColor = { 'Bajo': 'var(--ok)', 'Normal': 'var(--warn)', 'Alto': 'var(--err)' };

function switchTab(tab) {
  currentTab = tab;
  ['status', 'history', 'admin'].forEach(t => {
    document.getElementById('view-' + t).classList.toggle('hidden', t !== tab);
    document.getElementById('tab-' + t).classList.toggle('active', t === tab);
  });
  if (tab === 'history') loadHistory();
  if (tab === 'admin') loadAdminNodes();
}

function fmtBytes(b) {
  if (!b || b <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(Math.floor(Math.log(b) / Math.log(1024)), units.length - 1);
  return (b / Math.pow(1024, i)).toFixed(1) + ' ' + units[i];
}

function fmtUptime(sec) {
  if (!sec) return '0m';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return (d > 0 ? d + 'd ' : '') + h + 'h ' + m + 'm';
}

function fmtDate(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  return d.toLocaleString('es-ES', { dateStyle: 'short', timeStyle: 'short' });
}

function escHTML(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function barClass(usedPct) {
  if (usedPct >= 80) return 'bar-fill bar-err';
  if (usedPct >= 50) return 'bar-fill bar-warn';
  return 'bar-fill';
}

async function loadStatus() {
  try {
    const res = await fetch('/api/status', { cache: 'no-store' });
    const payload = await res.json();
    const nodes = payload.nodes || [];

    if (payload.admin_enabled) {
      document.getElementById('tab-admin').classList.remove('hidden');
    }

    let online = 0, offline = 0, updates = 0;
    const reboots = [];
    nodes.forEach(n => {
      if (n.online) online++; else offline++;
      updates += n.pending_updates || 0;
      if (n.reboot_required) {
        reboots.push(n);
      }
    });

    document.getElementById('sum-total').textContent = nodes.length;
    document.getElementById('sum-online').textContent = online;
    document.getElementById('sum-offline').textContent = offline;
    document.getElementById('sum-updates').textContent = updates;
    document.getElementById('last-refresh').textContent = 'Última lectura: ' + new Date().toLocaleTimeString('es-ES');

    const rebootSec = document.getElementById('reboot-section');
    if (reboots.length > 0) {
      rebootSec.classList.remove('hidden');
      document.getElementById('reboot-list').innerHTML = reboots.map(n => {
        const mode = n.auto_reboot_enabled ? 'reinicio automático el sábado' : 'auto-reinicio desactivado (manual)';
        return `<li>• <strong>${escHTML(n.name)}</strong>: ${escHTML(fmtDate(n.reboot_scheduled_at))} (${escHTML(n.timezone || 'UTC')}) — ${mode}</li>`;
      }).join('');
    } else {
      rebootSec.classList.add('hidden');
    }

    const container = document.getElementById('nodes-container');
    if (nodes.length === 0) {
      container.className = '';
      container.innerHTML = `<div class="empty">No hay nodos reportando todavía.<br/><br/>Crea un token en este servidor con <code>sistem-panel token create --name mi-nodo</code> y vincúlalo en el cliente con <code>sistem-agent link</code>.</div>`;
      return;
    }

    container.className = 'grid';
    container.innerHTML = nodes.map(n => {
      const ramPct = n.ram_used_pct || 0;
      const cpuPct = n.cpu_used_pct || 0;
      const diskPct = n.disk_used_pct || 0;
      const badgeCls = !n.online ? 'badge-err' : (n.updating ? 'badge-upd' : 'badge-ok');
      const badgeTxt = !n.online ? 'Offline' : (n.updating ? 'Actualización en proceso' : 'Online');
      return `
        <article class="node-card">
          <div class="node-head">
            <div class="node-name">${escHTML(n.name)}</div>
            <span class="badge ${badgeCls}">${badgeTxt}</span>
          </div>

          <div class="metric">
            <div class="metric-row"><span>Uso de RAM</span><span style="color:${levelColor[n.ram_level] || 'var(--ok)'};font-weight:600">${escHTML(n.ram_level || 'Bajo')}</span></div>
            <div class="bar-bg"><div class="${barClass(ramPct)}" style="width:${ramPct}%"></div></div>
          </div>

          <div class="metric">
            <div class="metric-row"><span>Uso de CPU</span><span style="color:${levelColor[n.cpu_level] || 'var(--ok)'};font-weight:600">${escHTML(n.cpu_level || 'Bajo')}</span></div>
            <div class="bar-bg"><div class="${barClass(cpuPct)}" style="width:${cpuPct}%"></div></div>
          </div>

          <div class="metric">
            <div class="metric-row"><span>Uso de Disco</span><span style="color:${levelColor[n.disk_level] || 'var(--ok)'};font-weight:600">${escHTML(n.disk_level || 'Bajo')}</span></div>
            <div class="bar-bg"><div class="${barClass(diskPct)}" style="width:${diskPct}%"></div></div>
          </div>

          <div class="footer-info">
            <div>Próxima actualización<strong>${escHTML(fmtDate(n.next_update_at))} (${escHTML(n.timezone || 'UTC')})</strong></div>
            <div>Pendientes / Última<strong>${n.pending_updates || 0} paq. · ${escHTML(n.last_update_status || 'sin historial')}</strong></div>
          </div>
        </article>
      `;
    }).join('');
  } catch (e) {
    document.getElementById('last-refresh').textContent = 'Error al cargar estado';
  }
}

function buildSparklineSVG(samples, outages) {
  const w = 320, h = 110, pad = 8;
  if (!samples || samples.length === 0) {
    return `<svg class="spark" viewBox="0 0 ${w} ${h}"><text x="50%" y="55%" text-anchor="middle" fill="#8b9bb4" font-size="12">Sin datos históricos todavía</text></svg>`;
  }
  const now = Date.now();
  const firstTs = new Date(samples[0].ts).getTime();
  const maxStart = now - 30 * 86400 * 1000;
  const start = Math.max(maxStart, Math.min(firstTs, now - 5 * 60 * 1000));
  const span = Math.max(now - start, 1);

  const xFor = (ts) => {
    const t = new Date(ts).getTime();
    const ratio = Math.max(0, Math.min(1, (t - start) / span));
    return pad + ratio * (w - 2 * pad);
  };
  const yFor = (pct) => {
    const clamped = Math.max(0, Math.min(100, pct || 0));
    return h - pad - (clamped / 100) * (h - 2 * pad);
  };

  const poly = (key) => samples.map(s => `${xFor(s.ts).toFixed(1)},${yFor(s[key]).toFixed(1)}`).join(' ');

  const outageMarks = (outages || []).map(o => {
    const x1 = xFor(o.started_at);
    const x2 = Math.max(x1 + 3, xFor(o.ended_at));
    return `<rect x="${x1.toFixed(1)}" y="${pad}" width="${(x2 - x1).toFixed(1)}" height="${h - 2 * pad}" fill="rgba(239,68,68,0.28)" />`;
  }).join('');

  let series = '';
  if (samples.length === 1) {
    const s = samples[0];
    const cx = xFor(s.ts).toFixed(1);
    series = `
      <line x1="${pad}" y1="${yFor(s.ram_pct).toFixed(1)}" x2="${cx}" y2="${yFor(s.ram_pct).toFixed(1)}" stroke="#3b82f6" stroke-width="1.8" stroke-dasharray="3,3" />
      <line x1="${pad}" y1="${yFor(s.cpu_pct).toFixed(1)}" x2="${cx}" y2="${yFor(s.cpu_pct).toFixed(1)}" stroke="#f59e0b" stroke-width="1.8" stroke-dasharray="3,3" />
      <line x1="${pad}" y1="${yFor(s.disk_pct).toFixed(1)}" x2="${cx}" y2="${yFor(s.disk_pct).toFixed(1)}" stroke="#22c55e" stroke-width="1.8" stroke-dasharray="3,3" />
      <circle cx="${cx}" cy="${yFor(s.ram_pct).toFixed(1)}" r="3" fill="#3b82f6" />
      <circle cx="${cx}" cy="${yFor(s.cpu_pct).toFixed(1)}" r="3" fill="#f59e0b" />
      <circle cx="${cx}" cy="${yFor(s.disk_pct).toFixed(1)}" r="3" fill="#22c55e" />`;
  } else {
    series = `
      <polyline fill="none" stroke="#3b82f6" stroke-width="1.8" points="${poly('ram_pct')}" />
      <polyline fill="none" stroke="#f59e0b" stroke-width="1.8" points="${poly('cpu_pct')}" />
      <polyline fill="none" stroke="#22c55e" stroke-width="1.8" points="${poly('disk_pct')}" />`;
  }

  return `
    <svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <line x1="${pad}" y1="${yFor(50)}" x2="${w-pad}" y2="${yFor(50)}" stroke="#263147" stroke-dasharray="3,3" />
      <line x1="${pad}" y1="${yFor(80)}" x2="${w-pad}" y2="${yFor(80)}" stroke="#263147" stroke-dasharray="3,3" />
      ${outageMarks}
      ${series}
    </svg>`;
}

async function loadHistory() {
  const container = document.getElementById('history-container');
  try {
    const res = await fetch('/api/history', { cache: 'no-store' });
    const list = await res.json();
    if (!list || list.length === 0) {
      container.className = '';
      container.innerHTML = `<div class="empty">No hay historial de los últimos 30 días todavía.</div>`;
      return;
    }
    container.className = 'grid';
    container.innerHTML = list.map(item => {
      const outagesCount = (item.outages || []).length;
      return `
        <article class="node-card">
          <div class="node-head">
            <div class="node-name">${escHTML(item.name)}</div>
            <span class="subtitle">${outagesCount} parones (30d)</span>
          </div>
          <div class="chart-box">${buildSparklineSVG(item.samples, item.outages)}</div>
        </article>
      `;
    }).join('');
  } catch (e) {
    container.innerHTML = `<div class="empty">Error cargando histórico.</div>`;
  }
}

async function adminLogin() {
  const pw = document.getElementById('admin-password').value;
  const errEl = document.getElementById('admin-error');
  errEl.textContent = '';
  const res = await fetch('/api/admin/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: pw })
  });
  if (res.status === 429) {
    errEl.textContent = 'Demasiados intentos fallidos. Espera unos minutos.';
    return;
  }
  if (!res.ok) {
    errEl.textContent = 'Contraseña incorrecta.';
    return;
  }
  document.getElementById('admin-password').value = '';
  loadAdminNodes();
}

async function adminLogout() {
  await fetch('/api/admin/logout', { method: 'POST' });
  document.getElementById('admin-data-box').classList.add('hidden');
  document.getElementById('admin-login-box').classList.remove('hidden');
}

async function loadAdminNodes() {
  const res = await fetch('/api/admin/nodes', { cache: 'no-store' });
  if (res.status === 401 || res.status === 404) {
    document.getElementById('admin-data-box').classList.add('hidden');
    document.getElementById('admin-login-box').classList.remove('hidden');
    return;
  }
  const nodes = await res.json();
  document.getElementById('admin-login-box').classList.add('hidden');
  document.getElementById('admin-data-box').classList.remove('hidden');
  document.getElementById('admin-tbody').innerHTML = nodes.map(n => {
    const r = n.report || {};
    return `
      <tr>
        <td><strong>${escHTML(n.name)}</strong></td>
        <td>${escHTML(r.hostname || '-')}</td>
        <td>${escHTML(r.os || '-')} (${escHTML(r.arch || '-')})</td>
        <td>v${escHTML(r.agent_version || '-')}</td>
        <td>${fmtBytes(r.ram_usable_bytes)} / ${fmtBytes(r.ram_total_bytes)}</td>
        <td>${fmtBytes(r.disk_usable_bytes)} / ${fmtBytes(r.disk_total_bytes)}</td>
        <td>${(r.cpu_usage_pct || 0).toFixed(1)}% · ${(r.load_avg_1 || 0).toFixed(2)}</td>
        <td>${fmtUptime(r.uptime_seconds)}</td>
        <td>${r.auto_reboot_enabled ? 'Sí (sáb)' : 'No'}</td>
      </tr>
    `;
  }).join('');
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('tab-status').addEventListener('click', () => switchTab('status'));
  document.getElementById('tab-history').addEventListener('click', () => switchTab('history'));
  document.getElementById('tab-admin').addEventListener('click', () => switchTab('admin'));
  document.getElementById('btn-admin-login').addEventListener('click', adminLogin);
  document.getElementById('btn-admin-logout').addEventListener('click', adminLogout);

  function updateClock() {
    document.getElementById('live-clock').textContent = new Date().toLocaleTimeString('es-ES');
  }
  updateClock();
  setInterval(updateClock, 1000);

  loadStatus();
  setInterval(() => {
    if (currentTab === 'status') loadStatus();
    else if (currentTab === 'history') loadHistory();
    else if (currentTab === 'admin') loadAdminNodes();
  }, 15000);
});
