let currentTab = 'status';
let historyOffsetDays = 0; // 0 = last 72h, max 27 (covers 30d window)
let cachedAdminLogs = [];
let cachedAdminVulns = [];
let vulnPage = 0;
let vulnShowAll = false;
const levelColor = { 'Bajo': 'var(--ok)', 'Normal': 'var(--warn)', 'Alto': 'var(--err)' };

function switchTab(tab) {
  currentTab = tab;
  ['status', 'history', 'admin'].forEach(t => {
    document.getElementById('view-' + t).classList.toggle('hidden', t !== tab);
    document.getElementById('tab-' + t).classList.toggle('active', t === tab);
  });
  if (tab === 'history') loadHistory();
  if (tab === 'admin') {
    loadAdminNodes();
    loadAdminVulns();
    loadAdminLogs();
  }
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

function fmtAgo(iso) {
  if (!iso) return '-';
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (sec < 60) return `hace ${sec}s`;
  if (sec < 3600) return `hace ${Math.floor(sec / 60)}m`;
  return `hace ${Math.floor(sec / 3600)}h`;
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

function buildWindowSVG(samples, outages, startMs, endMs) {
  const w = 320, h = 120, pad = 10;
  const span = Math.max(endMs - startMs, 1);

  const inWindow = (samples || []).filter(s => {
    const t = new Date(s.ts).getTime();
    return t >= startMs && t <= endMs;
  });
  const winOutages = (outages || []).filter(o => {
    const t1 = new Date(o.started_at).getTime();
    const t2 = new Date(o.ended_at).getTime();
    return t2 >= startMs && t1 <= endMs;
  });

  if (inWindow.length === 0) {
    return `<svg class="spark" viewBox="0 0 ${w} ${h}"><text x="50%" y="55%" text-anchor="middle" fill="#8b9bb4" font-size="12">Sin datos en esta ventana de 72h</text></svg>`;
  }

  const xFor = (ts) => {
    const t = new Date(ts).getTime();
    const ratio = Math.max(0, Math.min(1, (t - startMs) / span));
    return pad + ratio * (w - 2 * pad);
  };
  const yFor = (pct) => {
    const clamped = Math.max(0, Math.min(100, pct || 0));
    return h - pad - (clamped / 100) * (h - 2 * pad);
  };

  const poly = (key) => inWindow.map(s => `${xFor(s.ts).toFixed(1)},${yFor(s[key]).toFixed(1)}`).join(' ');

  const day1 = startMs + 24 * 3600 * 1000;
  const day2 = startMs + 48 * 3600 * 1000;
  const xDay1 = pad + ((day1 - startMs) / span) * (w - 2 * pad);
  const xDay2 = pad + ((day2 - startMs) / span) * (w - 2 * pad);

  const outageMarks = winOutages.map(o => {
    const x1 = xFor(o.started_at);
    const x2 = Math.max(x1 + 3, xFor(o.ended_at));
    return `<rect x="${x1.toFixed(1)}" y="${pad}" width="${(x2 - x1).toFixed(1)}" height="${h - 2 * pad}" fill="rgba(239,68,68,0.28)" />`;
  }).join('');

  let series = '';
  if (inWindow.length === 1) {
    const s = inWindow[0];
    const cx = xFor(s.ts).toFixed(1);
    series = `
      <circle cx="${cx}" cy="${yFor(s.ram_pct).toFixed(1)}" r="3.5" fill="#3b82f6" />
      <circle cx="${cx}" cy="${yFor(s.cpu_pct).toFixed(1)}" r="3.5" fill="#f59e0b" />
      <circle cx="${cx}" cy="${yFor(s.disk_pct).toFixed(1)}" r="3.5" fill="#22c55e" />`;
  } else {
    series = `
      <polyline fill="none" stroke="#3b82f6" stroke-width="1.8" points="${poly('ram_pct')}" />
      <polyline fill="none" stroke="#f59e0b" stroke-width="1.8" points="${poly('cpu_pct')}" />
      <polyline fill="none" stroke="#22c55e" stroke-width="1.8" points="${poly('disk_pct')}" />`;
  }

  return `
    <svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <line x1="${xDay1.toFixed(1)}" y1="${pad}" x2="${xDay1.toFixed(1)}" y2="${h-pad}" stroke="#1f293d" />
      <line x1="${xDay2.toFixed(1)}" y1="${pad}" x2="${xDay2.toFixed(1)}" y2="${h-pad}" stroke="#1f293d" />
      <line x1="${pad}" y1="${yFor(50)}" x2="${w-pad}" y2="${yFor(50)}" stroke="#263147" stroke-dasharray="3,3" />
      <line x1="${pad}" y1="${yFor(80)}" x2="${w-pad}" y2="${yFor(80)}" stroke="#263147" stroke-dasharray="3,3" />
      ${outageMarks}
      ${series}
    </svg>`;
}

async function loadHistory() {
  const container = document.getElementById('history-container');
  const endMs = Date.now() - historyOffsetDays * 86400 * 1000;
  const startMs = endMs - 72 * 3600 * 1000;

  document.getElementById('history-range').textContent =
    `${fmtDate(new Date(startMs).toISOString())} – ${fmtDate(new Date(endMs).toISOString())}`;
  document.getElementById('btn-hist-next').disabled = historyOffsetDays <= 0;
  document.getElementById('btn-hist-now').disabled = historyOffsetDays <= 0;
  document.getElementById('btn-hist-prev').disabled = historyOffsetDays >= 27;

  try {
    const res = await fetch('/api/history', { cache: 'no-store' });
    const list = await res.json();
    if (!list || list.length === 0) {
      container.className = '';
      container.innerHTML = `<div class="empty">No hay historial todavía.</div>`;
      return;
    }
    container.className = 'grid';
    container.innerHTML = list.map(item => {
      const winOutages = (item.outages || []).filter(o => {
        const t1 = new Date(o.started_at).getTime();
        const t2 = new Date(o.ended_at).getTime();
        return t2 >= startMs && t1 <= endMs;
      }).length;
      const samples = item.samples || [];
      const last = samples.length > 0 ? samples[samples.length - 1] : null;
      const summary = last ? `Último: RAM ${last.ram_pct}% · CPU ${last.cpu_pct}% · Disco ${last.disk_pct}%` : 'Sin muestras';
      return `
        <article class="node-card">
          <div class="node-head">
            <div class="node-name">${escHTML(item.name)}</div>
            <span class="subtitle">${winOutages} parones (72h)</span>
          </div>
          <div class="chart-box">${buildWindowSVG(item.samples, item.outages, startMs, endMs)}</div>
          <div class="subtitle">${escHTML(summary)}</div>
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
  loadAdminVulns();
  loadAdminLogs();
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

  let ramFree = 0, ramTot = 0, diskFree = 0, diskTot = 0, pendingTot = 0;
  nodes.forEach(n => {
    const r = n.report || {};
    ramFree += r.ram_usable_bytes || 0;
    ramTot += r.ram_total_bytes || 0;
    diskFree += r.disk_usable_bytes || 0;
    diskTot += r.disk_total_bytes || 0;
    pendingTot += r.pending_updates || 0;
  });

  document.getElementById('adm-ram-total').textContent = `${fmtBytes(ramFree)} / ${fmtBytes(ramTot)}`;
  document.getElementById('adm-disk-total').textContent = `${fmtBytes(diskFree)} / ${fmtBytes(diskTot)}`;
  document.getElementById('adm-pending-total').textContent = pendingTot;

  document.getElementById('admin-tbody').innerHTML = nodes.map(n => {
    const r = n.report || {};
    const autoReb = `Auto-reinicio: ${r.auto_reboot_enabled ? 'Sí' : 'No'}`;
    const reb = r.reboot_required ? ' · Reinicio pendiente' : '';
    return `
      <tr>
        <td><strong>${escHTML(n.name)}</strong></td>
        <td>${escHTML(r.hostname || '-')}</td>
        <td>${escHTML(r.os || '-')} (${escHTML(r.arch || '-')})</td>
        <td>v${escHTML(r.agent_version || '-')}</td>
        <td>${fmtBytes(r.ram_usable_bytes)} / ${fmtBytes(r.ram_total_bytes)}</td>
        <td>${fmtBytes(r.disk_usable_bytes)} / ${fmtBytes(r.disk_total_bytes)}</td>
        <td>${(r.cpu_usage_pct || 0).toFixed(1)}% · ${(r.load_avg_1 || 0).toFixed(2)} / ${(r.load_avg_5 || 0).toFixed(2)} / ${(r.load_avg_15 || 0).toFixed(2)}</td>
        <td>${fmtUptime(r.uptime_seconds)}</td>
        <td>${escHTML(fmtAgo(n.last_seen_at))}</td>
        <td>${r.pending_updates || 0} paq. · ${autoReb}${escHTML(reb)}</td>
        <td>${escHTML(fmtDate(r.last_update_at))} · ${escHTML(r.last_update_status || 'sin historial')}</td>
      </tr>
    `;
  }).join('');
}

function renderAdminLogs() {
  const nodeFilter = document.getElementById('log-filter-node').value;
  const lvlFilter = document.getElementById('log-filter-level').value;
  const container = document.getElementById('admin-logs-list');

  const filtered = cachedAdminLogs.filter(l => {
    if (nodeFilter && l.node !== nodeFilter) return false;
    if (lvlFilter && l.level !== lvlFilter) return false;
    return true;
  });

  if (filtered.length === 0) {
    container.innerHTML = `<div class="subtitle" style="padding:0.75rem">No hay logs en las últimas 24h con ese filtro.</div>`;
    return;
  }

  container.innerHTML = filtered.slice(0, 300).map(l => {
    const cls = l.level === 'ERROR' ? 'badge-err' : (l.level === 'WARN' ? 'badge-upd' : 'badge-info');
    return `
      <div class="log-row">
        <span class="log-ts">${escHTML(fmtDate(l.ts))}</span>
        <span class="badge ${cls}">${escHTML(l.level)}</span>
        <span class="log-node">${escHTML(l.node)}</span>
        <span class="log-src">[${escHTML(l.source)}]</span>
        <span class="log-msg">${escHTML(l.message)}</span>
      </div>
    `;
  }).join('');
}

function renderAdminVulns() {
  const nodeFilter = document.getElementById('vuln-filter-node').value;
  const sevFilter = document.getElementById('vuln-filter-sev').value;
  const tbody = document.getElementById('admin-vulns-tbody');
  const countEl = document.getElementById('admin-vulns-count');
  const pageInfo = document.getElementById('vuln-page-info');
  const prevBtn = document.getElementById('btn-vuln-prev');
  const nextBtn = document.getElementById('btn-vuln-next');
  const allBtn = document.getElementById('btn-vuln-all');

  const filtered = cachedAdminVulns.filter(v => {
    if (nodeFilter && v.node !== nodeFilter) return false;
    if (sevFilter === 'KEV' && !v.in_cisa_kev) return false;
    if (sevFilter && sevFilter !== 'KEV' && v.severity !== sevFilter) return false;
    return true;
  });

  const pageSize = 50;
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  if (vulnPage >= totalPages) vulnPage = totalPages - 1;
  if (vulnPage < 0) vulnPage = 0;

  const slice = vulnShowAll ? filtered : filtered.slice(vulnPage * pageSize, (vulnPage + 1) * pageSize);

  countEl.textContent = `${filtered.length} hallazgos` + (filtered.length !== cachedAdminVulns.length ? ` (de ${cachedAdminVulns.length} totales)` : '');
  allBtn.textContent = vulnShowAll ? 'Paginar (50)' : 'Ver todas';
  if (vulnShowAll) {
    pageInfo.textContent = `Mostrando todas (${filtered.length})`;
    prevBtn.disabled = true;
    nextBtn.disabled = true;
  } else {
    pageInfo.textContent = `Página ${vulnPage + 1} de ${totalPages}`;
    prevBtn.disabled = vulnPage <= 0;
    nextBtn.disabled = vulnPage >= totalPages - 1;
  }

  if (slice.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="subtitle">Sin vulnerabilidades activas con ese filtro.</td></tr>`;
    return;
  }

  tbody.innerHTML = slice.map(v => {
    const sevCls = v.severity === 'CRITICAL' || v.severity === 'HIGH' ? 'badge-err' : (v.severity === 'MEDIUM' ? 'badge-upd' : 'badge-info');
    const actionTxt = v.urgent ? 'Parcheo urgente' : (v.fix_available === false ? 'Sin parche en distro' : 'Turno nocturno');
    return `
      <tr>
        <td><strong>${escHTML(v.node)}</strong></td>
        <td><code>${escHTML(v.package)}</code></td>
        <td>${escHTML(v.version)}</td>
        <td>${escHTML(v.vuln_id)}</td>
        <td><span class="badge ${sevCls}">${escHTML(v.severity)}</span></td>
        <td>${v.in_cisa_kev ? '<span class="badge badge-err">SÍ (KEV)</span>' : 'No'}</td>
        <td>${actionTxt}</td>
      </tr>
    `;
  }).join('');
}

async function loadAdminVulns() {
  const res = await fetch('/api/admin/vulns', { cache: 'no-store' });
  if (!res.ok) return;
  cachedAdminVulns = (await res.json()) || [];

  const counts = {};
  cachedAdminVulns.forEach(v => { counts[v.node] = (counts[v.node] || 0) + 1; });
  const uniqueNodes = Object.keys(counts).sort();

  const nodeSelect = document.getElementById('vuln-filter-node');
  const prev = nodeSelect.value;
  nodeSelect.innerHTML = `<option value="">Todos los nodos</option>` +
    uniqueNodes.map(n => `<option value="${escHTML(n)}">${escHTML(n)} (${counts[n]})</option>`).join('');
  if (uniqueNodes.includes(prev)) nodeSelect.value = prev;

  const summaryEl = document.getElementById('admin-vulns-summary');
  if (uniqueNodes.length === 0) {
    summaryEl.innerHTML = '';
  } else {
    summaryEl.innerHTML = uniqueNodes.map(n => {
      const active = nodeSelect.value === n ? 'active' : '';
      return `<button type="button" class="tab-btn ${active}" data-vuln-node="${escHTML(n)}">${escHTML(n)}: ${counts[n]}</button>`;
    }).join('');
    summaryEl.querySelectorAll('button[data-vuln-node]').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-vuln-node');
        nodeSelect.value = nodeSelect.value === target ? '' : target;
        vulnPage = 0;
        renderAdminVulns();
        summaryEl.querySelectorAll('button[data-vuln-node]').forEach(b => {
          b.classList.toggle('active', b.getAttribute('data-vuln-node') === nodeSelect.value);
        });
      });
    });
  }

  renderAdminVulns();
}

async function loadAdminLogs() {
  const res = await fetch('/api/admin/logs', { cache: 'no-store' });
  if (!res.ok) return;
  cachedAdminLogs = (await res.json()) || [];

  const nodeSelect = document.getElementById('log-filter-node');
  const prev = nodeSelect.value;
  const uniqueNodes = [...new Set(cachedAdminLogs.map(l => l.node))].sort();
  nodeSelect.innerHTML = `<option value="">Todos los nodos</option>` +
    uniqueNodes.map(n => `<option value="${escHTML(n)}">${escHTML(n)}</option>`).join('');
  if (uniqueNodes.includes(prev)) nodeSelect.value = prev;

  renderAdminLogs();
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('tab-status').addEventListener('click', () => switchTab('status'));
  document.getElementById('tab-history').addEventListener('click', () => switchTab('history'));
  document.getElementById('tab-admin').addEventListener('click', () => switchTab('admin'));

  document.getElementById('btn-hist-prev').addEventListener('click', () => {
    if (historyOffsetDays < 27) {
      historyOffsetDays = Math.min(27, historyOffsetDays + 3);
      loadHistory();
    }
  });
  document.getElementById('btn-hist-next').addEventListener('click', () => {
    if (historyOffsetDays > 0) {
      historyOffsetDays = Math.max(0, historyOffsetDays - 3);
      loadHistory();
    }
  });
  document.getElementById('btn-hist-now').addEventListener('click', () => {
    historyOffsetDays = 0;
    loadHistory();
  });

  document.getElementById('btn-admin-login').addEventListener('click', adminLogin);
  document.getElementById('btn-admin-logout').addEventListener('click', adminLogout);
  document.getElementById('btn-admin-refresh').addEventListener('click', () => {
    loadAdminNodes();
    loadAdminVulns();
    loadAdminLogs();
  });
  document.getElementById('log-filter-node').addEventListener('change', renderAdminLogs);
  document.getElementById('log-filter-level').addEventListener('change', renderAdminLogs);

  document.getElementById('vuln-filter-node').addEventListener('change', () => {
    vulnPage = 0;
    renderAdminVulns();
  });
  document.getElementById('vuln-filter-sev').addEventListener('change', () => {
    vulnPage = 0;
    renderAdminVulns();
  });
  document.getElementById('btn-vuln-prev').addEventListener('click', () => {
    if (vulnPage > 0) {
      vulnPage--;
      renderAdminVulns();
    }
  });
  document.getElementById('btn-vuln-next').addEventListener('click', () => {
    vulnPage++;
    renderAdminVulns();
  });
  document.getElementById('btn-vuln-all').addEventListener('click', () => {
    vulnShowAll = !vulnShowAll;
    vulnPage = 0;
    renderAdminVulns();
  });

  function updateClock() {
    document.getElementById('live-clock').textContent = new Date().toLocaleTimeString('es-ES');
  }
  updateClock();
  setInterval(updateClock, 1000);

  loadStatus();
  setInterval(() => {
    if (currentTab === 'status') loadStatus();
    else if (currentTab === 'history') loadHistory();
    else if (currentTab === 'admin') {
      loadAdminNodes();
      loadAdminVulns();
      loadAdminLogs();
    }
  }, 15000);
});
