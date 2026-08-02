'use strict';

const INTENT_COLORS = {
  reconnaissance:      '#ff5252',
  credential_harvesting:'#ef5350',
  malware_deployment:  '#e53935',
  lateral_movement:    '#b71c1c',
  cryptomining:        '#4caf50',
  bot_enrollment:      '#e53935',
  unknown:             '#8a8a8a',
};

const SEVERITY_ORDER = ['critical','high','medium','low'];

// MITRE technique IDs look like "T1110" or "T1110.003" (sub-technique);
// attack.mitre.org uses "/techniques/T1110/003/" for sub-techniques.
function mitreTechniqueUrl(tid) {
  const m = /^T(\d+)(?:\.(\d+))?$/.exec(tid || '');
  if (!m) return 'https://attack.mitre.org/techniques/';
  return m[2] ? `https://attack.mitre.org/techniques/T${m[1]}/${m[2]}/` : `https://attack.mitre.org/techniques/T${m[1]}/`;
}

let _fullIocs = [];

async function loadIntel() {
  const btn = document.getElementById('intel-refresh-btn');
  const icon = btn?.querySelector('i');
  if (icon) icon.classList.add('fa-spin');
  try {
    const data = await fetch('/api/intel').then(r => r.json()).catch(() => ({}));
    renderKPIs(data.summary || {});
    _fullIocs = data.iocs || [];
    filterIocTable();
    renderCountries(data.top_countries || []);
    renderPorts(data.top_ports || []);
    renderAttackDist(data.attack_type_dist || []);
    renderDashTopCountries(data.top_countries || []);
  } finally {
    if (icon) icon.classList.remove('fa-spin');
  }
}

function filterIocTable() {
  const q = (document.getElementById('intel-ioc-search')?.value || '').trim().toLowerCase();
  const iocs = q
    ? _fullIocs.filter(i => (i.ip||'').toLowerCase().includes(q) || (i.intent||'').toLowerCase().includes(q) || (i.country||'').toLowerCase().includes(q))
    : _fullIocs;
  renderIOCTable(iocs);
}

function exportIocCsv() {
  const rows = [['IP', 'Threat Score', 'Intent', 'Tier', 'Country', 'Sessions', 'TTPs', 'Escalated Monitoring']];
  _fullIocs.forEach(i => rows.push([i.ip, i.threat_score||0, i.intent||'', i.tier||'', i.country||'', i.session_count||0, i.ttp_count||0, i.escalated_monitoring?'yes':'no']));
  const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g,'""')}"`).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `neurotrap-iocs-${new Date().toISOString().slice(0,10)}.csv`;
  document.body.appendChild(a); a.click(); a.remove();
  URL.revokeObjectURL(url);
}

// ── MITRE ATT&CK section ─────────────────────────────────────────────────────

async function loadMitre() {
  const heatmapEl = document.getElementById('mitre-heatmap');
  const listEl    = document.getElementById('mitre-technique-list');
  if (heatmapEl) heatmapEl.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-circle-notch fa-spin"></i>Loading…</div>';
  if (listEl)    listEl.innerHTML    = '<div class="feed-empty"><i class="fa-solid fa-circle-notch fa-spin"></i>Loading…</div>';

  const d = await fetch('/api/attackers?limit=500').then(r => r.json()).catch(() => ({}));
  const attackers = d.attackers || [];
  renderMitreHeatmap(attackers);
}

// ── KPIs ──────────────────────────────────────────────────────────────────────

function renderKPIs(s) {
  if (window.setKpi && s.total_iocs != null) window.setKpi('intel-kpi-iocs', s.total_iocs);
  else setText('intel-kpi-iocs', s.total_iocs ?? '—');
  if (window.setKpi && s.countries_seen != null) window.setKpi('intel-kpi-countries', s.countries_seen);
  else setText('intel-kpi-countries', s.countries_seen ?? '—');
  setText('intel-kpi-top', s.top_threat ?? '—');
}

// ── IOC Table ─────────────────────────────────────────────────────────────────

function renderIOCTable(iocs) {
  const tbody = document.getElementById('intel-ioc-tbody');
  if (!tbody) return;
  if (!iocs.length) {
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--t4);padding:28px">No IOCs collected yet</td></tr>';
    return;
  }
  tbody.innerHTML = iocs.slice(0, 30).map(ioc => {
    const color = INTENT_COLORS[ioc.intent] || INTENT_COLORS.unknown;
    const score = ioc.threat_score || 0;
    const scoreColor = score >= 70 ? '#e53935' : score >= 40 ? '#ef5350' : '#8a8a8a';
    const monitoring = ioc.escalated_monitoring
      ? '<span style="color:#448AFF;font-size:10px;font-weight:700"><i class="fa-solid fa-eye"></i> ESCALATED</span>'
      : '<span style="color:var(--t4);font-size:10px">Standard</span>';
    return `<tr>
      <td style="font-family:var(--font-mono);color:var(--accent)">${ioc.ip}</td>
      <td><span style="color:${scoreColor};font-weight:700">${score}</span></td>
      <td><span style="color:${color};font-size:10px;font-weight:600;text-transform:uppercase">${(ioc.intent||'unknown').replace(/_/g,' ')}</span></td>
      <td style="color:var(--t3)">${ioc.country || '—'}</td>
      <td style="color:var(--t3)">${ioc.session_count || 0}</td>
      <td style="color:var(--t3)">${ioc.ttp_count || 0}</td>
      <td>${monitoring}</td>
    </tr>`;
  }).join('');
}

// ── Country Breakdown ─────────────────────────────────────────────────────────

function renderCountries(countries) {
  const el = document.getElementById('intel-countries');
  if (!el) return;
  if (!countries.length) {
    el.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-globe"></i>No data yet</div>';
    return;
  }
  const max = countries[0]?.count || 1;
  el.style.maxHeight = '480px';
  el.style.overflowY = 'auto';
  el.innerHTML = countries.map((c, i) => {
    const pct   = Math.round((c.count / max) * 100);
    const color = i === 0 ? '#e53935' : i === 1 ? '#ef5350' : i === 2 ? '#b71c1c' : i < 5 ? '#e53935' : '#707070';
    const ips   = c.ip_count ? `<span style="color:var(--t4);font-size:10px;margin-left:4px">${c.ip_count} IP${c.ip_count>1?'s':''}</span>` : '';
    const geo   = (typeof TMAP_COUNTRY_BY_NAME !== 'undefined') ? TMAP_COUNTRY_BY_NAME[String(c.country||'').toLowerCase()] : null;
    const flag  = geo && typeof tmapFlag === 'function' ? tmapFlag(geo.code) + ' ' : '';
    return `<div style="display:flex;align-items:center;gap:10px;padding:6px 0;border-bottom:1px solid var(--border)">
      <span style="color:${color};font-weight:700;font-size:11px;width:18px;text-align:right">${i+1}</span>
      <span style="flex:1;color:var(--text);font-size:12px">${flag}${c.country}${ips}</span>
      <div style="width:90px;height:5px;background:var(--border2);border-radius:3px;overflow:hidden">
        <div style="height:100%;width:${pct}%;background:${color};border-radius:3px"></div>
      </div>
      <span style="color:${color};font-size:11px;font-weight:600;width:42px;text-align:right">${c.count.toLocaleString()}</span>
    </div>`;
  }).join('');
}

// ── Top Ports ────────────────────────────────────────────────────────────────

const PORT_NAMES = { 22:'SSH', 23:'Telnet', 21:'FTP', 80:'HTTP', 443:'HTTPS',
  3306:'MySQL', 3389:'RDP', 5900:'VNC', 1433:'MSSQL', 445:'SMB',
  2222:'SSH-HC', 2323:'Telnet-HC', 8080:'HTTP-alt', 8443:'HTTPS-alt' };

function renderPorts(ports) {
  const el = document.getElementById('intel-ports');
  if (!el) return;
  if (!ports.length) {
    el.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-ethernet"></i>No data yet</div>';
    return;
  }
  const max = ports[0]?.count || 1;
  el.innerHTML = ports.map(p => {
    const pct = Math.round((p.count / max) * 100);
    const name = PORT_NAMES[p.port] || '';
    return `<div style="display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid var(--border)">
      <span style="font-family:var(--font-mono);color:#ff5252;font-size:11px;width:42px">:${p.port}</span>
      <span style="color:var(--t3);font-size:10px;width:48px">${name}</span>
      <div style="flex:1;height:8px;background:var(--border2);border-radius:3px;overflow:hidden">
        <div style="height:100%;width:${pct}%;background:#ff5252;border-radius:3px"></div>
      </div>
      <span style="color:var(--t3);font-size:11px;width:28px;text-align:right">${p.count}</span>
    </div>`;
  }).join('');
}

// ── Attack Type Distribution ──────────────────────────────────────────────────

function renderAttackDist(dist) {
  const el = document.getElementById('intel-attack-dist');
  if (!el) return;
  if (!dist.length) {
    el.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-chart-simple"></i>No events yet</div>';
    return;
  }
  const total = dist.reduce((s, d) => s + d.count, 0) || 1;
  const colors = ['#ff5252','#ef5350','#e53935','#b71c1c','#4caf50','#e53935','#ff5252','#8a8a8a'];
  el.innerHTML = dist.map((d, i) => {
    const pct = Math.round((d.count / total) * 100);
    const color = colors[i % colors.length];
    return `<div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
      <span style="color:${color};font-size:10px;font-weight:700;text-transform:uppercase;width:130px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${(d.type||'unknown').replace(/_/g,' ')}</span>
      <div style="flex:1;height:6px;background:var(--border2);border-radius:3px;overflow:hidden">
        <div style="height:100%;width:${pct}%;background:${color};border-radius:3px;transition:width .4s"></div>
      </div>
      <span style="color:var(--t3);font-size:11px;width:36px;text-align:right">${pct}%</span>
      <span style="color:var(--t4);font-size:10px;width:28px;text-align:right">${d.count}</span>
    </div>`;
  }).join('');
}

// ── Dashboard mini top-countries widget ───────────────────────────────────────

function renderDashTopCountries(countries) {
  const el = document.getElementById('dash-top-countries');
  if (!el) return;
  if (!countries.length) {
    el.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-globe" style="font-size:22px;color:var(--border2)"></i>No attacker data yet</div>';
    return;
  }
  const max = countries[0]?.count || 1;
  el.innerHTML = countries.slice(0, 20).map((c, i) => {
    const pct = Math.round((c.count / max) * 100);
    const rank_color = i === 0 ? '#e53935' : i === 1 ? '#ef5350' : i < 4 ? '#b71c1c' : '#707070';
    return `<div style="display:flex;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid var(--border)">
      <span style="color:${rank_color};font-weight:700;font-size:11px;width:18px;text-align:right">${i+1}</span>
      <span style="flex:1;color:var(--text);font-size:12px">${c.country}</span>
      <div style="width:70px;height:5px;background:var(--border2);border-radius:3px;overflow:hidden">
        <div style="height:100%;width:${pct}%;background:${rank_color};border-radius:3px"></div>
      </div>
      <span style="color:var(--t3);font-size:11px;width:24px;text-align:right">${c.count}</span>
    </div>`;
  }).join('');
}

async function loadDashTopCountries() {
  const data = await fetch('/api/intel').then(r => r.json()).catch(() => ({}));
  renderDashTopCountries(data.top_countries || []);
}

// ── MITRE ATT&CK rendering ────────────────────────────────────────────────────

const MITRE_TACTICS = [
  { id:'reconnaissance',       label:'Reconnaissance',     short:'Recon',      color:'#ff5252' },
  { id:'resource-development', label:'Resource Development',short:'Res Dev',    color:'#ff5252' },
  { id:'initial-access',       label:'Initial Access',     short:'Init Access', color:'#ef5350' },
  { id:'execution',            label:'Execution',          short:'Execution',   color:'#e53935' },
  { id:'persistence',          label:'Persistence',        short:'Persist',     color:'#e53935' },
  { id:'privilege-escalation', label:'Privilege Escalation',short:'Priv Esc',  color:'#e53935' },
  { id:'defense-evasion',      label:'Defense Evasion',    short:'Def Evasion', color:'#ff5252' },
  { id:'credential-access',    label:'Credential Access',  short:'Cred Access', color:'#b71c1c' },
  { id:'discovery',            label:'Discovery',          short:'Discovery',   color:'#e53935' },
  { id:'lateral-movement',     label:'Lateral Movement',   short:'Lateral',     color:'#e53935' },
  { id:'collection',           label:'Collection',         short:'Collection',  color:'#4caf50' },
  { id:'command-and-control',  label:'Command & Control',  short:'C2',          color:'#b71c1c' },
  { id:'exfiltration',         label:'Exfiltration',       short:'Exfil',       color:'#4caf50' },
  { id:'impact',               label:'Impact',             short:'Impact',      color:'#e53935' },
];

function _normalizeTactic(raw) {
  if (!raw) return 'unknown';
  return raw.toLowerCase().replace(/\s+/g, '-').replace(/_/g, '-');
}

// Global store for detail panel
let _mitreData = { tacticMap:{}, techCounts:{}, attackersByTech:{} };

function renderMitreHeatmap(attackers) {
  const heatmapEl = document.getElementById('mitre-heatmap');
  const listEl    = document.getElementById('mitre-technique-list');
  if (!heatmapEl) return;

  // Aggregate
  const tacticMap      = {};
  const techCounts     = {};
  const attackersByTech = {};

  attackers.forEach(a => {
    (a.ttps || []).forEach(t => {
      const tac   = _normalizeTactic(t.tactic);
      const tid   = t.technique_id || 'T????';
      const tname = t.technique_name || tid;

      if (!tacticMap[tac]) tacticMap[tac] = {};
      if (!tacticMap[tac][tid]) tacticMap[tac][tid] = { name:tname, tactic:t.tactic||tac, count:0, commands:[] };
      tacticMap[tac][tid].count++;
      if (t.matched_command && !tacticMap[tac][tid].commands.includes(t.matched_command))
        tacticMap[tac][tid].commands.push(t.matched_command);

      if (!techCounts[tid]) techCounts[tid] = { name:tname, tactic:t.tactic||tac, count:0 };
      techCounts[tid].count++;

      if (!attackersByTech[tid]) attackersByTech[tid] = new Set();
      attackersByTech[tid].add(a.src_ip);
    });
  });

  _mitreData = { tacticMap, techCounts, attackersByTech };

  const totalTechs  = Object.keys(techCounts).length;
  const totalHits   = Object.values(techCounts).reduce((s,v)=>s+v.count,0);
  const activeTacs  = MITRE_TACTICS.filter(t => tacticMap[t.id] && Object.keys(tacticMap[t.id]).length > 0).length;
  const topTacEntry = MITRE_TACTICS.map(t => ({
    label: t.short,
    hits:  Object.values(tacticMap[t.id] || {}).reduce((s,v)=>s+v.count,0),
  })).sort((a,b)=>b.hits-a.hits)[0];

  // KPIs
  const setText = (id, v) => { const e=document.getElementById(id); if(e) e.textContent=v; };
  setText('mitre-kpi-techs',  totalTechs || '—');
  setText('mitre-kpi-tactics', activeTacs ? `${activeTacs} / 14` : '—');
  setText('mitre-kpi-hits',   totalHits  || '—');
  setText('mitre-kpi-top',    topTacEntry?.hits ? topTacEntry.label : '—');
  const upd = document.getElementById('mitre-last-updated');
  if (upd) upd.textContent = `Updated ${new Date().toLocaleTimeString('en-GB')}`;

  if (!totalTechs) {
    heatmapEl.innerHTML = `<div class="feed-empty" style="flex-direction:column;gap:10px;padding:40px 0">
      <i class="fa-solid fa-shield-halved" style="font-size:32px;color:var(--border-dim)"></i>
      <span>No TTP data yet</span>
      <span style="font-size:11px;color:var(--text-muted)">Attackers need active sessions with shell commands to generate MITRE mappings</span>
    </div>`;
    if (listEl) listEl.innerHTML = '';
    return;
  }

  // ── Navigator heatmap ────────────────────────────────────────────────────────
  const maxCount = Math.max(...Object.values(tacticMap).flatMap(t=>Object.values(t).map(v=>v.count)), 1);

  const activeTacList   = MITRE_TACTICS.filter(t => tacticMap[t.id] && Object.keys(tacticMap[t.id]).length > 0);
  const inactiveTacList = MITRE_TACTICS.filter(t => !tacticMap[t.id] || Object.keys(tacticMap[t.id]).length === 0);

  const cols = activeTacList.map(tac => {
    const techs    = tacticMap[tac.id] || {};
    const techList = Object.entries(techs).sort((a,b)=>b[1].count-a[1].count);
    const tacHits  = Object.values(techs).reduce((s,v)=>s+v.count,0);

    const cells = techList.map(([tid, tv]) => {
      const norm  = Math.max(0.15, tv.count / maxCount);
      const alpha = Math.round(norm * 220).toString(16).padStart(2,'0');
      const bg    = `${tac.color}${alpha}`;
      const bdr   = `${tac.color}${Math.round(norm * 160).toString(16).padStart(2,'0')}`;
      const attackerCount = (attackersByTech[tid]||new Set()).size;
      return `<div
          onclick="showMitreDetail('${tid}')"
          style="background:${bg};border:1px solid ${bdr};border-radius:5px;padding:7px 9px;margin-bottom:4px;cursor:pointer;transition:all .15s"
          onmouseover="this.style.filter='brightness(1.3)';this.style.transform='translateY(-1px)'"
          onmouseout="this.style.filter='';this.style.transform=''">
        <div style="font-family:var(--font-mono,'JetBrains Mono',monospace);font-size:10px;color:${tac.color};font-weight:800;letter-spacing:.03em">${tid}</div>
        <div style="font-size:9px;color:rgba(255,255,255,0.9);margin-top:3px;line-height:1.3;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden">${tv.name}</div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:5px">
          <span style="font-size:8.5px;color:rgba(138,138,138,0.9)">${attackerCount} IP</span>
          <span style="font-size:10.5px;color:${tac.color};font-weight:800">${tv.count}×</span>
        </div>
      </div>`;
    }).join('');

    return `<div style="flex:1;min-width:160px;max-width:280px;display:flex;flex-direction:column">
      <div style="background:${tac.color}20;border:1px solid ${tac.color}55;border-radius:7px 7px 0 0;padding:9px 12px;text-align:center;margin-bottom:5px">
        <div style="font-size:10px;font-weight:800;color:${tac.color};text-transform:uppercase;letter-spacing:.08em">${tac.short}</div>
        <div style="font-size:8.5px;color:rgba(138,138,138,0.9);margin-top:3px">${techList.length} tech · <span style="color:${tac.color};font-weight:700">${tacHits}</span> hits</div>
      </div>
      <div>${cells}</div>
    </div>`;
  }).join('');

  const inactiveBadges = inactiveTacList.map(t =>
    `<span style="font-size:9px;font-weight:600;color:rgba(255,82,82,0.2);background:rgba(255,82,82,0.03);border:1px solid rgba(255,82,82,0.07);border-radius:4px;padding:3px 8px;text-transform:uppercase;letter-spacing:.05em">${t.short}</span>`
  ).join('');

  heatmapEl.innerHTML = `
    <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-start">${cols}</div>
    ${inactiveTacList.length ? `
    <div style="margin-top:14px;padding-top:12px;border-top:1px solid rgba(255,82,82,0.06);display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span style="font-size:9px;color:rgba(138,138,138,0.5);font-weight:600;text-transform:uppercase;letter-spacing:.06em;white-space:nowrap">No activity:</span>
      ${inactiveBadges}
    </div>` : ''}
  `;

  // ── Top Techniques ranked list ────────────────────────────────────────────────
  if (!listEl) return;
  const sorted  = Object.entries(techCounts).sort((a,b)=>b[1].count-a[1].count);
  const maxTech = sorted[0]?.[1].count || 1;

  listEl.innerHTML = sorted.map(([tid, tv], i) => {
    const pct     = Math.round((tv.count / maxTech) * 100);
    const tacMeta = MITRE_TACTICS.find(t => _normalizeTactic(tv.tactic) === t.id);
    const color   = tacMeta?.color || '#707070';
    const atkCount= (attackersByTech[tid]||new Set()).size;
    const tacLabel = tacMeta?.short || tv.tactic || '—';
    return `<div onclick="showMitreDetail('${tid}')"
        style="display:grid;grid-template-columns:52px 1fr 90px 160px 44px;gap:0;align-items:center;padding:7px 0;border-bottom:1px solid var(--border-dim);cursor:pointer;transition:background .12s;border-radius:2px"
        onmouseover="this.style.background='rgba(255,82,82,0.03)'" onmouseout="this.style.background=''">
      <span style="font-family:var(--font-mono,'JetBrains Mono',monospace);font-size:10px;color:${color};font-weight:800">${tid} <a href="${mitreTechniqueUrl(tid)}" target="_blank" rel="noopener" onclick="event.stopPropagation()" title="View on attack.mitre.org" style="color:${color};opacity:.6"><i class="fa-solid fa-arrow-up-right-from-square" style="font-size:8px"></i></a></span>
      <span style="font-size:11px;color:var(--text-primary,#ffffff);padding-right:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">
        ${tv.name}
        <span style="font-size:9px;color:var(--text-muted,#8a8a8a);margin-left:5px">${atkCount}IP</span>
      </span>
      <span style="font-size:9.5px;color:${color};padding-right:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:600">${tacLabel}</span>
      <div style="height:7px;background:rgba(255,82,82,0.06);border-radius:3px;overflow:hidden;margin-right:8px">
        <div style="height:100%;width:${pct}%;background:${color};border-radius:3px;transition:width .4s"></div>
      </div>
      <span style="font-size:11px;color:${color};font-weight:700;text-align:right">${tv.count}</span>
    </div>`;
  }).join('');

  // Auto-show first technique in detail panel
  if (sorted.length) showMitreDetail(sorted[0][0]);
}

function showMitreDetail(tid) {
  const panel = document.getElementById('mitre-detail-panel');
  if (!panel) return;

  const { tacticMap, techCounts, attackersByTech } = _mitreData;
  const tech = techCounts[tid];
  if (!tech) return;

  const tacMeta  = MITRE_TACTICS.find(t => _normalizeTactic(tech.tactic) === t.id);
  const color    = tacMeta?.color || '#707070';
  const ips      = [...(attackersByTech[tid] || [])];
  const tacNorm  = _normalizeTactic(tech.tactic);
  const commands = (tacticMap[tacNorm]?.[tid]?.commands || []);

  const ipRows = ips.slice(0, 8).map(ip =>
    `<div style="font-family:var(--font-mono);font-size:11px;color:var(--accent);padding:3px 0;border-bottom:1px solid var(--border-dim);cursor:pointer"
         onclick="openModal('${ip}')">${ip}</div>`
  ).join('') || `<div style="font-size:11px;color:var(--text-muted);font-style:italic">No IPs</div>`;

  const cmdRows = commands.slice(0, 6).map(c =>
    `<div style="font-family:var(--font-mono);font-size:10px;color:#4caf50;background:rgba(76,175,80,0.08);border:1px solid rgba(76,175,80,0.2);border-radius:4px;padding:4px 8px;margin-bottom:4px;word-break:break-all">${c}</div>`
  ).join('') || `<div style="font-size:11px;color:var(--text-muted);font-style:italic">No commands captured</div>`;

  panel.innerHTML = `
    <div style="display:flex;align-items:flex-start;gap:20px;flex-wrap:wrap;margin-bottom:16px">
      <div style="flex:1;min-width:200px">
        <div style="font-family:var(--font-mono);font-size:20px;font-weight:800;color:${color}">${tid}
          <a href="${mitreTechniqueUrl(tid)}" target="_blank" rel="noopener" title="View on attack.mitre.org" style="font-size:12px;color:${color};opacity:.7;margin-left:6px;vertical-align:middle"><i class="fa-solid fa-arrow-up-right-from-square"></i></a>
        </div>
        <div style="font-size:15px;color:var(--text-primary);font-weight:600;margin-top:4px">${tech.name}</div>
        <div style="display:inline-block;margin-top:8px;background:${color}1a;border:1px solid ${color}44;border-radius:20px;padding:3px 10px;font-size:10px;font-weight:700;color:${color};text-transform:uppercase;letter-spacing:.06em">${tech.tactic}</div>
      </div>
      <div style="display:flex;gap:12px;flex-shrink:0">
        <div style="background:rgba(255,82,82,0.04);border:1px solid var(--border-dim);border-radius:6px;padding:14px 20px;text-align:center">
          <div style="font-size:26px;font-weight:800;color:${color}">${tech.count}</div>
          <div style="font-size:10px;color:var(--text-muted);margin-top:2px">Total Hits</div>
        </div>
        <div style="background:rgba(255,82,82,0.04);border:1px solid var(--border-dim);border-radius:6px;padding:14px 20px;text-align:center">
          <div style="font-size:26px;font-weight:800;color:${color}">${ips.length}</div>
          <div style="font-size:10px;color:var(--text-muted);margin-top:2px">Unique IPs</div>
        </div>
      </div>
    </div>

    <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px">
      <div>
        <div style="font-size:10px;font-weight:700;color:var(--text-muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px">
          <i class="fa-solid fa-terminal" style="color:#4caf50;margin-right:4px"></i>Matched Commands
        </div>
        ${cmdRows}
      </div>
      <div>
        <div style="font-size:10px;font-weight:700;color:var(--text-muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px">
          <i class="fa-solid fa-crosshairs" style="color:var(--accent);margin-right:4px"></i>Attacker IPs (${ips.length})
        </div>
        ${ipRows}
        ${ips.length > 8 ? `<div style="font-size:10px;color:var(--text-muted);margin-top:4px">+${ips.length-8} more</div>` : ''}
      </div>
    </div>
  `;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}
