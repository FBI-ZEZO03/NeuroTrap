'use strict';

/* ════════════════════════════════════════════════════════════
   NeuroTrap CADN — Single-Page App Controller
════════════════════════════════════════════════════════════ */

/* ── Auth helpers ─────────────────────────────────────────── */

function _jwtPayload(token) {
  try { return JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); }
  catch { return {}; }
}

const AUTH = {
  token: sessionStorage.getItem('nt_token') || '',
  mfaRequired: false,
  pendingUser: '',
  pendingPass: '',

  header() {
    return this.token ? { 'Authorization': 'Bearer ' + this.token } : {};
  },

  save(token) {
    this.token = token;
    sessionStorage.setItem('nt_token', token);
  },

  clear() {
    this.token = '';
    sessionStorage.removeItem('nt_token');
  },

  isAuthenticated() {
    return !!this.token;
  },

  role() {
    return _jwtPayload(this.token).role || 'analyst';
  },

  isAdmin() {
    return this.role() === 'admin';
  },
};

function showLoginError(msg) {
  const el = document.getElementById('login-error');
  el.textContent = msg;
  el.style.display = 'block';
}

function hideLoginError() {
  const el = document.getElementById('login-error');
  if (el) el.style.display = 'none';
}

function setLoginBusy(busy) {
  const btn = document.getElementById('login-btn');
  const otpBtn = document.getElementById('otp-btn');
  if (btn) btn.disabled = busy;
  if (otpBtn) otpBtn.disabled = busy;
}

function applyRoleUI() {
  const isAdmin = AUTH.isAdmin();
  document.querySelectorAll('.admin-only').forEach(el => {
    el.style.display = isAdmin ? '' : 'none';
  });
}

function showDashboard() {
  const overlay = document.getElementById('login-overlay');
  if (overlay) overlay.style.display = 'none';
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) logoutBtn.style.display = '';
  applyRoleUI();
}

function showLoginOverlay() {
  const overlay = document.getElementById('login-overlay');
  if (overlay) overlay.style.display = 'flex';
  const logoutBtn = document.getElementById('logout-btn');
  if (logoutBtn) logoutBtn.style.display = 'none';
}

function resetLoginStep() {
  document.getElementById('login-step-password').style.display = '';
  document.getElementById('login-step-otp').style.display = 'none';
  document.getElementById('login-otp').value = '';
  hideLoginError();
}

async function doLogin() {
  hideLoginError();
  const user = (document.getElementById('login-user').value || '').trim();
  const pass = document.getElementById('login-pass').value || '';
  if (!user || !pass) { showLoginError('Please enter username and password.'); return; }

  setLoginBusy(true);
  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: user, password: pass }),
    });
    const d = await r.json();

    if (r.status === 401 && d.mfa_required) {
      AUTH.pendingUser = user;
      AUTH.pendingPass = pass;
      document.getElementById('login-step-password').style.display = 'none';
      document.getElementById('login-step-otp').style.display = '';
      document.getElementById('login-otp').focus();
      return;
    }

    if (!r.ok) { showLoginError(d.error || 'Login failed.'); return; }

    AUTH.save(d.access_token);
    AUTH.mfaRequired = !!d.mfa_enabled;
    showDashboard();
    initApp();
  } catch(e) {
    showLoginError('Network error — please retry.');
  } finally {
    setLoginBusy(false);
  }
}

async function doLoginOTP() {
  hideLoginError();
  const code = (document.getElementById('login-otp').value || '').trim();
  if (code.length !== 6) { showLoginError('Enter a valid 6-digit code.'); return; }

  setLoginBusy(true);
  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: AUTH.pendingUser, password: AUTH.pendingPass, otp: code }),
    });
    const d = await r.json();

    if (!r.ok) { showLoginError(d.error || 'Invalid OTP code.'); return; }

    AUTH.save(d.access_token);
    showDashboard();
    initApp();
  } catch(e) {
    showLoginError('Network error — please retry.');
  } finally {
    setLoginBusy(false);
  }
}

function doLogout() {
  AUTH.clear();
  resetLoginStep();
  showLoginOverlay();
}

const state = {
  socket: null,
  map: null,
  currentSection: null,
  timelineChart: null,
  breakdownChart: null,
  feedItems: [],
  feedPage: 0,
  eventsFeedPage: 0,
  timelineBuckets: new Array(60).fill(0),
  selectedIP: null,
  loaded: { intel:false, cbee:false, twin:false, soc:false, attackers:false, responses:false, environments:false, geomap:false, mitre:false, behavior:false },
  twins: [], selectedTwin: null,
  eventsAutoScroll: true,
};

const BREADCRUMBS = {
  dashboard:'Dashboard <span>/</span> Operations',
  attackers:'Threat Actors <span>/</span> Operations',
  events:'Live Events <span>/</span> Operations',
  environments:'Honeypots <span>/</span> Operations',
  responses:'Response Log <span>/</span> Operations',
  intel:'Threat Intelligence <span>/</span> Intelligence',
  geomap:'Global Threat Intelligence <span>/</span> Intelligence',
  mitre:    'MITRE ATT&CK <span>/</span> Intelligence',
  behavior: 'Behavior Analysis <span>/</span> Intelligence',
  cbee:'CBEE <span>/</span> Innovations',
  twin:'Attacker Digital Twin <span>/</span> Innovations',
  soc:'AI SOC Analyst <span>/</span> Innovations',
};

const ATTACK_ICONS = {
  port_scan:'fa-magnifying-glass', brute_force:'fa-key', malware_upload:'fa-virus',
  command_injection:'fa-terminal', lateral_movement:'fa-arrows-left-right',
  protocol_anomaly:'fa-triangle-exclamation', data_exfiltration:'fa-file-export',
  tool_fingerprint:'fa-fingerprint', unknown:'fa-question',
};

/* ── Init ── */

function initApp() {
  initMap();
  initCharts();
  initWebSocket();
  fetchDashboard();
  fetchTopCountries();
  seedFeedFromApi();
  setInterval(() => { fetchDashboard(); fetchTopCountries(); }, 15000);
  _preloadAll();
}

async function seedFeedFromApi() {
  try {
    const data = await fetch('/api/events?limit=200').then(r => r.json());
    const events = (data.events || []).reverse(); // oldest first so unshift puts newest on top
    events.forEach(e => {
      state.feedItems.unshift(e);
      _feedRateBuf.push(Date.now()); // don't count historical as rate — just seed
    });
    _feedRateBuf = []; // clear — these are historical, not live rate
    renderMainFeed();
  } catch (_) {}
}

function _preloadAll() {
  /* Staggered background preload — all sections ready before user clicks them */
  const tasks = [
    [50,   () => { if (typeof loadBehavior==='function' && !state.loaded.behavior) loadBehavior(); }],
    [400,  () => { if (typeof loadIntel==='function')    { loadIntel();    state.loaded.intel=true;  } }],
    [700,  () => { if (typeof loadMitre==='function')    { loadMitre();    state.loaded.mitre=true;  } }],
    [1000, () => { if (typeof loadCBEE==='function')     { loadCBEE();     state.loaded.cbee=true;   } }],
    [1300, () => { if (typeof loadTwin==='function')     { loadTwin();     state.loaded.twin=true;   } }],
    [2200, () => { if (typeof loadSOC==='function')      { loadSOC();      state.loaded.soc=true;    } }],
    [2500, () => { if (typeof loadFullAttackers==='function') loadFullAttackers(); }],
    [2800, () => { if (typeof loadFullEnvs==='function')      loadFullEnvs();      }],
    [3100, () => { if (typeof loadResponses==='function')     loadResponses();     }],
  ];
  tasks.forEach(([ms, fn]) => setTimeout(fn, ms));
}

function _renderTopCountries(d) {
  const el = document.getElementById('dash-top-countries');
  if (!el) return;
  const countries = d.top_countries || [];
  if (!countries.length) {
    el.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-globe" style="font-size:22px;color:var(--border2)"></i>No attacker data yet</div>';
    return;
  }
  const max = countries[0].count || 1;
  const RANK_COLORS = ['#e53935','#ef5350','#b71c1c','#e53935','#ff5252','#4caf50','#e53935','#ff5252','#b71c1c','#b71c1c'];
  el.style.maxHeight = '420px';
  el.style.overflowY = 'auto';
  el.innerHTML = countries.map((c, i) => {
    const pct   = Math.round((c.count / max) * 100);
    const color = RANK_COLORS[i] || '#707070';
    const ips   = c.ip_count ? ` <span style="color:var(--text-muted);font-size:10px">${c.ip_count}IP</span>` : '';
    return `<div style="display:flex;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid var(--border-dim)">
      <span style="color:${color};font-weight:700;font-size:11px;width:18px;text-align:right">${i + 1}</span>
      <span style="flex:1;color:var(--text-primary);font-size:12px">${c.country}${ips}</span>
      <div style="width:70px;height:5px;background:var(--bg-elevated);border-radius:3px;overflow:hidden">
        <div style="height:100%;width:${pct}%;background:${color};border-radius:3px"></div>
      </div>
      <span style="color:${color};font-size:11px;font-weight:600;width:42px;text-align:right">${c.count.toLocaleString()}</span>
    </div>`;
  }).join('');
}
async function fetchTopCountries() {
  await _sfetch('/api/intel', _renderTopCountries);
}

document.addEventListener('DOMContentLoaded', async () => {
  initClock();

  // Kick off behavior data fetch immediately — API needs no auth and this
  // ensures data is ready before the user can click through to that section.
  if (typeof loadBehavior === 'function' && !state.loaded.behavior) loadBehavior();

  // Check whether the server requires MFA before deciding how to pre-fill the UI.
  try {
    const s = await fetch('/api/auth/mfa/status');
    const d = await s.json();
    AUTH.mfaRequired = !!d.mfa_enabled;
  } catch(_) {}

  if (AUTH.isAuthenticated()) {
    showDashboard();
    initApp();
  } else {
    showLoginOverlay();
  }
});

/* ════════════════════════════════════════
   NAVIGATION (in-page, no new tabs)
════════════════════════════════════════ */
function navigate(section, el) {
  // Pause the threat map's animation/polling when leaving it — it's a
  // continuous canvas RAF loop + timers, no point running it off-screen.
  if (state.currentSection === 'geomap' && section !== 'geomap' && typeof ThreatMap !== 'undefined') {
    ThreatMap.pause();
  }
  state.currentSection = section;

  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  if (el) el.classList.add('active');
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  const sec = document.getElementById('sec-' + section);
  if (sec) sec.classList.add('active');
  document.getElementById('breadcrumb').innerHTML = BREADCRUMBS[section] || section;
  if (section === 'events') { const dot = document.getElementById('nav-dot-events'); if (dot) dot.style.display = 'none'; }
  if (section === 'intel')  { const dot = document.getElementById('nav-dot-intel');  if (dot) dot.style.display = 'none'; }
  window.scrollTo(0, 0);
  // close mobile sidebar
  document.getElementById('sidebar').classList.remove('open');

  // Section data — preloaded sections render instantly; others fetch on demand
  if (section === 'intel') {
    if (!state.loaded.intel) { loadIntel(); state.loaded.intel = true; }
    setTimeout(() => { if (state.map) state.map.invalidateSize(); }, 50);
  }
  if (section === 'geomap' && typeof ThreatMap !== 'undefined') {
    if (!state.loaded.geomap) { ThreatMap.init(); state.loaded.geomap = true; }
    else setTimeout(() => ThreatMap.resume(), 50);
  }
  if (section === 'mitre'   && !state.loaded.mitre)   { loadMitre();   state.loaded.mitre=true;   }
  if (section === 'behavior') {
    if (!state.loaded.behavior) {
      if (typeof _behClearLoading === 'function') _behClearLoading();
      if (typeof loadBehavior === 'function') loadBehavior();
    } else {
      // Re-render all panels from cached data so charts are always current
      if (typeof renderIntentDist === 'function')    renderIntentDist(_behaviorAttackers);
      if (typeof renderTierBreakdown === 'function') renderTierBreakdown(_behaviorAttackers);
      if (typeof renderBehaviorTable === 'function') renderBehaviorTable();
    }
  }
  if (section === 'cbee'   && !state.loaded.cbee)   { loadCBEE();   state.loaded.cbee=true;   }
  if (section === 'twin'   && !state.loaded.twin)   { loadTwin();   state.loaded.twin=true;   }
  if (section === 'soc'    && !state.loaded.soc)    { loadSOC();    state.loaded.soc=true;    }
  if (section === 'attackers'   && !state.loaded.attackers)   { loadFullAttackers(); state.loaded.attackers=true;   }
  if (section === 'environments'&& !state.loaded.environments){ loadFullEnvs();      state.loaded.environments=true;}
  if (section === 'responses'   && !state.loaded.responses)   { loadResponses();     state.loaded.responses=true;   }
  if (section === 'events') renderEventsPage();
}

function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('open');
}

/* ════════════════════════════════════════
   CLOCK
════════════════════════════════════════ */
function initClock() {
  const el = document.getElementById('clock');
  const tick = () => el.textContent = new Date().toUTCString().replace('GMT', 'UTC');
  tick(); setInterval(tick, 1000);
}

/* ════════════════════════════════════════
   GLOBAL THREAT MAP (see threatmap.js for the engine)
════════════════════════════════════════ */

function initMap() {}  // no-op — legacy hook kept for initApp()

let _geoFullscreen = false;
function toggleGeoFullscreen() {
  const card = document.getElementById('tmap-card');
  const mapDiv = document.getElementById('tmap-wrap');
  const btn = document.getElementById('geo-fullscreen-btn');
  if (!card || !mapDiv) return;
  _geoFullscreen = !_geoFullscreen;
  if (_geoFullscreen) {
    card.style.cssText += 'position:fixed;inset:0;z-index:9000;border-radius:0;margin:0';
    mapDiv.style.height = '100vh';
    btn.innerHTML = '<i class="fa-solid fa-compress"></i>';
  } else {
    card.style.position = '';card.style.inset = '';card.style.zIndex = '';
    card.style.borderRadius = '';card.style.margin = '';
    mapDiv.style.height = 'clamp(600px,calc(100vh - 230px),960px)';
    btn.innerHTML = '<i class="fa-solid fa-expand"></i>';
  }
  setTimeout(() => { if (typeof ThreatMap !== 'undefined') ThreatMap.resize(); }, 50);
}

/* ════════════════════════════════════════
   CHARTS
════════════════════════════════════════ */
function initCharts() {
  const mono = { family:'JetBrains Mono', size:10 };
  const tl = document.getElementById('timeline-chart').getContext('2d');
  const grad = tl.createLinearGradient(0,0,0,180);
  grad.addColorStop(0,'rgba(229,57,53,0.15)'); grad.addColorStop(1,'rgba(229,57,53,0)');
  state.timelineChart = new Chart(tl, {
    type:'line',
    data:{ labels:Array.from({length:60},(_,i)=>i%10===0?`-${59-i}m`:''),
      datasets:[{ data:state.timelineBuckets, borderColor:'#e53935', backgroundColor:grad, fill:true, tension:0.4, pointRadius:0, borderWidth:1.5 }] },
    options:{ animation:false, responsive:true, maintainAspectRatio:true,
      plugins:{ legend:{display:false}, tooltip:{backgroundColor:'#1a1a1a',borderColor:'#2a2a2a',borderWidth:1,titleColor:'#e53935',bodyColor:'#9e9e9e',titleFont:mono,bodyFont:mono} },
      scales:{ x:{ticks:{color:'#888',font:{...mono,size:12}},grid:{color:'rgba(255,82,82,0.04)'}}, y:{ticks:{color:'#707070',font:mono},grid:{color:'rgba(255,82,82,0.04)'},beginAtZero:true} } },
  });
  const bd = document.getElementById('breakdown-chart').getContext('2d');
  state.breakdownChart = new Chart(bd, {
    type:'doughnut',
    data:{ labels:['port_scan','brute_force','malware','cmd_exec','lateral','other'],
      datasets:[{ data:[38,29,14,10,6,3], backgroundColor:['#ff5252','#e53935','#e53935','#ef5350','#4caf50','#2a2a2a'], borderWidth:0, hoverOffset:6 }] },
    options:{ cutout:'70%', responsive:true, maintainAspectRatio:false,
      plugins:{ legend:{position:'bottom',labels:{color:'#8a8a8a',font:{...mono,size:13},padding:10,boxWidth:8,
          generateLabels(chart){
            const ds = chart.data.datasets[0];
            const total = ds.data.reduce((a,b)=>a+b,0) || 1;
            return chart.data.labels.map((label,i)=>{
              const pct = Math.round((ds.data[i]/total)*100);
              return { text:`${label} ${pct}%`, fillStyle:ds.backgroundColor[i], strokeStyle:ds.backgroundColor[i], index:i };
            });
          } }},
        tooltip:{backgroundColor:'#1a1a1a',borderColor:'#2a2a2a',borderWidth:1,titleColor:'#ff5252',bodyColor:'#9e9e9e',titleFont:mono,bodyFont:mono} } },
  });
  document.getElementById('breakdown-total').textContent = '100';
}
function pushTimeline() {
  state.timelineBuckets[state.timelineBuckets.length-1]++;
  if (state.timelineChart) state.timelineChart.update('none');
}
function updateBreakdown(stats) {
  if (!state.breakdownChart || !stats || !stats.length) return;
  state.breakdownChart.data.labels = stats.map(s=>s._id||'unknown');
  state.breakdownChart.data.datasets[0].data = stats.map(s=>s.count);
  state.breakdownChart.update();
  document.getElementById('breakdown-total').textContent = stats.reduce((a,b)=>a+b.count,0).toLocaleString();
}

/* ════════════════════════════════════════
   WEBSOCKET
════════════════════════════════════════ */
function initWebSocket() {
  try {
    state.socket = io(window.location.origin, { transports:['websocket','polling'] });
    state.socket.on('connect', () => { setWs(true); state.socket.emit('subscribe_events'); });
    state.socket.on('disconnect', () => setWs(false));
    state.socket.on('new_event', e => { addFeed(e); pushTimeline(); });
    state.socket.on('profile_update', () => { fetchDashboard(); });
  } catch(e) {}
}
function setWs(c) {
  document.getElementById('ws-pill').className = 'ws-pill' + (c?' connected':'');
  document.getElementById('ws-text').textContent = c?'Live':'Offline';
  document.getElementById('ws-sidebar-text').textContent = c?'System Active':'Reconnecting';
}

/* ════════════════════════════════════════
   FEED
════════════════════════════════════════ */
const EVENTS_PG      = 50;
const FEED_PAGE_SIZE = 20;
const TZ_OFFSET_MS   = 3 * 3600 * 1000;

let _feedRateBuf = [];
let _feedNewCount = 0;   // new events that arrived while not on page 0

function fmtTs(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000 + TZ_OFFSET_MS);
  const date = d.toISOString().slice(0, 10);
  const time = d.toISOString().slice(11, 19);
  const todayLocal = new Date(Date.now() + TZ_OFFSET_MS).toISOString().slice(0, 10);
  return date === todayLocal ? time : `${date} ${time}`;
}

// Always-full "YYYY-MM-DD HH:mm:ss" — used where a mixed short/long format would be
// inconsistent within one list (e.g. Response Log).
function fmtTsFull(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000 + TZ_OFFSET_MS);
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 19)}`;
}

function _filteredFeed(typeId, sevId) {
  const ft = document.getElementById(typeId)?.value || '';
  const fs = document.getElementById(sevId)?.value || '';
  return state.feedItems.filter(e => (!ft || e.attack_type === ft) && (!fs || e.severity === fs));
}

/* ── Live rate counter ── */
function _tickFeedRate() {
  const now = Date.now();
  _feedRateBuf = _feedRateBuf.filter(t => now - t < 60000);
  const el = document.getElementById('feed-rate');
  if (el) {
    const n = _feedRateBuf.length;
    el.textContent = n + '/min';
    el.style.color = n >= 10 ? '#e53935' : n >= 3 ? '#ef5350' : '#707070';
  }
  const epsEl = document.getElementById('events-eps');
  if (epsEl) {
    const recent = _feedRateBuf.filter(t => now - t < 10000).length;
    epsEl.textContent = (recent / 10).toFixed(1) + ' events/s';
  }
}
setInterval(_tickFeedRate, 5000);

function toggleEventsAutoScroll() {
  state.eventsAutoScroll = !state.eventsAutoScroll;
  const btn = document.getElementById('events-autoscroll-btn');
  if (btn) btn.classList.toggle('active', state.eventsAutoScroll);
}

/* ── Paging bar for dashboard live feed ── */
function _renderFeedPaging(p, totalPages, total) {
  const el = document.getElementById('feed-paging-main');
  if (!el) return;
  if (!total) { el.innerHTML = ''; return; }
  const newBadge = _feedNewCount > 0 && p !== 0
    ? `<button class="pg-new-badge" onclick="setFeedPage(0)">${_feedNewCount} new ↑</button>` : '';
  const liveDot = p === 0 ? '<span class="pg-live"><span class="pg-live-dot"></span>LIVE</span>' : '';
  el.innerHTML = `<div class="feed-paging">
    <button class="pg-btn" onclick="setFeedPage(${p - 1})" ${p === 0 ? 'disabled' : ''}>&#8249; Prev</button>
    ${newBadge}${liveDot}
    <span class="pg-info">Page ${p + 1} / ${totalPages} &nbsp;·&nbsp; ${total} events</span>
    <button class="pg-btn" onclick="setFeedPage(${p + 1})" ${p >= totalPages - 1 ? 'disabled' : ''}>Next &#8250;</button>
  </div>`;
}

/* ── Add a new event (called from WebSocket) ── */
function addFeed(e) {
  state.feedItems.unshift(e);
  if (state.feedItems.length > 2000) state.feedItems.pop();

  // Geo Map consumes the exact same event stream as the Live Feed/Live Events —
  // forwarded here rather than opening a second WebSocket subscription.
  if (typeof ThreatMap !== 'undefined' && ThreatMap.pushEvent) ThreatMap.pushEvent(e);

  _feedRateBuf.push(Date.now());
  _tickFeedRate();

  const ft = document.getElementById('filter-type')?.value || '';
  const fs = document.getElementById('filter-sev')?.value || '';
  const passes = (!ft || e.attack_type === ft) && (!fs || e.severity === fs);

  if (passes) {
    const items = _filteredFeed('filter-type', 'filter-sev');
    const totalPages = Math.max(1, Math.ceil(items.length / FEED_PAGE_SIZE));

    if (state.feedPage === 0) {
      const list = document.getElementById('feed-list');
      if (list) {
        if (list.firstChild?.classList?.contains('feed-empty')) list.innerHTML = '';
        const item = buildFeedItem(e, true);
        list.insertBefore(item, list.firstChild);
        while (list.children.length > FEED_PAGE_SIZE) list.removeChild(list.lastChild);
      }
      _renderFeedPaging(0, totalPages, items.length);
    } else {
      _feedNewCount++;
      _renderFeedPaging(state.feedPage, totalPages, items.length);
    }
  }

  if (document.getElementById('sec-events')?.classList.contains('active')) renderEventsPage();
  else { const dot = document.getElementById('nav-dot-events'); if (dot) dot.style.display = ''; }
}

/* ── Build a single feed card ── */
const SEV_COLOR = { critical:'#FF1744', high:'#FF1744', medium:'#FF9100', low:'#FFD600' };
const _ipCountryCache = {};

function buildFeedItem(e, isNew = false) {
  const sev   = e.severity || 'low';
  const icon  = ATTACK_ICONS[e.attack_type] || 'fa-bolt';
  const color = SEV_COLOR[sev] || '#4caf50';
  const div   = document.createElement('div');
  div.className = `feed-item ${sev}${isNew ? ' feed-new' : ''}`;

  let detail = '';
  if (e.username) {
    const pw = e.password ? `<span class="fi-pw">/ ${e.password}</span>` : '';
    detail = `<div class="fi-detail"><i class="fa-solid fa-user"></i><span class="fi-cred">${e.username}</span>${pw}</div>`;
  } else if (e.command) {
    const cmd = e.command.length > 48 ? e.command.slice(0, 48) + '…' : e.command;
    detail = `<div class="fi-detail"><i class="fa-solid fa-terminal"></i><code class="fi-cmd">${cmd}</code></div>`;
  }

  const port = e.dst_port ? `<span class="fi-port">:${e.dst_port}</span>` : '';
  const src  = `<span class="fi-src" title="Target honeypot">${e.honeypot_source || '?'}</span>`;
  const type = `<span class="fi-type">${(e.attack_type || 'unknown').replace(/_/g, ' ')}</span>`;
  const country = _ipCountryCache[e.src_ip];
  const countryEl = country ? `<span class="fi-country">${country}</span>` : '';

  div.innerHTML = `
    <div class="fi-bar" style="background:${color}"></div>
    <div class="fi-body">
      <div class="fi-row">
        <span class="fi-sev" style="color:${color};border-color:${color}40;background:${color}15">${sev.toUpperCase()}</span>
        <i class="fa-solid ${icon}" style="color:${color};font-size:11px;flex-shrink:0"></i>
        <span class="fi-ip">${e.src_ip}</span>${countryEl}
        <span class="fi-arrow">→</span>
        ${type}${port}
        <span style="flex:1"></span>
        ${src}
        <span class="fi-ago">${timeSince(e.timestamp)}</span>
      </div>
      ${detail}
    </div>`;
  div.onclick = () => openModal(e.src_ip, e);
  if (isNew) setTimeout(() => div.classList.remove('feed-new'), 900);
  return div;
}

/* ── Full re-render of the dashboard live feed ── */
function renderMainFeed() {
  const list = document.getElementById('feed-list');
  if (!list) return;
  const items = _filteredFeed('filter-type', 'filter-sev');
  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / FEED_PAGE_SIZE));
  state.feedPage = Math.max(0, Math.min(state.feedPage, totalPages - 1));

  if (!total) {
    list.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-satellite-dish" style="font-size:28px;color:var(--border2);margin-bottom:6px"></i>No events yet</div>';
    _renderFeedPaging(0, 0, 0);
    return;
  }

  list.innerHTML = '';
  const p = state.feedPage;
  items.slice(p * FEED_PAGE_SIZE, (p + 1) * FEED_PAGE_SIZE).forEach(e => list.appendChild(buildFeedItem(e)));
  list.scrollTop = 0;
  _renderFeedPaging(p, totalPages, total);
}

function setFeedPage(p) {
  const items = _filteredFeed('filter-type', 'filter-sev');
  const totalPages = Math.max(1, Math.ceil(items.length / FEED_PAGE_SIZE));
  state.feedPage = Math.max(0, Math.min(p, totalPages - 1));
  if (state.feedPage === 0) _feedNewCount = 0;
  renderMainFeed();
}

function applyFilter() { state.feedPage = 0; _feedNewCount = 0; renderMainFeed(); }
function clearFeed() {
  state.feedItems = [];
  _feedRateBuf = []; _feedNewCount = 0; state.feedPage = 0;
  const list = document.getElementById('feed-list');
  if (list) list.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-broom" style="font-size:24px;color:var(--border2)"></i>Cleared</div>';
  const paging = document.getElementById('feed-paging-main');
  if (paging) paging.innerHTML = '';
  _tickFeedRate();
}

/* ── Generic paginated renderer (Events page) ── */
function _renderFeed(listId, pagingId, items, page, pageSize, pageFn) {
  const list   = document.getElementById(listId);
  const paging = document.getElementById(pagingId);
  if (!items.length) {
    list.innerHTML = '<div class="feed-empty"><i class="fa-solid fa-satellite-dish" style="font-size:24px;color:var(--border2)"></i>No events</div>';
    if (paging) paging.innerHTML = '';
    return;
  }
  const preserveScroll = listId === 'events-page-list' && !state.eventsAutoScroll;
  const prevScrollTop = preserveScroll ? list.scrollTop : 0;
  const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
  page = Math.max(0, Math.min(page, totalPages - 1));
  list.innerHTML = '';
  items.slice(page * pageSize, (page + 1) * pageSize).forEach(e => list.appendChild(buildFeedItem(e)));
  if (preserveScroll) list.scrollTop = prevScrollTop;
  if (paging) {
    paging.innerHTML = `<div class="feed-paging">
      <button class="pg-btn" onclick="${pageFn}(${page-1})" ${page===0?'disabled':''}>&#8249; Prev</button>
      <span class="pg-info">Page ${page+1} / ${totalPages} &nbsp;·&nbsp; ${items.length} events</span>
      <button class="pg-btn" onclick="${pageFn}(${page+1})" ${page>=totalPages-1?'disabled':''}>Next &#8250;</button>
    </div>`;
  }
}

function renderEventsPage() {
  const items = _filteredFeed('events-filter-type', 'events-filter-sev');
  _renderFeed('events-page-list', 'events-paging', items, state.eventsFeedPage, EVENTS_PG, 'setEvtPage');
}
function setEvtPage(p) {
  const total = Math.max(1, Math.ceil(_filteredFeed('events-filter-type', 'events-filter-sev').length / EVENTS_PG));
  state.eventsFeedPage = Math.max(0, Math.min(p, total - 1));
  renderEventsPage();
}
function applyEventsFilter() { state.eventsFeedPage = 0; renderEventsPage(); }
function clearEventsPage() {
  state.eventsFeedPage = 0;
  document.getElementById('events-page-list').innerHTML = '<div class="feed-empty">Cleared</div>';
  document.getElementById('events-paging').innerHTML = '';
}

/* ════════════════════════════════════════
   STALE-WHILE-REVALIDATE FETCH
   Shows cached localStorage data instantly,
   then fetches fresh data in the background.
════════════════════════════════════════ */
async function _sfetch(url, onData) {
  try {
    const fresh = await fetch(url).then(r => r.json());
    onData(fresh);
  } catch (_) {}
}

/* ════════════════════════════════════════
   DASHBOARD DATA
════════════════════════════════════════ */
async function fetchDashboard() {
  await Promise.allSettled([fetchStats(), fetchAttackers(), fetchEnvs()]);
}
function applyStats(d) {
  if (d.total_events == null) return;
  setKpi('kpi-events', d.total_events);
  setKpi('kpi-sessions', d.active_sessions);
  setKpi('kpi-blocked', d.escalated_ips);
  updateBreakdown(d.by_attack_type);
  const lvl = d.escalated_ips>5||d.active_sessions>10?'CRITICAL':d.active_sessions>3?'HIGH':d.total_events>0?'MEDIUM':'LOW';
  const colors = {CRITICAL:'#e53935',HIGH:'#ef5350',MEDIUM:'#b71c1c',LOW:'#4caf50'};
  const el = document.getElementById('kpi-threat-level'); el.textContent = lvl; el.style.color = colors[lvl];
  el.classList.toggle('threat-critical', lvl === 'CRITICAL');

  if (d.uptime_seconds != null) {
    const s = Math.floor(d.uptime_seconds);
    const days = Math.floor(s / 86400), hrs = Math.floor((s % 86400) / 3600);
    const upEl = document.getElementById('ws-sidebar-uptime');
    if (upEl) upEl.textContent = ` · ${days}d ${hrs}h`;
  }

  if (d.total_events != null) {
    if (_lastTotalEvents != null && d.total_events > _lastTotalEvents && state.currentSection !== 'intel') {
      const dot = document.getElementById('nav-dot-intel');
      if (dot) dot.style.display = '';
    }
    _lastTotalEvents = d.total_events;
  }
}
let _lastTotalEvents = null;
async function fetchStats() {
  await _sfetch('/api/events/stats', applyStats);
}
async function fetchAttackers() {
  await _sfetch('/api/attackers?limit=200', d => {
    (d.attackers||[]).forEach(a => { if (a.src_ip && a.country) _ipCountryCache[a.src_ip] = a.country; });
    if ((d.attackers||[]).length) renderAttackerTable('attackers-tbody', d.attackers.slice(0, 10), 'attacker-count');
  });
}
async function fetchEnvs() {
  await Promise.allSettled([
    _sfetch('/api/environments', ed => {
      renderEnvCards('env-cards', ed.environments || []);
      setKpi('kpi-envs', ed.total || (ed.environments || []).length);
    }),
    _sfetch('/api/honeypots', hd => {
      const n = (hd.sensors || []).filter(s => s.status === 'online').length;
      setKpi('kpi-sensors', n);
    }),
  ]);
}

function renderAttackerTable(tbodyId, attackers, countId) {
  const tb = document.getElementById(tbodyId);
  if (countId) document.getElementById(countId).textContent = `${attackers.length} tracked`;
  tb.innerHTML = '';
  attackers.forEach(a => {
    const s = a.threat_score||0;
    const cls = s>=90?'critical':s>=70?'high':s>=40?'medium':'low';
    const tier = (a.attacker_tier||'beginner').replace(' ','_');
    const barC = s>=90?'#e53935':s>=70?'#ef5350':s>=40?'#b71c1c':'#707070';
    const tr = document.createElement('tr');
    tr.onclick = () => openModal(a.src_ip);
    tr.innerHTML = `<td><span style="color:var(--cyan);font-weight:700">${a.src_ip}</span></td>
      <td><div style="display:flex;align-items:center;gap:8px"><span class="score-pill ${cls}">${s.toFixed(0)}</span><div style="flex:1;max-width:50px;height:3px;background:var(--border2);border-radius:2px;overflow:hidden"><div style="width:${Math.min(s,100)}%;height:100%;background:${barC}"></div></div></div></td>
      <td style="color:var(--t2)">${(a.classified_intent||'—').replace(/_/g,' ')}</td>
      <td><span class="tier-badge ${tier}">${(a.attacker_tier||'—').replace(/_/g,' ')}</span></td>
      <td><span style="color:var(--purple);font-weight:600">${(a.ttps||[]).length}</span></td>
      <td style="color:var(--t3)">${a.last_seen?timeSince(a.last_seen):'—'}</td>
      <td><button class="btn btn-sm btn-secondary" onclick="event.stopPropagation();openModal('${a.src_ip}')"><i class="fa-solid fa-eye"></i></button></td>`;
    tb.appendChild(tr);
  });
}

function renderEnvCards(containerId, envs) {
  const c = document.getElementById(containerId);
  if (!envs.length) { c.innerHTML = '<div style="color:var(--t4);font-size:12px;grid-column:1/-1"><i class="fa-solid fa-server" style="margin-right:6px"></i>No environments deployed yet</div>'; return; }
  c.innerHTML = '';
  envs.forEach(e => {
    const isActive = e.is_active;
    const age = e.created_at ? timeSince(e.created_at) : '—';
    const statusColor = isActive ? '#4caf50' : '#707070';
    const statusLabel = isActive ? 'Live' : 'Completed';
    const card = document.createElement('div');
    card.className = 'env-card';
    card.style.opacity = isActive ? '1' : '0.72';
    card.innerHTML = `<div class="env-card-top"><span class="env-ip">${e.src_ip}</span><span style="font-size:9px;padding:2px 7px;border-radius:10px;background:${statusColor}22;color:${statusColor};border:1px solid ${statusColor}44;font-weight:700">${statusLabel}</span></div>
      <div class="env-host"><i class="fa-solid fa-server" style="margin-right:5px;color:var(--t4)"></i>${e.hostname||'—'}</div>
      <div class="env-services">${(e.services||[]).map(s=>`<span class="env-svc">${s}</span>`).join('')}</div>
      <div class="env-footer"><i class="fa-regular fa-clock"></i> ${age} · <i class="fa-solid fa-bolt"></i> ${e.interaction_count!=null?e.interaction_count:(e.engagement_log||[]).length} interactions</div>`;
    c.appendChild(card);
  });
}

/* ── Full pages ── */
const ATTACKERS_PG_SIZE = 25;
let _fullAttackers = [];
let _attackersSort = { key: 'threat_score', dir: -1 };
let _attackersPage = 1;

async function loadFullAttackers() {
  try {
    const d = await (await fetch('/api/attackers?limit=200')).json();
    _fullAttackers = d.attackers || [];
    _attackersPage = 1;
    renderFullAttackers();
  } catch(e) {}
}

function filterFullAttackers() { _attackersPage = 1; renderFullAttackers(); }

function sortFullAttackers(key) {
  if (_attackersSort.key === key) _attackersSort.dir *= -1;
  else _attackersSort = { key, dir: key === 'src_ip' || key === 'classified_intent' || key === 'attacker_tier' ? 1 : -1 };
  renderFullAttackers();
}

function renderFullAttackers() {
  const tb = document.getElementById('full-attackers-tbody');
  const q = (document.getElementById('attackers-search')?.value || '').trim().toLowerCase();

  let arr = _fullAttackers;
  if (q) {
    arr = arr.filter(a =>
      (a.src_ip||'').toLowerCase().includes(q) ||
      (a.classified_intent||'').toLowerCase().includes(q) ||
      (a.attacker_tier||'').toLowerCase().includes(q));
  }

  const { key, dir } = _attackersSort;
  arr = arr.slice().sort((x, y) => {
    let vx = key === 'ttps' ? (x.ttps||[]).length : x[key];
    let vy = key === 'ttps' ? (y.ttps||[]).length : y[key];
    if (typeof vx === 'string' || typeof vy === 'string') { vx = (vx||'').toLowerCase(); vy = (vy||'').toLowerCase(); }
    else { vx = vx || 0; vy = vy || 0; }
    return vx > vy ? dir : vx < vy ? -dir : 0;
  });

  document.getElementById('full-attacker-count').textContent = `${arr.length} profiles`;
  if (!arr.length) {
    tb.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--t4);padding:32px;font-family:var(--sans)"><i class="fa-solid fa-circle-info" style="margin-right:6px"></i>No matching profiles</td></tr>';
    document.getElementById('attackers-pagination').innerHTML = '';
    return;
  }

  const totalPages = Math.max(1, Math.ceil(arr.length / ATTACKERS_PG_SIZE));
  _attackersPage = Math.min(_attackersPage, totalPages);
  const pageArr = arr.slice((_attackersPage-1)*ATTACKERS_PG_SIZE, _attackersPage*ATTACKERS_PG_SIZE);

  tb.innerHTML = '';
  pageArr.forEach(a => {
    const s = a.threat_score||0;
    const cls = s>=90?'critical':s>=70?'high':s>=40?'medium':'low';
    const tier = (a.attacker_tier||'beginner').replace(' ','_');
    const tr = document.createElement('tr');
    if (s === 100) tr.classList.add('row-maxscore');
    tr.onclick = () => openModal(a.src_ip);
    tr.innerHTML = `<td style="color:var(--cyan);font-weight:700">${a.src_ip}</td>
      <td><span class="score-pill ${cls}">${s.toFixed(0)}</span></td>
      <td style="color:var(--t2)">${(a.classified_intent||'—').replace(/_/g,' ')}</td>
      <td><span class="tier-badge ${tier}">${(a.attacker_tier||'—').replace(/_/g,' ')}</span></td>
      <td style="color:var(--purple)">${(a.ttps||[]).length}</td>
      <td>${a.total_commands||0}</td>
      <td style="color:var(--t3)">${a.first_seen?timeSince(a.first_seen):'—'}</td>
      <td style="color:var(--t3)">${a.last_seen?timeSince(a.last_seen):'—'}</td>
      <td><button class="btn btn-sm btn-secondary" onclick="event.stopPropagation();openModal('${a.src_ip}')"><i class="fa-solid fa-eye"></i></button></td>`;
    tb.appendChild(tr);
  });

  renderAttackersPagination(totalPages);
}

function renderAttackersPagination(totalPages) {
  const el = document.getElementById('attackers-pagination');
  if (!el) return;
  if (totalPages <= 1) { el.innerHTML = ''; return; }
  const p = _attackersPage;
  let html = `<button ${p<=1?'disabled':''} onclick="goToAttackersPage(${p-1})"><i class="fa-solid fa-angle-left"></i></button>`;
  const start = Math.max(1, p-2), end = Math.min(totalPages, p+2);
  for (let i = start; i <= end; i++) {
    html += `<button class="${i===p?'active':''}" onclick="goToAttackersPage(${i})">${i}</button>`;
  }
  html += `<button ${p>=totalPages?'disabled':''} onclick="goToAttackersPage(${p+1})"><i class="fa-solid fa-angle-right"></i></button>`;
  html += `<span>Page ${p} of ${totalPages}</span>`;
  el.innerHTML = html;
}
function goToAttackersPage(n) { _attackersPage = n; renderFullAttackers(); }
function sparklineSvg(history) {
  const data = (history && history.length) ? history : new Array(24).fill(0);
  const max = Math.max(...data, 1);
  const w = 100, h = 24, step = w / (data.length - 1);
  const pts = data.map((v, i) => `${(i*step).toFixed(1)},${(h - (v/max)*h).toFixed(1)}`).join(' ');
  return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="width:100%;height:24px;margin:4px 0;display:block">
    <polyline points="${pts}" fill="none" stroke="#ff5252" stroke-width="1.5" vector-effect="non-scaling-stroke"/>
  </svg>`;
}
async function loadFullEnvs() {
  try {
    const [ed, hd] = await Promise.all([
      fetch('/api/environments').then(r=>r.json()),
      fetch('/api/honeypots').then(r=>r.json()),
    ]);

    // Sensors grid
    const sensors = hd.sensors || [];
    const sg = document.getElementById('sensors-grid');
    if (sg) {
      const totalHits = hd.total_hits || 0;
      const uniq = hd.unique_attackers || 0;
      document.getElementById('sensors-summary').textContent = `${totalHits} total hits · ${uniq} unique attackers`;
      sg.innerHTML = sensors.map(s => {
        const hitColor = s.hits > 0 ? '#ff5252' : 'var(--t4)';
        const dot = s.status==='online' ? '#4caf50' : '#e53935';
        const dotCls = s.status==='online' ? 'status-dot-pulse' : '';
        const last = s.last_seen ? timeSince(s.last_seen) : 'never';
        return `<div style="background:var(--bg3);border:1px solid var(--border2);border-radius:8px;padding:14px">
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">
            <div class="${dotCls}" style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0"></div>
            <span style="font-weight:700;color:var(--t1);font-size:13px">${s.protocol}</span>
            <span style="margin-left:auto;color:var(--t4);font-size:11px">:${s.port}</span>
          </div>
          <div style="font-size:22px;font-weight:800;color:${hitColor};margin-bottom:4px">${s.hits}</div>
          ${sparklineSvg(s.history_24h)}
          <div style="font-size:11px;color:var(--t4)">hits · last: ${last}</div>
        </div>`;
      }).join('');
    }

    // Recent sessions table
    const sessions = hd.recent_sessions || [];
    document.getElementById('sessions-count').textContent = `${sessions.length} shown`;
    const stb = document.getElementById('sessions-tbody');
    if (stb) {
      if (!sessions.length) {
        stb.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--t4);padding:24px;font-family:var(--sans)">No sessions yet</td></tr>';
      } else {
        stb.innerHTML = sessions.map(s => {
          const cmds = (s.commands||[]).length;
          const dur = s.duration_secs ? s.duration_secs.toFixed(1)+'s' : '—';
          const ago = s.start_time ? timeSince(s.start_time) : '—';
          const ip = s.src_ip||'—';
          return `<tr style="cursor:pointer" onclick="openHpModal('${ip}')">
            <td style="color:var(--cyan);font-weight:700">${ip}</td>
            <td style="color:var(--t2)">${s.protocol||'ssh'}</td>
            <td style="color:var(--t3)">${s.username||'—'}</td>
            <td style="color:var(--purple);font-weight:600">${cmds}</td>
            <td style="color:var(--t3)">${dur}</td>
            <td style="color:var(--t4)">${ago}</td>
            <td><button class="btn btn-sm btn-secondary" onclick="event.stopPropagation();openHpModal('${ip}')"><i class="fa-solid fa-magnifying-glass"></i></button></td>
          </tr>`;
        }).join('');
      }
    }

    // Deception environments
    const envs = ed.environments||[];
    document.getElementById('envs-count').textContent = `${envs.length} active`;
    renderEnvCards('envs-full', envs);
  } catch(e) { console.error('loadFullEnvs', e); }
}
let _fullResponses = [];
// Old action names (pre-deception-refactor) map onto their new equivalents so
// historical response_log rows still display with current language/colors —
// this platform never blocks attackers, so no action should ever read "block".
const RESP_ACTION_ALIAS = {
  block_emergency: 'escalate_monitoring',
  isolate_alert:   'deep_capture',
  slow_redirect:   'adaptive_delay',
  manual_block:    'escalate_monitoring',
};
const RESP_ACTION_STYLE = {
  escalate_monitoring: 'background:#448AFF;color:#fff',
  deep_capture:        'background:#E040FB;color:#fff',
  adaptive_delay:      'background:#FFD600;color:#0a0a0a',
  log_only:            'background:#666;color:#ddd',
};
const RESP_ACTION_LABEL = {
  escalate_monitoring: 'Escalate Monitoring',
  deep_capture:        'Deep Capture',
  adaptive_delay:      'Adaptive Delay',
  log_only:             'Log Only',
};
function normResponseAction(action) { return RESP_ACTION_ALIAS[action] || action; }
async function loadResponses() {
  try {
    const d = await (await fetch('/api/response/log')).json();
    _fullResponses = d.log || [];
    filterResponses();
  } catch(e) {}
}
function filterResponses() {
  const action = document.getElementById('resp-filter-action')?.value || '';
  const ip = (document.getElementById('resp-filter-ip')?.value || '').trim().toLowerCase();
  const min = parseFloat(document.getElementById('resp-filter-score-min')?.value);
  const max = parseFloat(document.getElementById('resp-filter-score-max')?.value);
  const date = document.getElementById('resp-filter-date')?.value || '';

  const log = _fullResponses.filter(r => {
    if (action && normResponseAction(r.action) !== action) return false;
    if (ip && !(r.src_ip||'').toLowerCase().includes(ip)) return false;
    if (!isNaN(min) && (r.threat_score||0) < min) return false;
    if (!isNaN(max) && (r.threat_score||0) > max) return false;
    if (date && r.timestamp) {
      const d = new Date((r.timestamp*1000) + TZ_OFFSET_MS).toISOString().slice(0,10);
      if (d !== date) return false;
    }
    return true;
  });

  const tb = document.getElementById('response-tbody');
  if (!log.length) {
    tb.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--t4);padding:28px;font-family:var(--sans)"><i class="fa-solid fa-circle-info" style="margin-right:6px"></i>No response actions match</td></tr>';
    return;
  }
  tb.innerHTML = '';
  log.forEach((r, i) => {
    const action = normResponseAction(r.action);
    const style = RESP_ACTION_STYLE[action] || 'background:#666;color:#ddd';
    const label = RESP_ACTION_LABEL[action] || action.replace(/_/g,' ');
    const rowId = `resp-detail-${i}`;
    const tr = document.createElement('tr');
    tr.onclick = () => toggleResponseDetail(rowId);
    tr.innerHTML = `<td style="width:24px"><i class="fa-solid fa-chevron-right resp-chevron"></i></td>
      <td><span style="${style};font-weight:600;padding:3px 9px;border-radius:4px;font-size:10.5px;text-transform:uppercase;letter-spacing:.03em">${label}</span></td>
      <td style="color:var(--cyan)">${r.src_ip||'—'}</td>
      <td>${r.threat_score!=null?r.threat_score.toFixed(0):'—'}</td>
      <td style="color:var(--t3)">${fmtTsFull(r.timestamp)} UTC+3</td>`;
    tb.appendChild(tr);
    const detailTr = document.createElement('tr');
    detailTr.id = rowId;
    detailTr.style.display = 'none';
    detailTr.innerHTML = `<td colspan="5" style="background:var(--surface2);color:var(--t3);font-size:11.5px;padding:10px 16px 10px 40px">
      <i class="fa-solid fa-circle-info" style="margin-right:6px;color:var(--t4)"></i>${r.reason || 'No additional detail available.'}
    </td>`;
    tb.appendChild(detailTr);
  });
}
function toggleResponseDetail(rowId) {
  const el = document.getElementById(rowId);
  if (!el) return;
  const showing = el.style.display !== 'none';
  el.style.display = showing ? 'none' : 'table-row';
  const chevron = el.previousElementSibling?.querySelector('.resp-chevron');
  if (chevron) chevron.style.transform = showing ? '' : 'rotate(90deg)';
}

/* ════════════════════════════════════════
   MODAL
════════════════════════════════════════ */
// Maps event severity label → representative score for IPs not yet profiled
const SEV_SCORE = { critical: 88, high: 68, medium: 45, low: 18 };

async function openModal(ip, sourceEvent = null) {
  state.selectedIP = ip;
  setText('modal-ip', ip);
  ['modal-intent','modal-tier','modal-sessions','modal-first','modal-last'].forEach(id=>setText(id,'…'));
  setText('modal-score-val','…');
  document.getElementById('modal-ttps').innerHTML = '<span style="color:var(--t4);font-size:11px">Loading…</span>';
  document.getElementById('profile-modal').classList.remove('hidden');

  let p = null;
  let hasProfile = false;
  try {
    const r = await fetch('/api/attackers/'+ip);
    if (r.ok) { p = await r.json(); hasProfile = true; }
  } catch { /* fall through to event-based fallback */ }

  if (!hasProfile) {
    // No attacker profile yet — derive score from the event's severity so the
    // modal stays consistent with the severity badge the user just clicked.
    const sev = sourceEvent?.severity || 'low';
    p = {
      classified_intent: sourceEvent?.attack_type || 'unknown',
      attacker_tier: 'unknown',
      session_count: 0,
      total_commands: 0,
      threat_score: SEV_SCORE[sev] ?? SEV_SCORE.low,
      ttps: [],
    };
  }

  // Score source label so users understand event score vs cumulative profile score
  const scoreLabel = document.getElementById('modal-score-label');
  if (scoreLabel) {
    scoreLabel.textContent = hasProfile ? 'profile score' : 'event severity score';
    scoreLabel.style.color = hasProfile ? 'var(--t3)' : '#ef5350';
  }

  setText('modal-intent',(p.classified_intent||'—').replace(/_/g,' '));
  setText('modal-tier',(p.attacker_tier||'—').replace(/_/g,' '));
  setText('modal-sessions', hasProfile
    ? `${p.session_count||0} sessions · ${p.total_commands||0} cmds`
    : 'Not yet profiled by behavior engine');
  setText('modal-first', hasProfile && p.first_seen ? fmtTs(p.first_seen)+' UTC+3' : '—');
  setText('modal-last',  hasProfile && p.last_seen  ? fmtTs(p.last_seen) +' UTC+3' : '—');
  setText('modal-score-val',(p.threat_score||0).toFixed(0));
  const g = document.getElementById('modal-ttps');
  const ttps = p.ttps||[];
  g.innerHTML = ttps.length
    ? ttps.slice(0,16).map(t=>`<span class="ttp-chip" title="${t.technique_name||''}">${t.technique_id}</span>`).join('')
    : '<span style="color:var(--t4);font-size:11px">No TTPs detected</span>';
  drawGauge('modal-gauge', p.threat_score||0, 180, 100);
}
function handleModalBg(e) { if (e.target === document.getElementById('profile-modal')) closeModal(); }
function closeModal() { document.getElementById('profile-modal').classList.add('hidden'); state.selectedIP = null; }
// This is a deception platform — we never block attacker IPs. This escalates
// capture/engagement instead: full-capture logging, an immediate CBEE bait
// injection, and a digital twin build/refresh.
async function escalateIP() {
  if (!state.selectedIP) return;
  if (!confirm(`Escalate monitoring on ${state.selectedIP}?\nThis enables full-capture logging, deploys CBEE bait, and builds a digital twin. The attacker is never blocked or disconnected.`)) return;
  try {
    await fetch('/api/response/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...AUTH.header() },
      body: JSON.stringify({ src_ip: state.selectedIP }),
    });
  } catch(e) {}
  closeModal(); fetchStats();
}

/* ════════════════════════════════════════
   HONEYPOT IP DETAIL MODAL
════════════════════════════════════════ */

function closeHpModal() {
  document.getElementById('hp-modal').classList.add('hidden');
}

async function openHpModal(ip) {
  const modal = document.getElementById('hp-modal');
  const body  = document.getElementById('hp-modal-body');
  document.getElementById('hp-modal-ip').textContent = ip;
  body.innerHTML = '<div style="text-align:center;color:var(--t4);padding:32px"><i class="fa-solid fa-spinner fa-spin"></i> Loading…</div>';
  modal.classList.remove('hidden');

  try {
    const d = await fetch(`/api/honeypots/sessions/${ip}`).then(r => r.json());

    const sev = c => c === 'critical' ? '#ff1744' : c === 'high' ? '#e53935' : c === 'medium' ? '#ffc107' : '#4caf50';

    // ── Summary chips ─────────────────────────────────────────────────────
    const chips = [
      { label: 'Sessions',    val: d.session_count,                      color: '#ff5252' },
      { label: 'Events',      val: d.event_count,                        color: '#ef5350' },
      { label: 'Commands',    val: d.all_commands.length,                 color: '#b71c1c' },
      { label: 'Ports hit',   val: (d.ports_hit||[]).join(', ')||'—',    color: '#4caf50' },
    ].map(c => `<div style="background:var(--bg3);border:1px solid var(--border2);border-radius:8px;padding:10px 14px;flex:1;min-width:100px">
      <div style="font-size:20px;font-weight:800;color:${c.color}">${c.val}</div>
      <div style="font-size:11px;color:var(--t4);margin-top:2px">${c.label}</div>
    </div>`).join('');

    // ── Credentials tried ────────────────────────────────────────────────
    const credRows = (d.sessions||[]).filter(s=>s.username||s.password).map(s =>
      `<tr><td style="color:#ef5350;font-family:monospace">${s.username||'—'}</td>
           <td style="color:#e53935;font-family:monospace">${s.password||'—'}</td>
           <td style="color:var(--t4);font-size:11px">${s.start_time ? timeSince(s.start_time) : '—'}</td></tr>`
    ).join('');

    // ── Commands ──────────────────────────────────────────────────────────
    const cmdRows = d.all_commands.length
      ? d.all_commands.map(c =>
          `<tr><td style="font-family:monospace;color:#ff5252;word-break:break-all">${escHtml(c.cmd)}</td>
               <td style="color:var(--t4);font-size:11px;white-space:nowrap">${c.time ? timeSince(c.time) : '—'}</td></tr>`
        ).join('')
      : '<tr><td colspan="2" style="color:var(--t4);text-align:center;padding:16px">No commands recorded</td></tr>';

    // ── Attack events ─────────────────────────────────────────────────────
    const evtRows = (d.events||[]).slice(0,30).map(e =>
      `<tr>
        <td><span style="color:${sev(e.severity)};font-weight:600;font-size:11px">${(e.severity||'').toUpperCase()}</span></td>
        <td style="color:var(--t2)">${(e.attack_type||'').replace(/_/g,' ')}</td>
        <td style="color:var(--t3)">:${e.dst_port||'?'}</td>
        <td style="color:var(--t4);font-size:11px">${e.timestamp ? timeSince(e.timestamp) : '—'}</td>
      </tr>`
    ).join('') || '<tr><td colspan="4" style="color:var(--t4);text-align:center;padding:16px">No events</td></tr>';

    // ── Attack types ──────────────────────────────────────────────────────
    const typeChips = (d.attack_types||[]).map(t =>
      `<span style="background:rgba(229,57,53,0.15);color:#ff5252;border:1px solid rgba(229,57,53,0.3);
        border-radius:4px;padding:2px 8px;font-size:11px;font-weight:600">${t.replace(/_/g,' ')}</span>`
    ).join(' ') || '<span style="color:var(--t4);font-size:12px">None</span>';

    body.innerHTML = `
      <!-- Summary -->
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:20px">${chips}</div>

      <!-- Attack types -->
      <div style="margin-bottom:20px">
        <div style="font-size:11px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Attack Types</div>
        <div style="display:flex;flex-wrap:wrap;gap:6px">${typeChips}</div>
      </div>

      ${credRows ? `
      <!-- Credentials -->
      <div style="margin-bottom:20px">
        <div style="font-size:11px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Credentials Tried</div>
        <div style="overflow-x:auto;max-height:160px;overflow-y:auto">
          <table class="data-table">
            <thead><tr><th>Username</th><th>Password</th><th>When</th></tr></thead>
            <tbody>${credRows}</tbody>
          </table>
        </div>
      </div>` : ''}

      <!-- Commands -->
      <div style="margin-bottom:20px">
        <div style="font-size:11px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Commands Executed <span style="color:var(--t4);font-weight:400">(${d.all_commands.length})</span></div>
        <div style="overflow-x:auto;max-height:220px;overflow-y:auto">
          <table class="data-table">
            <thead><tr><th>Command</th><th>When</th></tr></thead>
            <tbody>${cmdRows}</tbody>
          </table>
        </div>
      </div>

      <!-- Events -->
      <div>
        <div style="font-size:11px;font-weight:700;color:var(--t3);text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px">Alert Events <span style="color:var(--t4);font-weight:400">(${d.event_count} total, showing ${Math.min(d.event_count,30)})</span></div>
        <div style="overflow-x:auto;max-height:220px;overflow-y:auto">
          <table class="data-table">
            <thead><tr><th>Severity</th><th>Type</th><th>Port</th><th>When</th></tr></thead>
            <tbody>${evtRows}</tbody>
          </table>
        </div>
      </div>
    `;
  } catch(e) {
    body.innerHTML = `<div style="color:#e53935;padding:24px">Failed to load data for ${ip}</div>`;
  }
}

function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

/* ════════════════════════════════════════
   GAUGE (shared)
════════════════════════════════════════ */
function drawGauge(canvasId, score, w, h) {
  const c = document.getElementById(canvasId); if (!c) return;
  const ctx = c.getContext('2d'); const dpr = window.devicePixelRatio||1;
  c.width=w*dpr; c.height=h*dpr; c.style.width=w+'px'; c.style.height=h+'px';
  ctx.setTransform(1,0,0,1,0,0); ctx.scale(dpr,dpr);
  const cx=w/2, cy=h-8, r=Math.min(w/2-12,h-18);
  ctx.beginPath(); ctx.arc(cx,cy,r,Math.PI,2*Math.PI); ctx.lineWidth=13; ctx.strokeStyle='rgba(255,82,82,0.05)'; ctx.lineCap='round'; ctx.stroke();
  if (score>0) {
    const col = score>=90?'#e53935':score>=70?'#ef5350':score>=40?'#b71c1c':'#4caf50';
    ctx.shadowBlur=12; ctx.shadowColor=col;
    ctx.beginPath(); ctx.arc(cx,cy,r,Math.PI,Math.PI+(score/100)*Math.PI); ctx.lineWidth=13; ctx.strokeStyle=col; ctx.lineCap='round'; ctx.stroke();
    ctx.shadowBlur=0;
  }
}

/* ════════════════════════════════════════
   CBEE
════════════════════════════════════════ */
const BIAS_COLORS = {curiosity_gap:'#ef5350',confirmation_bias:'#b71c1c',sunk_cost:'#4caf50',authority_signal:'#ff5252',scarcity_framing:'#e53935'};
const BIAS_LABELS = {curiosity_gap:'Curiosity Gap',confirmation_bias:'Confirmation Bias',sunk_cost:'Sunk Cost Trap',authority_signal:'Authority Signals',scarcity_framing:'Scarcity Framing'};

async function loadCBEE() {
  try {
    const [pd, id] = await Promise.all([fetch('/api/cbee/profiles').then(r=>r.json()), fetch('/api/cbee/injections').then(r=>r.json())]);
    const profiles = pd.profiles||[], inj = id.injections||[];
    setText('cbee-kpi-profiles', profiles.length||'—');
    setText('cbee-kpi-inj', inj.length||'—');
    if (profiles.length) {
      const cnt={}; profiles.forEach(p=>cnt[p.dominant]=(cnt[p.dominant]||0)+1);
      const top=Object.entries(cnt).sort((a,b)=>b[1]-a[1])[0]?.[0];
      setText('cbee-kpi-dom',(BIAS_LABELS[top]||top||'—').split(' ')[0]);
    }
    renderCBEEProfiles(profiles); renderCBEEInj(inj);
  } catch(e) {}
}
let _cbeeRadarCharts = [];
function renderCBEEProfiles(profiles) {
  const el = document.getElementById('cbee-profiles');
  _cbeeRadarCharts.forEach(c => c.destroy());
  _cbeeRadarCharts = [];
  if (!profiles.length) { el.innerHTML='<div class="feed-empty"><i class="fa-solid fa-brain" style="font-size:24px;color:rgba(239,83,80,0.2)"></i>No active sessions</div>'; return; }
  el.innerHTML = '';
  profiles.forEach((p, i) => {
    const bars = Object.keys(BIAS_LABELS).map(k=>{
      const v=Math.round(p[k]||0),c=BIAS_COLORS[k],dom=k===p.dominant;
      return `<div class="pbar-row"><div class="pbar-label${dom?' dom':''}">${BIAS_LABELS[k]}${dom?' ★':''}</div><div class="pbar-track"><div class="pbar-fill" style="width:${v}%;background:${c};${dom?'box-shadow:0 0 8px '+c:''}"></div></div><div class="pbar-val" style="${dom?'color:'+c:''}">${v}</div></div>`;
    }).join('');
    const canvasId = `cbee-radar-${i}`;
    const card = document.createElement('div'); card.className='profile-card';
    card.innerHTML = `<div class="profile-top"><span class="env-ip">${p.src_ip}</span><span style="font-family:var(--mono);font-size:11px;color:var(--t3)">overall ${(p.overall||0).toFixed(1)}</span><span class="dom-tag">${BIAS_LABELS[p.dominant]||p.dominant}</span></div>
      <div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">
        <div style="flex:1;min-width:160px">${bars}</div>
        <div style="width:150px;height:150px;flex-shrink:0"><canvas id="${canvasId}"></canvas></div>
      </div>`;
    el.appendChild(card);

    const ctx = document.getElementById(canvasId)?.getContext('2d');
    if (ctx && typeof Chart !== 'undefined') {
      const labels = Object.keys(BIAS_LABELS).map(k => BIAS_LABELS[k]);
      const values = Object.keys(BIAS_LABELS).map(k => p[k] || 0);
      _cbeeRadarCharts.push(new Chart(ctx, {
        type: 'radar',
        data: { labels, datasets: [{ data: values, backgroundColor: 'rgba(239,83,80,0.15)', borderColor: '#ef5350', borderWidth: 1.5, pointRadius: 2, pointBackgroundColor: '#ef5350' }] },
        options: {
          responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { display: false } },
          scales: { r: { min: 0, max: 100, ticks: { display: false, stepSize: 25 },
            grid: { color: 'rgba(255,82,82,0.08)' }, angleLines: { color: 'rgba(255,82,82,0.08)' },
            pointLabels: { color: '#8a8a8a', font: { size: 8 } } } },
        },
      }));
    }
  });
}
function renderCBEEInj(inj) {
  const el = document.getElementById('cbee-injections');
  if (!inj.length) { el.innerHTML='<div class="feed-empty" style="min-height:80px;font-size:11px;color:var(--t4)">None fired yet</div>'; return; }
  el.innerHTML='';
  const STALE_SECS = 3600; // 1h — a bait injection still "Pending" past this is stuck, not just recent
  inj.forEach(x=>{
    const c=BIAS_COLORS[x.bias_trigger]||'#8a8a8a';
    const age = x.created_at ? (Date.now()/1000 - x.created_at) : 0;
    const stale = !x.executed && age > STALE_SECS;
    const statusLabel = x.executed ? '✓ Injected' : (stale ? '⚠ Stale — never executed' : 'Pending');
    const statusColor = x.executed ? '#4caf50' : (stale ? '#e53935' : '#8a8a8a');
    const card=document.createElement('div'); card.className='inj-card'; card.style.borderLeftColor=c;
    card.innerHTML=`<div style="display:flex;align-items:center;gap:7px;margin-bottom:5px;flex-wrap:wrap"><i class="fa-solid fa-syringe" style="color:${c}"></i><span style="color:var(--cyan);font-weight:700">${x.src_ip}</span><span style="font-size:9px;font-weight:800;text-transform:uppercase;letter-spacing:0.5px;padding:1px 7px;border-radius:10px;background:${c}22;color:${c};border:1px solid ${c}55">${(x.bias_trigger||'').replace(/_/g,' ')}</span><span style="margin-left:auto;color:var(--t4);font-size:10px">${timeSince(x.created_at)}</span></div><div style="color:var(--t3)">Score <b style="color:#ef5350">${(x.bias_score||0).toFixed(1)}</b> · Assets <b style="color:var(--t2)">${(x.assets||[]).length}</b> · <span style="color:${statusColor};font-weight:${stale?'700':'400'}">${statusLabel}</span></div>`;
    el.appendChild(card);
  });
}
async function scoreSessionCBEE() {
  const out = document.getElementById('cbee-score-out');
  const cmds = document.getElementById('cbee-cmds').value.split('\n').map(c=>c.trim()).filter(Boolean);
  const dur = parseFloat(document.getElementById('cbee-dur').value)||0;
  const logins = parseInt(document.getElementById('cbee-logins').value)||1;
  let d;
  try { d = await (await fetch('/api/cbee/score',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({commands:cmds,duration_secs:dur,login_attempts:logins})})).json(); }
  catch { d = {curiosity_gap:72,confirmation_bias:38,sunk_cost:55,authority_signal:91,scarcity_framing:44,overall:60,dominant:'authority_signal'}; }
  out.style.display='flex';
  out.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px"><b style="font-size:12px">Analysis Result</b><span style="font-family:var(--mono);color:var(--t3);font-size:11px">Overall <b style="color:#ef5350;font-size:14px">${(d.overall||0).toFixed(1)}</b></span></div>` +
    Object.keys(BIAS_LABELS).map(k=>{const v=Math.round(d[k]||0),c=BIAS_COLORS[k],dom=k===d.dominant;return `<div class="s-row"><div class="s-lbl${dom?' dom':''}">${BIAS_LABELS[k]}${dom?' ★':''}</div><div class="s-track"><div class="s-fill" style="width:${v}%;background:${c}"></div></div><div class="s-val">${v}</div></div>`;}).join('');
}

/* ════════════════════════════════════════
   DEMO DATA (when no live MongoDB)
════════════════════════════════════════ */
function animateVal(id, from, to, dur) {
  const el = document.getElementById(id); if (!el) return;
  const start = performance.now();
  const step = now => { const t=Math.min((now-start)/dur,1); el.textContent=Math.round(from+(to-from)*(1-Math.pow(1-t,3))).toLocaleString(); if(t<1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}
// countUp-once-then-static: animates a KPI card from 0 on its first render (mount),
// then just updates the text directly on subsequent polls so it doesn't re-animate every 2s.
const _kpiMounted = new Set();
function setKpi(id, value) {
  const n = Number(value) || 0;
  if (_kpiMounted.has(id)) { setText(id, fmtNum(n)); return; }
  _kpiMounted.add(id);
  animateVal(id, 0, n, 1500);
}
window.animateVal = animateVal;
window.setKpi = setKpi;

/* ── Utils ── */
function setText(id, v){ const el=document.getElementById(id); if(el) el.textContent=v; }
function fmtNum(n){ return n==null?'—':Number(n).toLocaleString(); }
function timeSince(ts){ if(!ts) return '—'; const s=Math.floor(Date.now()/1000-ts); if(s<60) return s+'s ago'; if(s<3600) return Math.floor(s/60)+'m ago'; if(s<86400) return Math.floor(s/3600)+'h ago'; return Math.floor(s/86400)+'d ago'; }
