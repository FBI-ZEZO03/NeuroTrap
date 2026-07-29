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
  geoMap: null,
  timelineChart: null,
  breakdownChart: null,
  feedItems: [],
  feedPage: 0,
  eventsFeedPage: 0,
  timelineBuckets: new Array(60).fill(0),
  selectedIP: null,
  loaded: { intel:false, cbee:false, twin:false, soc:false, attackers:false, responses:false, environments:false, geomap:false, mitre:false, behavior:false },
  twins: [], selectedTwin: null,
};

const BREADCRUMBS = {
  dashboard:'Dashboard <span>/</span> Operations',
  attackers:'Threat Actors <span>/</span> Operations',
  events:'Live Events <span>/</span> Operations',
  environments:'Honeypots <span>/</span> Operations',
  responses:'Response Log <span>/</span> Operations',
  intel:'Threat Intelligence <span>/</span> Intelligence',
  geomap:'Geo Map <span>/</span> Intelligence',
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
    [3400, () => { if (typeof loadGeoMapMarkers==='function') loadGeoMapMarkers(); }],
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
  const RANK_COLORS = ['#f43f5e','#f59e0b','#a855f7','#6366f1','#22d3ee','#10b981','#3b82f6','#ec4899','#14b8a6','#8b5cf6'];
  el.style.maxHeight = '420px';
  el.style.overflowY = 'auto';
  el.innerHTML = countries.map((c, i) => {
    const pct   = Math.round((c.count / max) * 100);
    const color = RANK_COLORS[i] || '#475569';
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
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  if (el) el.classList.add('active');
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  const sec = document.getElementById('sec-' + section);
  if (sec) sec.classList.add('active');
  document.getElementById('breadcrumb').innerHTML = BREADCRUMBS[section] || section;
  window.scrollTo(0, 0);
  // close mobile sidebar
  document.getElementById('sidebar').classList.remove('open');

  // Section data — preloaded sections render instantly; others fetch on demand
  if (section === 'intel') {
    if (!state.loaded.intel) { loadIntel(); state.loaded.intel = true; }
    setTimeout(() => { if (state.map) state.map.invalidateSize(); }, 50);
  }
  if (section === 'geomap') {
    if (!state.loaded.geomap) { initGeoMap(); loadGeoMapMarkers(); state.loaded.geomap = true; }
    else setTimeout(() => { if (state.geoMap) state.geoMap.invalidateSize(); }, 50);
    if (state.geoMap) setTimeout(() => state.geoMap.invalidateSize(), 50);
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
   GEO MAP
════════════════════════════════════════ */

const GEO_SERVER   = { lat: 49.4282, lon: 10.9796, city: 'Oberasbach, Bavaria DE' };
const GEO_COLORS   = { critical:'#f43f5e', high:'#f59e0b', medium:'#a855f7', low:'#22d3ee' };
let _geoMarkers    = new Map();   // ip → L.marker
let _geoArcs       = new Map();   // ip → L.polyline
let _geoKnownIPs   = new Set();
let _geoScores     = new Map();   // ip → highest threat score seen (never downgrade)
let _geoRefreshId  = null;
let _geoGridDebounce = null;

// Called on every new_event: if we already know this IP's position, draw a
// fresh attack arc and flash a pulse ring so the map reacts in real time.
function _liveGeoHit(ip) {
  if (!state.geoMap || !_geoMarkers.has(ip)) return;
  const pos = _geoMarkers.get(ip).getLatLng();
  const c   = GEO_COLORS[_geoSev(_geoScores.get(ip) || 0)];
  _drawArc(pos.lat, pos.lng, c, ip);
  const ring = L.circleMarker([pos.lat, pos.lng], {
    radius: 22, color: c, fill: false, weight: 2, opacity: 0.9,
  }).addTo(state.geoMap);
  let op = 0.9;
  const fade = setInterval(() => {
    op -= 0.07;
    if (op <= 0) { clearInterval(fade); try { state.geoMap.removeLayer(ring); } catch(_) {} }
    else ring.setStyle({ opacity: op });
  }, 60);
}

function _geoSev(score) {
  return score >= 90 ? 'critical' : score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low';
}

function initMap() {}  // no-op — intel attack-map removed

function initGeoMap() {
  if (state.geoMap) return;
  const m = L.map('geomap-map', {
    zoomControl: false, scrollWheelZoom: true,
    attributionControl: false, minZoom: 2, maxZoom: 12,
  });
  L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom: 18 }).addTo(m);
  L.control.zoom({ position: 'bottomright' }).addTo(m);
  m.setView([28, 12], 2);
  state.geoMap = m;

  // Server (victim) marker
  const sIcon = L.divIcon({
    className: '', iconSize: [0,0], iconAnchor: [0,0],
    html: `<div class="geo-server-wrap">
             <div class="geo-server-ring"></div>
             <div class="geo-server-ring geo-server-ring-2"></div>
             <div class="geo-server-dot"></div>
             <div class="geo-server-label">SERVER</div>
           </div>`,
  });
  L.marker([GEO_SERVER.lat, GEO_SERVER.lon], { icon: sIcon, zIndexOffset: 9999 })
    .addTo(m)
    .bindPopup(`<b style="color:#10b981">NeuroTrap Server</b><br/><span style="color:#64748b">${GEO_SERVER.city}</span>`);

  // Auto-refresh every 30s while section is open
  if (_geoRefreshId) clearInterval(_geoRefreshId);
  _geoRefreshId = setInterval(loadGeoMapMarkers, 30000);
}

function _placeGeoMarker(lat, lon, ip, score) {
  const map = state.geoMap;
  if (!map || !lat || !lon) return;

  const sev   = _geoSev(score);
  const c     = GEO_COLORS[sev];
  const r     = sev === 'critical' ? 10 : sev === 'high' ? 8 : sev === 'medium' ? 6 : 4;
  const isNew = !_geoKnownIPs.has(ip);
  const zi    = sev === 'critical' ? 800 : sev === 'high' ? 600 : 400;

  if (_geoMarkers.has(ip)) {
    try { map.removeLayer(_geoMarkers.get(ip)); } catch(_) {}
  }

  const icon = L.divIcon({
    className: '', iconSize: [0,0], iconAnchor: [0,0],
    html: `<div class="geo-marker-wrap">
             <div class="geo-ring" style="width:${r*5}px;height:${r*5}px;color:${c};${isNew?'animation-duration:1.2s':''}"></div>
             <div class="geo-ring geo-ring-2" style="width:${r*5}px;height:${r*5}px;color:${c}"></div>
             <div class="geo-dot" style="width:${r*2}px;height:${r*2}px;background:${c};box-shadow:0 0 ${r*2}px ${c}aa,0 0 4px rgba(0,0,0,0.8)"></div>
           </div>`,
  });

  const marker = L.marker([lat, lon], { icon, zIndexOffset: zi }).addTo(map);
  marker.bindPopup(
    `<b style="color:${c};font-size:13px">${ip}</b><br/>
     <span style="color:#64748b">Score:</span> <span style="color:${c};font-weight:700">${Math.round(score)}</span><br/>
     <span style="color:#64748b">Level:</span> <span style="color:${c};font-weight:600;text-transform:uppercase">${sev}</span>`
  );
  marker.on('click', () => { try { openModal(ip); } catch(_) {} });
  _geoMarkers.set(ip, marker);
  _geoScores.set(ip, score);

  // Animated arc on new IPs
  if (isNew) _drawArc(lat, lon, c, ip);
  _geoKnownIPs.add(ip);
}

function _drawArc(lat1, lon1, color, ip) {
  const map = state.geoMap;
  if (!map) return;
  if (_geoArcs.has(ip)) { try { map.removeLayer(_geoArcs.get(ip)); } catch(_) {} }

  const [lat2, lon2] = [GEO_SERVER.lat, GEO_SERVER.lon];
  const pts = [];
  const steps = 60;
  for (let i = 0; i <= steps; i++) {
    const t    = i / steps;
    const lat  = lat1 + (lat2 - lat1) * t;
    const lon  = lon1 + (lon2 - lon1) * t;
    const bend = Math.sin(Math.PI * t) * 12;
    pts.push([lat + bend, lon]);
  }

  const arc = L.polyline(pts, { color, weight: 1.5, opacity: 0.55, className: 'geo-arc-line' }).addTo(map);

  // Draw animation via SVG stroke-dashoffset
  requestAnimationFrame(() => {
    setTimeout(() => {
      const el = arc.getElement();
      if (el) {
        const len = el.getTotalLength ? el.getTotalLength() : 800;
        el.style.strokeDasharray  = len;
        el.style.strokeDashoffset = len;
        el.style.animation = 'arcDraw 1.8s ease-out forwards';
      }
    }, 80);
  });

  // Fade out arc after 90s
  setTimeout(() => {
    try { map.removeLayer(arc); _geoArcs.delete(ip); } catch(_) {}
  }, 90000);

  _geoArcs.set(ip, arc);
}

function refreshGeoMap() { if (state.geoMap) state.geoMap.invalidateSize(); }

function reloadGeoMap() {
  _geoKnownIPs.clear();   // force re-animation on manual refresh
  loadGeoMapMarkers();
}

let _geoFullscreen = false;
function toggleGeoFullscreen() {
  const card = document.getElementById('geo-map-card');
  const mapDiv = document.getElementById('geomap-map');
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
    mapDiv.style.height = 'clamp(480px,calc(100vh - 300px),820px)';
    btn.innerHTML = '<i class="fa-solid fa-expand"></i>';
  }
  setTimeout(() => { if (state.geoMap) state.geoMap.invalidateSize(); }, 50);
}

let _geoApmBuckets = [];
function _trackApm(newCount) {
  const now = Date.now();
  _geoApmBuckets = _geoApmBuckets.filter(t => now - t < 60000);
  _geoApmBuckets.push(...Array(newCount).fill(now));
  const apm = _geoApmBuckets.length;
  const badge = document.getElementById('geo-apm-badge');
  const val = document.getElementById('geo-apm-val');
  if (badge && val) {
    val.textContent = apm;
    badge.style.display = apm > 0 ? '' : 'none';
  }
}

async function loadGeoMapMarkers() {
  try {
    const d = await fetch('/api/attackers?limit=500').then(r => r.json());
    const attackers = d.attackers || [];
    const now = new Date().toLocaleTimeString('en-GB');

    // KPIs + stats strip
    const mapped    = attackers.filter(a => a.latitude && a.longitude).length;
    const countries = new Set(attackers.map(a => a.country).filter(Boolean)).size;
    const high      = attackers.filter(a => (a.threat_score || 0) >= 70).length;
    const _set = (id, v) => { const e = document.getElementById(id); if(e) e.textContent = v; };
    _set('geo-kpi-total',     attackers.length || '—');
    _set('geo-kpi-countries', countries || '—');
    _set('geo-kpi-active',    high || '—');
    _set('geo-kpi-mapped',    mapped ? `${mapped}/${attackers.length}` : '—');
    _set('geo-stat-total',    attackers.length);
    _set('geo-stat-countries', countries);
    _set('geo-stat-time',     now);
    _set('geo-last-updated',  `Updated ${now}`);
    _set('geomap-ip-count',   `${attackers.length} IPs`);

    // Place markers — count newly added IPs for APM tracker
    const prevSize = _geoKnownIPs.size;
    attackers.forEach(a => {
      if (a.latitude && a.longitude) _placeGeoMarker(a.latitude, a.longitude, a.src_ip, a.threat_score || 0);
    });
    _trackApm(_geoKnownIPs.size - prevSize);

    // IP grid
    _renderGeoIPGrid(attackers);
  } catch(_) {}
}

function _countryFlag(code) {
  if (!code || code.length !== 2) return '';
  return String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1F1E0 - 65 + c.charCodeAt(0)));
}

function _renderGeoIPGrid(attackers) {
  const list = document.getElementById('geomap-ip-list');
  if (!list) return;
  if (!attackers.length) {
    list.innerHTML = '<div class="feed-empty" style="padding:40px 0"><i class="fa-solid fa-crosshairs" style="font-size:28px;color:var(--border-dim)"></i>No attackers yet</div>';
    return;
  }
  // Sort by threat score descending
  const sorted = [...attackers].sort((a,b) => (b.threat_score||0) - (a.threat_score||0));
  list.innerHTML = `<div class="geo-ip-grid">${sorted.map(a => {
    const s   = a.threat_score || 0;
    const sev = _geoSev(s);
    const c   = GEO_COLORS[sev];
    const lbl = sev === 'critical' ? 'CRIT' : sev === 'high' ? 'HIGH' : sev === 'medium' ? 'MED' : 'LOW';
    const pct = Math.min(100, Math.round(s));
    const flag = _countryFlag(a.country_code || a.country);
    const country = a.city ? `${a.city}, ${a.country || ''}` : (a.country || '—');
    const sessions = a.session_count || 0;
    const lastSeen = a.last_seen ? new Date(a.last_seen).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'}) : '';
    return `<div onclick="openModal('${a.src_ip}')"
        style="background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.07);border-top:2px solid ${c};border-radius:8px;padding:12px 14px;cursor:pointer;transition:all .15s;box-shadow:0 2px 12px rgba(0,0,0,0.25)"
        onmouseover="this.style.background='rgba(255,255,255,0.05)';this.style.transform='translateY(-2px)';this.style.boxShadow='0 6px 20px rgba(0,0,0,0.4)'"
        onmouseout="this.style.background='rgba(255,255,255,0.02)';this.style.transform='';this.style.boxShadow='0 2px 12px rgba(0,0,0,0.25)'">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:9px">
        <span style="font-size:8.5px;font-weight:800;color:${c};background:${c}20;border:1px solid ${c}44;border-radius:4px;padding:2px 6px;flex-shrink:0;letter-spacing:.05em">${lbl}</span>
        <span style="font-family:var(--font-mono,'JetBrains Mono',monospace);font-size:12px;color:#22d3ee;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600">${a.src_ip}</span>
        ${lastSeen ? `<span style="font-size:9px;color:var(--text-muted,#64748b);font-family:var(--font-mono,'JetBrains Mono',monospace);flex-shrink:0">${lastSeen}</span>` : ''}
      </div>
      <div style="display:flex;align-items:center;gap:6px;margin-bottom:9px">
        ${flag ? `<span style="font-size:15px;line-height:1;flex-shrink:0">${flag}</span>` : '<i class="fa-solid fa-earth-americas" style="color:#64748b;font-size:11px;flex-shrink:0"></i>'}
        <span style="font-size:11px;color:var(--text-muted,#64748b);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${country}</span>
        <span style="font-size:10px;color:var(--text-muted,#64748b);flex-shrink:0"><i class="fa-solid fa-terminal" style="font-size:8px;margin-right:3px;opacity:.6"></i>${sessions}</span>
      </div>
      <div style="height:3px;background:rgba(255,255,255,0.06);border-radius:2px;overflow:hidden;margin-bottom:5px">
        <div style="height:100%;width:${pct}%;background:linear-gradient(90deg,${c}55,${c});border-radius:2px;transition:width .5s"></div>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span style="font-size:8.5px;color:var(--text-muted,#64748b);font-family:var(--font-mono,'JetBrains Mono',monospace);letter-spacing:.08em">THREAT SCORE</span>
        <span style="font-size:11px;color:${c};font-weight:700;font-family:var(--font-mono,'JetBrains Mono',monospace)">${s.toFixed(1)}</span>
      </div>
    </div>`;
  }).join('')}</div>`;
}

function addMarker(lat, lon, ip, sev) {
  // Use the higher of the event severity and the profile score already on the map.
  const evtScore = sev === 'critical' ? 95 : sev === 'high' ? 75 : sev === 'medium' ? 45 : 15;
  const score = Math.max(evtScore, _geoScores.get(ip) || 0);
  _placeGeoMarker(lat, lon, ip, score);
}

/* ════════════════════════════════════════
   CHARTS
════════════════════════════════════════ */
function initCharts() {
  const mono = { family:'JetBrains Mono', size:10 };
  const tl = document.getElementById('timeline-chart').getContext('2d');
  const grad = tl.createLinearGradient(0,0,0,180);
  grad.addColorStop(0,'rgba(99,102,241,0.25)'); grad.addColorStop(1,'rgba(99,102,241,0)');
  state.timelineChart = new Chart(tl, {
    type:'line',
    data:{ labels:Array.from({length:60},(_,i)=>i%10===0?`-${59-i}m`:''),
      datasets:[{ data:state.timelineBuckets, borderColor:'#6366f1', backgroundColor:grad, fill:true, tension:0.4, pointRadius:0, borderWidth:1.5 }] },
    options:{ animation:false, responsive:true, maintainAspectRatio:true,
      plugins:{ legend:{display:false}, tooltip:{backgroundColor:'#0f1629',borderColor:'#1d2a45',borderWidth:1,titleColor:'#6366f1',bodyColor:'#cbd5e1',titleFont:mono,bodyFont:mono} },
      scales:{ x:{ticks:{color:'#475569',font:mono},grid:{color:'rgba(255,255,255,0.04)'}}, y:{ticks:{color:'#475569',font:mono},grid:{color:'rgba(255,255,255,0.04)'},beginAtZero:true} } },
  });
  const bd = document.getElementById('breakdown-chart').getContext('2d');
  state.breakdownChart = new Chart(bd, {
    type:'doughnut',
    data:{ labels:['port_scan','brute_force','malware','cmd_exec','lateral','other'],
      datasets:[{ data:[38,29,14,10,6,3], backgroundColor:['#22d3ee','#6366f1','#f43f5e','#f59e0b','#10b981','#334155'], borderWidth:0, hoverOffset:6 }] },
    options:{ cutout:'70%', responsive:true, maintainAspectRatio:false,
      plugins:{ legend:{position:'bottom',labels:{color:'#64748b',font:{...mono,size:9},padding:10,boxWidth:8}},
        tooltip:{backgroundColor:'#0f1629',borderColor:'#1d2a45',borderWidth:1,titleColor:'#22d3ee',bodyColor:'#cbd5e1',titleFont:mono,bodyFont:mono} } },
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
    state.socket.on('new_event', e => { addFeed(e); pushTimeline(); _liveGeoHit(e.src_ip); });
    state.socket.on('profile_update', prof => {
      fetchDashboard();
      if (!state.loaded.geomap) return;
      if (prof && prof.latitude && prof.longitude)
        _placeGeoMarker(prof.latitude, prof.longitude, prof.src_ip, prof.threat_score || 0);
      clearTimeout(_geoGridDebounce);
      _geoGridDebounce = setTimeout(loadGeoMapMarkers, 3000);
    });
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
  if (!el) return;
  const n = _feedRateBuf.length;
  el.textContent = n + '/min';
  el.style.color = n >= 10 ? '#ef4444' : n >= 3 ? '#f59e0b' : '#475569';
}
setInterval(_tickFeedRate, 5000);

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
}

/* ── Build a single feed card ── */
const SEV_COLOR = { critical:'#ef4444', high:'#f59e0b', medium:'#a855f7', low:'#475569' };

function buildFeedItem(e, isNew = false) {
  const sev   = e.severity || 'low';
  const icon  = ATTACK_ICONS[e.attack_type] || 'fa-bolt';
  const color = SEV_COLOR[sev] || '#475569';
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
  const src  = `<span class="fi-src">${e.honeypot_source || '?'}</span>`;
  const type = `<span class="fi-type">${(e.attack_type || 'unknown').replace(/_/g, ' ')}</span>`;

  div.innerHTML = `
    <div class="fi-bar" style="background:${color}"></div>
    <div class="fi-body">
      <div class="fi-row">
        <span class="fi-sev" style="color:${color};border-color:${color}40;background:${color}15">${sev.toUpperCase()}</span>
        <i class="fa-solid ${icon}" style="color:${color};font-size:11px;flex-shrink:0"></i>
        <span class="fi-ip">${e.src_ip}</span>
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
  const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
  page = Math.max(0, Math.min(page, totalPages - 1));
  list.innerHTML = '';
  items.slice(page * pageSize, (page + 1) * pageSize).forEach(e => list.appendChild(buildFeedItem(e)));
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
  setText('kpi-events', fmtNum(d.total_events));
  setText('kpi-sessions', fmtNum(d.active_sessions));
  setText('kpi-blocked', fmtNum(d.blocked_ips));
  updateBreakdown(d.by_attack_type);
  const lvl = d.blocked_ips>5||d.active_sessions>10?'CRITICAL':d.active_sessions>3?'HIGH':d.total_events>0?'MEDIUM':'LOW';
  const colors = {CRITICAL:'#f43f5e',HIGH:'#f59e0b',MEDIUM:'#a855f7',LOW:'#10b981'};
  const el = document.getElementById('kpi-threat-level'); el.textContent = lvl; el.style.color = colors[lvl];
}
async function fetchStats() {
  await _sfetch('/api/events/stats', applyStats);
}
async function fetchAttackers() {
  await _sfetch('/api/attackers?limit=10', d => {
    if ((d.attackers||[]).length) renderAttackerTable('attackers-tbody', d.attackers, 'attacker-count');
  });
}
async function fetchEnvs() {
  await Promise.allSettled([
    _sfetch('/api/environments', ed => {
      renderEnvCards('env-cards', ed.environments || []);
      setText('kpi-envs', fmtNum(ed.total || (ed.environments || []).length));
    }),
    _sfetch('/api/honeypots', hd => {
      const n = (hd.sensors || []).filter(s => s.status === 'online').length;
      setText('kpi-sensors', fmtNum(n));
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
    const barC = s>=90?'#f43f5e':s>=70?'#f59e0b':s>=40?'#a855f7':'#475569';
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
    const age = Math.floor((Date.now()/1000 - (e.created_at||0)) / 60);
    const statusColor = isActive ? '#10b981' : '#475569';
    const statusLabel = isActive ? 'Live' : 'Completed';
    const card = document.createElement('div');
    card.className = 'env-card';
    card.style.opacity = isActive ? '1' : '0.72';
    card.innerHTML = `<div class="env-card-top"><span class="env-ip">${e.src_ip}</span><span style="font-size:9px;padding:2px 7px;border-radius:10px;background:${statusColor}22;color:${statusColor};border:1px solid ${statusColor}44;font-weight:700">${statusLabel}</span></div>
      <div class="env-host"><i class="fa-solid fa-server" style="margin-right:5px;color:var(--t4)"></i>${e.hostname||'—'}</div>
      <div class="env-services">${(e.services||[]).map(s=>`<span class="env-svc">${s}</span>`).join('')}</div>
      <div class="env-footer"><i class="fa-regular fa-clock"></i> ${age}m ago · <i class="fa-solid fa-bolt"></i> ${(e.engagement_log||[]).length} interactions</div>`;
    c.appendChild(card);
  });
}

/* ── Full pages ── */
async function loadFullAttackers() {
  try {
    const d = await (await fetch('/api/attackers?limit=100')).json();
    const arr = d.attackers || [];
    const tb = document.getElementById('full-attackers-tbody');
    document.getElementById('full-attacker-count').textContent = `${arr.length} profiles`;
    if (!arr.length) return;
    tb.innerHTML = '';
    arr.forEach(a => {
      const s = a.threat_score||0;
      const cls = s>=90?'critical':s>=70?'high':s>=40?'medium':'low';
      const tier = (a.attacker_tier||'beginner').replace(' ','_');
      const tr = document.createElement('tr');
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
  } catch(e) {}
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
        const hitColor = s.hits > 0 ? '#22d3ee' : 'var(--t4)';
        const dot = s.status==='online' ? '#10b981' : '#f43f5e';
        const last = s.last_seen ? timeSince(s.last_seen) : 'never';
        return `<div style="background:var(--bg3);border:1px solid var(--border2);border-radius:8px;padding:14px">
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">
            <div style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0"></div>
            <span style="font-weight:700;color:var(--t1);font-size:13px">${s.protocol}</span>
            <span style="margin-left:auto;color:var(--t4);font-size:11px">:${s.port}</span>
          </div>
          <div style="font-size:22px;font-weight:800;color:${hitColor};margin-bottom:4px">${s.hits}</div>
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
async function loadResponses() {
  try {
    const d = await (await fetch('/api/response/log')).json();
    const log = d.log||[];
    const tb = document.getElementById('response-tbody');
    if (!log.length) return;
    const actionColors = {block_emergency:'#f43f5e',isolate_alert:'#f59e0b',slow_redirect:'#a855f7',log_only:'#64748b',manual_block:'#f43f5e'};
    tb.innerHTML = '';
    log.forEach(r => {
      const c = actionColors[r.action]||'#64748b';
      const tr = document.createElement('tr');
      tr.innerHTML = `<td><span style="color:${c};font-weight:600">${(r.action||'').replace(/_/g,' ')}</span></td>
        <td style="color:var(--cyan)">${r.src_ip||'—'}</td>
        <td>${r.threat_score!=null?r.threat_score.toFixed(0):'—'}</td>
        <td style="color:var(--t3)">${fmtTs(r.timestamp)} UTC+3</td>`;
      tb.appendChild(tr);
    });
  } catch(e) {}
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
    scoreLabel.style.color = hasProfile ? 'var(--t3)' : '#f59e0b';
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
async function blockIP() {
  if (!state.selectedIP) return;
  if (!confirm(`Block ${state.selectedIP}?\nThis adds an iptables DROP rule.`)) return;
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

    const sev = c => c === 'critical' ? '#f43f5e' : c === 'high' ? '#f59e0b' : c === 'medium' ? '#a855f7' : '#64748b';

    // ── Summary chips ─────────────────────────────────────────────────────
    const chips = [
      { label: 'Sessions',    val: d.session_count,                      color: '#22d3ee' },
      { label: 'Events',      val: d.event_count,                        color: '#f59e0b' },
      { label: 'Commands',    val: d.all_commands.length,                 color: '#a855f7' },
      { label: 'Ports hit',   val: (d.ports_hit||[]).join(', ')||'—',    color: '#10b981' },
    ].map(c => `<div style="background:var(--bg3);border:1px solid var(--border2);border-radius:8px;padding:10px 14px;flex:1;min-width:100px">
      <div style="font-size:20px;font-weight:800;color:${c.color}">${c.val}</div>
      <div style="font-size:11px;color:var(--t4);margin-top:2px">${c.label}</div>
    </div>`).join('');

    // ── Credentials tried ────────────────────────────────────────────────
    const credRows = (d.sessions||[]).filter(s=>s.username||s.password).map(s =>
      `<tr><td style="color:#f59e0b;font-family:monospace">${s.username||'—'}</td>
           <td style="color:#f43f5e;font-family:monospace">${s.password||'—'}</td>
           <td style="color:var(--t4);font-size:11px">${s.start_time ? timeSince(s.start_time) : '—'}</td></tr>`
    ).join('');

    // ── Commands ──────────────────────────────────────────────────────────
    const cmdRows = d.all_commands.length
      ? d.all_commands.map(c =>
          `<tr><td style="font-family:monospace;color:#22d3ee;word-break:break-all">${escHtml(c.cmd)}</td>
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
      `<span style="background:rgba(99,102,241,0.15);color:#818cf8;border:1px solid rgba(99,102,241,0.3);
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
    body.innerHTML = `<div style="color:#f43f5e;padding:24px">Failed to load data for ${ip}</div>`;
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
  ctx.beginPath(); ctx.arc(cx,cy,r,Math.PI,2*Math.PI); ctx.lineWidth=13; ctx.strokeStyle='rgba(255,255,255,0.05)'; ctx.lineCap='round'; ctx.stroke();
  if (score>0) {
    const col = score>=90?'#f43f5e':score>=70?'#f59e0b':score>=40?'#a855f7':'#10b981';
    ctx.shadowBlur=12; ctx.shadowColor=col;
    ctx.beginPath(); ctx.arc(cx,cy,r,Math.PI,Math.PI+(score/100)*Math.PI); ctx.lineWidth=13; ctx.strokeStyle=col; ctx.lineCap='round'; ctx.stroke();
    ctx.shadowBlur=0;
  }
}

/* ════════════════════════════════════════
   CBEE
════════════════════════════════════════ */
const BIAS_COLORS = {curiosity_gap:'#f59e0b',confirmation_bias:'#a855f7',sunk_cost:'#10b981',authority_signal:'#22d3ee',scarcity_framing:'#f43f5e'};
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
function renderCBEEProfiles(profiles) {
  const el = document.getElementById('cbee-profiles');
  if (!profiles.length) { el.innerHTML='<div class="feed-empty"><i class="fa-solid fa-brain" style="font-size:24px;color:rgba(245,158,11,0.2)"></i>No active sessions</div>'; return; }
  el.innerHTML = '';
  profiles.forEach(p => {
    const bars = Object.keys(BIAS_LABELS).map(k=>{
      const v=Math.round(p[k]||0),c=BIAS_COLORS[k],dom=k===p.dominant;
      return `<div class="pbar-row"><div class="pbar-label${dom?' dom':''}">${BIAS_LABELS[k]}${dom?' ★':''}</div><div class="pbar-track"><div class="pbar-fill" style="width:${v}%;background:${c};${dom?'box-shadow:0 0 8px '+c:''}"></div></div><div class="pbar-val" style="${dom?'color:'+c:''}">${v}</div></div>`;
    }).join('');
    const card = document.createElement('div'); card.className='profile-card';
    card.innerHTML = `<div class="profile-top"><span class="env-ip">${p.src_ip}</span><span style="font-family:var(--mono);font-size:11px;color:var(--t3)">overall ${(p.overall||0).toFixed(1)}</span><span class="dom-tag">${BIAS_LABELS[p.dominant]||p.dominant}</span></div>${bars}`;
    el.appendChild(card);
  });
}
function renderCBEEInj(inj) {
  const el = document.getElementById('cbee-injections');
  if (!inj.length) { el.innerHTML='<div class="feed-empty" style="min-height:80px;font-size:11px;color:var(--t4)">None fired yet</div>'; return; }
  el.innerHTML='';
  inj.forEach(x=>{
    const c=BIAS_COLORS[x.bias_trigger]||'#64748b';
    const card=document.createElement('div'); card.className='inj-card'; card.style.borderLeftColor=c;
    card.innerHTML=`<div style="display:flex;align-items:center;gap:7px;margin-bottom:5px;flex-wrap:wrap"><i class="fa-solid fa-syringe" style="color:${c}"></i><span style="color:var(--cyan);font-weight:700">${x.src_ip}</span><span style="font-size:9px;font-weight:800;text-transform:uppercase;letter-spacing:0.5px;padding:1px 7px;border-radius:10px;background:${c}22;color:${c};border:1px solid ${c}55">${(x.bias_trigger||'').replace(/_/g,' ')}</span><span style="margin-left:auto;color:var(--t4);font-size:10px">${timeSince(x.created_at)}</span></div><div style="color:var(--t3)">Score <b style="color:#f59e0b">${(x.bias_score||0).toFixed(1)}</b> · Assets <b style="color:var(--t2)">${(x.assets||[]).length}</b> · <span style="color:${x.executed?'#10b981':'#64748b'}">${x.executed?'✓ Injected':'Pending'}</span></div>`;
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
  out.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px"><b style="font-size:12px">Analysis Result</b><span style="font-family:var(--mono);color:var(--t3);font-size:11px">Overall <b style="color:#f59e0b;font-size:14px">${(d.overall||0).toFixed(1)}</b></span></div>` +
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

/* ── Utils ── */
function setText(id, v){ const el=document.getElementById(id); if(el) el.textContent=v; }
function fmtNum(n){ return n==null?'—':Number(n).toLocaleString(); }
function timeSince(ts){ if(!ts) return '—'; const s=Math.floor(Date.now()/1000-ts); if(s<60) return s+'s ago'; if(s<3600) return Math.floor(s/60)+'m ago'; if(s<86400) return Math.floor(s/3600)+'h ago'; return Math.floor(s/86400)+'d ago'; }
