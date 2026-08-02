'use strict';
/* ════════════════════════════════════════════════════════════
   NeuroTrap CADN — Global Threat Map
   Leaflet + CartoDB Dark Matter basemap, canvas overlay for arcs.

   HONEYPOT ATTACKS ONLY. Every arc drawn here corresponds to a real
   row in `alert_events` — the same collection that powers Live Events,
   the Dashboard Live Feed, and the Honeypots page. There is no random
   generation, no synthetic filler traffic, and no external threat feed.
   If nothing is attacking the honeypots right now, the map is quiet.

   Depends on: Leaflet (L), topojson-client, threatmap-data.js
════════════════════════════════════════════════════════════ */

const ThreatMap = (function () {
  const WORLD_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';
  const MAX_ARCS = 50;
  const TRAVEL_MS = 1500;   // "animates over 1.5 seconds" per spec
  const IMPACT_MS = 500;
  const FADE_MS   = 900;
  const TOTAL_MS  = TRAVEL_MS + IMPACT_MS + FADE_MS;
  const BATCH_WINDOW_MS = TRAVEL_MS + IMPACT_MS; // same-IP events inside this window thicken the existing arc instead of spawning a new one
  const LOG_DISPLAY_MAX = 15;
  const IDLE_AFTER_MS = 30000;
  const LIVE_POLL_MS = 4000;
  const STATS_POLL_MS = 10000;

  // Name aliases: world-atlas / Natural Earth country names -> our TMAP alpha2 codes
  const NAME_ALIASES = {
    'united states of america': 'US', 'russian federation': 'RU', 'republic of korea': 'KR',
    'dem. rep. korea': 'KP', "korea, dem. people's rep.": 'KP', 'iran (islamic republic of)': 'IR',
    'viet nam': 'VN', 'czech republic': 'CZ', 'united republic of tanzania': 'TZ',
    "cote d'ivoire": 'CI', 'syrian arab republic': 'SY', 'lao pdr': 'LA',
    'brunei darussalam': 'BN', 'republic of the congo': 'CG',
    'democratic republic of the congo': 'CD', 'hong kong s.a.r.': 'HK',
  };

  let wrapEl, arcCanvas, arcCtx;
  let map = null, tileLayer = null, originLayer = null, countryHitLayer = null, serverMarker = null;
  let width = 0, height = 0, dpr = 1;
  let worldFeatures = null;
  let initialized = false, running = true, destroyed = false, pausedAt = null;
  let rafId = null;
  let livePollTimer = null, statsPollTimer = null, idleCheckTimer = null;
  let seenIds = new Set();
  let attacks = [];
  let activeArcByIp = new Map(); // src_ip -> in-flight arc (for batching rapid repeats)

  let feedState = 'connecting';   // connecting | live | idle | historical | down
  let feedFailCount = 0;
  let lastEventAt = 0;
  let currentWindowSec = 120;     // "Live" tail window; 300/1800/3600/86400 = historical
  let replayTimers = [];

  let enabledSeverities = new Set(['high', 'medium', 'low']);
  let enabledSensors = new Set(['ssh', 'http', 'ftp', 'telnet']);

  // Real-data-only stats, all derived from actual events or from the same
  // endpoints that already power the Dashboard/Honeypots/Behavior pages.
  let totalToday = 0;
  let rateBuckets = [];               // event timestamps, last 60s, for "attacks / min"
  let logEntries = [];                // last N real events
  let ipAttackCounts = new Map();     // src_ip -> count (dot sizing)
  let ipMeta = new Map();             // src_ip -> {country, countryCode, threatScore, tier}
  let countryAgg = new Map();         // countryCode -> {name, count, ips:Map<ip,count>}
  let originMarkers = new Map();      // src_ip -> L.CircleMarker
  let serverGeo = null;

  /* ── Setup ─────────────────────────────────────────────────────────── */

  function init() {
    if (initialized) { resume(); return; }
    wrapEl = document.getElementById('tmap-wrap');
    if (!wrapEl || typeof L === 'undefined') return;
    initialized = true;

    buildLegend();
    setupMap();
    setupArcCanvas();
    loadCountryHitLayer();
    fetchIpMeta();

    window.addEventListener('resize', onWindowResize);

    startFrameLoop();
    setWindow(currentWindowSec, true);
    refreshStatsPanels();
    statsPollTimer = setInterval(refreshStatsPanels, STATS_POLL_MS);
    idleCheckTimer = setInterval(updateFeedBadge, 2000);
  }

  function resume() {
    if (!initialized) { init(); return; }
    destroyed = false;
    if (!rafId) startFrameLoop();
    if (!livePollTimer && currentWindowSec <= 120) startLivePolling();
    if (!statsPollTimer) statsPollTimer = setInterval(refreshStatsPanels, STATS_POLL_MS);
    if (!idleCheckTimer) idleCheckTimer = setInterval(updateFeedBadge, 2000);
    if (map) setTimeout(() => map.invalidateSize(), 50);
    resizeArcCanvas();
  }

  function pause() {
    destroyed = true;
    if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
    if (livePollTimer) { clearInterval(livePollTimer); livePollTimer = null; }
    if (statsPollTimer) { clearInterval(statsPollTimer); statsPollTimer = null; }
    if (idleCheckTimer) { clearInterval(idleCheckTimer); idleCheckTimer = null; }
    clearReplayTimers();
  }

  // No-labels dark basemap (labels-included "dark_all" was showing localized
  // continent names). Primary URL first; if enough tiles fail to load (CDN
  // edge unreachable), swap to the subdomain-templated mirror automatically.
  const TILE_URL_PRIMARY = 'https://cartodb-basemaps-a.global.ssl.fastly.net/dark_nolabels/{z}/{x}/{y}.png';
  const TILE_URL_FALLBACK = 'https://{s}.basemaps.cartocdn.com/dark_nolabels/{z}/{x}/{y}{r}.png';
  const TILE_ATTRIBUTION = '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> &copy; <a href="https://carto.com/">CARTO</a>';
  let tileErrorCount = 0, tileFallbackActive = false;

  function setupMap() {
    map = L.map(wrapEl, {
      zoomControl: true, attributionControl: true,
      worldCopyJump: false, noWrap: true,
      maxBounds: [[-90, -180], [90, 180]], maxBoundsViscosity: 1.0,
      minZoom: 2, maxZoom: 11,
    }).setView([25, 10], 2);

    map.zoomControl.setPosition('bottomleft');

    tileLayer = L.tileLayer(TILE_URL_PRIMARY, {
      noWrap: true, maxZoom: 19, attribution: TILE_ATTRIBUTION,
    }).addTo(map);
    tileLayer.on('tileerror', () => {
      tileErrorCount++;
      if (tileErrorCount > 6 && !tileFallbackActive) {
        tileFallbackActive = true;
        map.removeLayer(tileLayer);
        tileLayer = L.tileLayer(TILE_URL_FALLBACK, {
          subdomains: 'abcd', noWrap: true, maxZoom: 19, attribution: TILE_ATTRIBUTION,
        }).addTo(map);
      }
    });

    originLayer = L.layerGroup().addTo(map);

    serverMarker = L.marker([0, 0], {
      icon: L.divIcon({ className: 'tmap-server-icon', html: '<div class="tmap-server-pulse"></div><div class="tmap-server-dot"></div>', iconSize: [1, 1] }),
      zIndexOffset: 1000,
    }).addTo(map);
    serverMarker.bindTooltip('NeuroTrap CADN', { permanent: false, direction: 'top', className: 'tmap-server-label' });
    serverMarker.on('click', showServerPopup);

    map.on('mousemove', onMapMouseMove);
    map.on('mouseout', hideTooltip);
    map.on('move zoom resize', resizeArcCanvas);
  }

  function setupArcCanvas() {
    arcCanvas = document.createElement('canvas');
    arcCanvas.className = 'tmap-arc-canvas';
    wrapEl.appendChild(arcCanvas);
    arcCtx = arcCanvas.getContext('2d');
    resizeArcCanvas();
  }

  function resizeArcCanvas() {
    if (!wrapEl || !arcCanvas) return;
    const rect = wrapEl.getBoundingClientRect();
    width = Math.max(1, rect.width);
    height = Math.max(1, rect.height);
    dpr = window.devicePixelRatio || 1;
    arcCanvas.width = width * dpr; arcCanvas.height = height * dpr;
    arcCanvas.style.width = width + 'px'; arcCanvas.style.height = height + 'px';
    if (map) positionServerMarker();
  }

  function onWindowResize() {
    if (destroyed) return;
    resizeArcCanvas();
    if (map) map.invalidateSize();
  }

  function project(lat, lon) {
    if (!map) return null;
    const p = map.latLngToContainerPoint([lat, lon]);
    return [p.x, p.y];
  }

  function positionServerMarker() {
    if (!serverMarker || !serverGeo) return;
    serverMarker.setLatLng([serverGeo.lat, serverGeo.lon]);
  }

  /* ── Country click-detection layer (invisible polygons over the tiles) ── */

  function loadCountryHitLayer() {
    fetch(WORLD_URL).then(r => r.json()).then(topo => {
      worldFeatures = topojson.feature(topo, topo.objects.countries);
      countryHitLayer = L.geoJSON(worldFeatures, {
        style: { fillOpacity: 0, opacity: 0, weight: 0 },
        onEachFeature: (feature, layer) => {
          layer.on('click', () => showCountryFlyout(feature.properties.name));
        },
      }).addTo(map);
    }).catch(() => { /* country-click detail panel just won't resolve names; map still works */ });
  }

  /* ── Animation frame loop (arc canvas only) ─────────────────────────── */

  function startFrameLoop() {
    const loop = (ts) => {
      if (destroyed) return;
      frame(ts);
      rafId = requestAnimationFrame(loop);
    };
    rafId = requestAnimationFrame(loop);
  }

  function frame(now) {
    if (!arcCtx) return;
    const t = running ? now : (pausedAt != null ? pausedAt : now);
    arcCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    arcCtx.clearRect(0, 0, width, height);

    for (let i = attacks.length - 1; i >= 0; i--) {
      const a = attacks[i];
      const elapsed = t - a.startTs;
      drawAttack(a, elapsed);
      if (running && elapsed >= TOTAL_MS) {
        attacks.splice(i, 1);
        if (activeArcByIp.get(a.srcIp) === a) activeArcByIp.delete(a.srcIp);
      }
    }
  }

  function quadPoint(p0, c, p1, t) {
    const u = 1 - t;
    return [
      u * u * p0[0] + 2 * u * t * c[0] + t * t * p1[0],
      u * u * p0[1] + 2 * u * t * c[1] + t * t * p1[1],
    ];
  }
  function computeArc(p0, p1) {
    const dx = p1[0] - p0[0], dy = p1[1] - p0[1];
    const dist = Math.sqrt(dx * dx + dy * dy) || 1;
    let nx = -dy / dist, ny = dx / dist;
    if (ny > 0) { nx = -nx; ny = -ny; }
    const bow = Math.min(dist * 0.28, 220);
    return [(p0[0] + p1[0]) / 2 + nx * bow, (p0[1] + p1[1]) / 2 + ny * bow];
  }

  function drawAttack(a, elapsed) {
    // Recompute screen points every frame from real lat/lon — stays correct through pan/zoom.
    const p0 = project(a.srcLat, a.srcLon);
    const p1serverPos = serverGeo ? project(serverGeo.lat, serverGeo.lon) : null;
    if (!p0 || !p1serverPos) return;
    const p1 = p1serverPos;
    const ctrl = computeArc(p0, p1);
    const lw = Math.min(1 + Math.log2(a.weight + 1), 5);
    const color = a.color;
    const travelT = Math.min(1, elapsed / TRAVEL_MS);

    const originAlpha = elapsed < TRAVEL_MS + IMPACT_MS ? 0.9 :
      Math.max(0, 1 - (elapsed - TRAVEL_MS - IMPACT_MS) / FADE_MS);
    drawDot(arcCtx, p0, 2.5 + lw * 0.5, color, originAlpha);

    if (elapsed < TRAVEL_MS) {
      const segs = Math.max(2, Math.round(travelT * 26));
      arcCtx.lineJoin = 'round';
      for (let i = 0; i < segs; i++) {
        const t0 = (i / segs) * travelT, t1 = ((i + 1) / segs) * travelT;
        const q0 = quadPoint(p0, ctrl, p1, t0);
        const q1 = quadPoint(p0, ctrl, p1, t1);
        const alpha = 0.08 + 0.55 * (i / segs);
        arcCtx.beginPath(); arcCtx.moveTo(q0[0], q0[1]); arcCtx.lineTo(q1[0], q1[1]);
        arcCtx.strokeStyle = color; arcCtx.globalAlpha = alpha;
        arcCtx.lineWidth = lw;
        arcCtx.stroke();
      }
      arcCtx.globalAlpha = 1;
      const head = quadPoint(p0, ctrl, p1, travelT);
      arcCtx.beginPath();
      arcCtx.arc(head[0], head[1], 2.6 + lw * 0.4, 0, Math.PI * 2);
      arcCtx.fillStyle = color;
      arcCtx.shadowColor = color; arcCtx.shadowBlur = 10;
      arcCtx.fill();
      arcCtx.shadowBlur = 0;
    } else {
      const postT = elapsed - TRAVEL_MS;
      const fadeAlpha = elapsed < TRAVEL_MS + IMPACT_MS ? 0.55 :
        Math.max(0, 0.55 * (1 - (elapsed - TRAVEL_MS - IMPACT_MS) / FADE_MS));
      if (fadeAlpha > 0.005) {
        arcCtx.beginPath();
        arcCtx.moveTo(p0[0], p0[1]);
        arcCtx.quadraticCurveTo(ctrl[0], ctrl[1], p1[0], p1[1]);
        arcCtx.strokeStyle = color; arcCtx.globalAlpha = fadeAlpha;
        arcCtx.lineWidth = Math.max(1, lw - 1);
        arcCtx.stroke();
        arcCtx.globalAlpha = 1;
      }
      if (postT < IMPACT_MS) {
        // Ripple burst at the server on impact
        const bt = postT / IMPACT_MS;
        arcCtx.beginPath();
        arcCtx.arc(p1[0], p1[1], 2 + bt * 24, 0, Math.PI * 2);
        arcCtx.strokeStyle = color;
        arcCtx.globalAlpha = 1 - bt;
        arcCtx.lineWidth = 2;
        arcCtx.stroke();
        arcCtx.globalAlpha = 1;
      }
    }
  }

  function drawDot(ctx, p, r, color, alpha) {
    if (alpha <= 0.01) return;
    ctx.globalAlpha = alpha;
    ctx.beginPath();
    ctx.arc(p[0], p[1], r, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.shadowColor = color; ctx.shadowBlur = 8;
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.globalAlpha = 1;
  }

  /* ── Real events in → arcs + origin dots + stats ────────────────────── */

  // Arcs are colored by severity (HIGH #FF1744 / MEDIUM #FF9100 / LOW #FFD600).
  // Port/sensor coloring is used only in the "By Sensor" stats panel.
  function arcColorFor(evt) {
    return tmapSeverityColor(evt.severity);
  }

  function sensorKeyForPort(port) {
    for (const k in TMAP_SENSOR_PORTS) { if (TMAP_SENSOR_PORTS[k] === port) return k; }
    return null;
  }

  function passesFilters(evt) {
    const sev = (evt.severity || 'low').toLowerCase();
    const sevKey = sev === 'critical' ? 'high' : sev;
    if (!enabledSeverities.has(sevKey)) return false;
    const sensorKey = sensorKeyForPort(evt.dst_port);
    if (sensorKey && !enabledSensors.has(sensorKey)) return false;
    return true;
  }

  function handleEvent(evt, animate) {
    if (!evt || !evt.src_ip || evt.src_lat == null || evt.src_lon == null) return;
    if (seenIds.has(evt.id)) return;
    seenIds.add(evt.id);
    if (seenIds.size > 2000) seenIds = new Set(Array.from(seenIds).slice(-1000));

    lastEventAt = Date.now();
    rateBuckets.push(lastEventAt);

    // Per-IP + per-country real aggregates (used for dot sizing, tooltips, flyouts)
    ipAttackCounts.set(evt.src_ip, (ipAttackCounts.get(evt.src_ip) || 0) + 1);
    const cc = countryCodeFor(evt.src_country);
    if (cc) {
      const agg = countryAgg.get(cc) || { name: evt.src_country, count: 0, ips: new Map() };
      agg.count++;
      agg.ips.set(evt.src_ip, (agg.ips.get(evt.src_ip) || 0) + 1);
      countryAgg.set(cc, agg);
    }
    logEntries.unshift(evt);
    if (logEntries.length > 200) logEntries.length = 200;

    upsertOriginDot(evt.src_ip, evt.src_lat, evt.src_lon, cc);

    if (!passesFilters(evt)) { renderLog(); return; }
    if (!animate || !running) { renderLog(); return; }

    const color = arcColorFor(evt);
    const p0 = project(evt.src_lat, evt.src_lon);
    if (!p0) { renderLog(); return; }

    const existing = activeArcByIp.get(evt.src_ip);
    if (existing && (performance.now() - existing.startTs) < BATCH_WINDOW_MS) {
      existing.weight++;
      existing.color = color;
      existing.attackType = evt.attack_type;
      existing.severity = evt.severity;
      existing.dstPort = evt.dst_port;
    } else {
      const a = {
        id: evt.id, srcIp: evt.src_ip, srcLat: evt.src_lat, srcLon: evt.src_lon,
        srcCountry: evt.src_country, dstPort: evt.dst_port, attackType: evt.attack_type,
        severity: evt.severity, honeypotSource: evt.honeypot_source,
        color, weight: 1, startTs: performance.now(), ts: evt.timestamp,
      };
      attacks.push(a);
      activeArcByIp.set(evt.src_ip, a);
      if (attacks.length > MAX_ARCS) {
        const dropped = attacks.shift();
        if (activeArcByIp.get(dropped.srcIp) === dropped) activeArcByIp.delete(dropped.srcIp);
      }
    }
    renderLog();
  }

  function countryCodeFor(name) {
    if (!name) return null;
    const c = TMAP_COUNTRY_BY_NAME[String(name).toLowerCase()];
    return c ? c.code : null;
  }

  function upsertOriginDot(ip, lat, lon, cc) {
    const count = ipAttackCounts.get(ip) || 1;
    const r = Math.min(4 + Math.log2(count + 1) * 2.2, 16);
    let m = originMarkers.get(ip);
    if (!m) {
      m = L.circleMarker([lat, lon], {
        radius: r, color: '#FF1744', weight: 1, fillColor: '#FF1744', fillOpacity: 0.55,
        className: 'tmap-origin-dot',
      }).addTo(originLayer);
      m.on('mouseover', () => showOriginTooltip(m, ip));
      m.on('mouseout', hideTooltip);
      originMarkers.set(ip, m);
    } else {
      m.setRadius(r);
    }
  }

  /* ── Live data: WebSocket forward + polling fallback + historical replay ── */

  // Called by app.js's shared WebSocket 'new_event' handler — this is the
  // SAME event stream that feeds the Dashboard live feed and Live Events page.
  function pushEvent(rawEvent) {
    if (currentWindowSec > 120) return; // in historical mode; live pushes are ignored until back to "Live"
    const evt = enrichLocalEvent(rawEvent);
    if (evt) handleEvent(evt, true);
  }

  // The WS payload (raw alert_events doc) has no lat/lon — resolve from the
  // country cache built from /api/threatmap/feed and /api/attackers polls.
  // Country-name lookup is the primary path (no network call, works even if
  // ip-api.com is unreachable); precise cached lat/lon is used when we have it.
  function enrichLocalEvent(e) {
    if (!e || !e.src_ip) return null;
    let lat = null, lon = null, country = null;
    const meta = ipMeta.get(e.src_ip);
    if (meta && meta.lat != null) {
      lat = meta.lat; lon = meta.lon; country = meta.country;
    } else if (meta && meta.country) {
      const c = TMAP_COUNTRY_BY_NAME[String(meta.country).toLowerCase()];
      if (c) { lat = c.lat; lon = c.lon; country = meta.country; }
    }
    if (lat == null) return null; // no known location yet — the next poll (which is geo-resolved server-side) will pick it up
    return {
      id: e.event_id || (e.src_ip + '-' + e.timestamp),
      src_ip: e.src_ip, src_lat: lat, src_lon: lon, src_country: country,
      dst_port: e.dst_port, honeypot_source: e.honeypot_source,
      attack_type: e.attack_type, severity: e.severity, timestamp: e.timestamp,
    };
  }

  async function pollLiveFeed() {
    try {
      const r = await fetch(`/api/threatmap/feed?limit=50&window=${currentWindowSec}`);
      if (!r.ok) throw new Error('bad status');
      const d = await r.json();
      feedFailCount = 0;
      setFeedDown(false);
      if (d.server && d.server.lat != null) { serverGeo = d.server; positionServerMarker(); }
      if (d.total_today != null) totalToday = d.total_today;
      const events = (d.events || []).slice().reverse(); // oldest first so arcs feel chronological
      events.forEach(e => {
        // cache geo for this IP so WS-pushed duplicates/future events resolve instantly
        ipMeta.set(e.src_ip, { ...(ipMeta.get(e.src_ip) || {}), lat: e.src_lat, lon: e.src_lon, country: e.src_country });
        handleEvent(e, true);
      });
    } catch (_) {
      feedFailCount++;
      if (feedFailCount >= 3) setFeedDown(true);
    }
  }

  function startLivePolling() {
    if (livePollTimer) clearInterval(livePollTimer);
    pollLiveFeed();
    livePollTimer = setInterval(pollLiveFeed, LIVE_POLL_MS);
  }

  function setFeedDown(isDown) {
    const banner = document.getElementById('tmap-down-banner');
    if (!banner) return;
    banner.style.display = isDown ? 'flex' : 'none';
  }

  function clearReplayTimers() {
    replayTimers.forEach(t => clearTimeout(t));
    replayTimers = [];
  }

  async function setWindow(sec, isInit) {
    currentWindowSec = sec;
    clearReplayTimers();
    if (livePollTimer) { clearInterval(livePollTimer); livePollTimer = null; }

    if (sec <= 120) {
      feedState = 'connecting';
      startLivePolling();
      return;
    }

    // Historical window: fetch once, replay the *real* stored events in
    // chronological order at a staggered pace. Nothing here is generated —
    // every event replayed is a genuine row returned by the backend for
    // that time range.
    feedState = 'historical';
    updateFeedBadge();
    attacks = []; activeArcByIp.clear();
    try {
      const r = await fetch(`/api/threatmap/feed?limit=200&window=${sec}`);
      const d = await r.json();
      if (d.server && d.server.lat != null) { serverGeo = d.server; positionServerMarker(); }
      if (d.total_today != null) totalToday = d.total_today;
      const events = (d.events || []).slice().reverse(); // oldest first
      const n = events.length;
      const spanMs = Math.min(15000, Math.max(2000, n * 120));
      events.forEach((e, i) => {
        const delay = n ? (i / n) * spanMs : 0;
        replayTimers.push(setTimeout(() => {
          ipMeta.set(e.src_ip, { ...(ipMeta.get(e.src_ip) || {}), lat: e.src_lat, lon: e.src_lon, country: e.src_country });
          handleEvent(e, true);
        }, delay));
      });
    } catch (_) { setFeedDown(true); }
  }

  /* ── Feed badge (LIVE / IDLE / HISTORICAL / DOWN) ───────────────────── */

  function updateFeedBadge() {
    const badge = document.getElementById('tmap-feed-badge');
    const txt = document.getElementById('tmap-feed-badge-txt');
    if (!badge || !txt) return;
    badge.classList.remove('tmap-badge-live', 'tmap-badge-idle', 'tmap-badge-historical');

    if (currentWindowSec > 120) {
      feedState = 'historical';
      txt.textContent = 'HISTORICAL — ' + windowLabel(currentWindowSec);
      badge.classList.add('tmap-badge-historical');
      return;
    }
    const sinceLast = Date.now() - lastEventAt;
    if (lastEventAt && sinceLast < IDLE_AFTER_MS) {
      feedState = 'live';
      txt.textContent = 'LIVE';
      badge.classList.add('tmap-badge-live');
    } else {
      feedState = 'idle';
      txt.textContent = 'IDLE — no attacks in the last 30s';
      badge.classList.add('tmap-badge-idle');
    }
  }

  function windowLabel(sec) {
    if (sec >= 86400) return 'Last 24h';
    if (sec >= 3600) return 'Last 1h';
    if (sec >= 1800) return 'Last 30m';
    return 'Last 5m';
  }

  /* ── Stats panels — all sourced from the same endpoints as other pages ── */

  async function fetchIpMeta() {
    try {
      const d = await (await fetch('/api/attackers?limit=300')).json();
      (d.attackers || []).forEach(a => {
        if (!a.src_ip) return;
        const prev = ipMeta.get(a.src_ip) || {};
        ipMeta.set(a.src_ip, {
          ...prev, country: a.country || prev.country,
          lat: a.latitude != null ? a.latitude : prev.lat,
          lon: a.longitude != null ? a.longitude : prev.lon,
          threatScore: a.threat_score, tier: a.attacker_tier,
        });
      });
    } catch (_) { /* ip meta stays best-effort */ }
  }

  async function refreshStatsPanels() {
    fetchIpMeta();
    setText('tmap-kpi-total', totalToday.toLocaleString());
    const now = Date.now();
    rateBuckets = rateBuckets.filter(t => now - t < 60000);
    const perMin = rateBuckets.length;
    setText('tmap-kpi-aps', perMin.toFixed(0));

    // Top 5 source countries — same source as the Dashboard "Top Attack Origins" panel.
    try {
      const d = await (await fetch('/api/intel')).json();
      renderCountryList('tmap-top-attackers', d.top_countries || []);
    } catch (_) {}

    // Per-sensor breakdown — same source as the Honeypots Live Sensors cards.
    try {
      const d = await (await fetch('/api/honeypots')).json();
      renderSensorBreakdown(d.sensors || []);
    } catch (_) {}

    // Attack-type breakdown — same source as the Behavior Analysis attack vector chart.
    try {
      const d = await (await fetch('/api/events/stats')).json();
      renderTypeBreakdown(d.by_attack_type || []);
    } catch (_) {}

    renderLog();
  }

  function setText(id, v) { const e = document.getElementById(id); if (e) e.textContent = v; }

  function renderCountryList(id, countries) {
    const el = document.getElementById(id);
    if (!el) return;
    const top = countries.slice(0, 5);
    if (!top.length) { el.innerHTML = '<div class="tmap-empty">No attacks yet</div>'; return; }
    const max = top[0].count || 1;
    el.innerHTML = top.map(c => {
      const code = countryCodeFor(c.country);
      const pct = Math.round((c.count / max) * 100);
      return `<div class="tmap-country-row">
        <span class="tmap-flag">${code ? tmapFlag(code) : '🏳️'}</span>
        <span class="tmap-country-name">${c.country}</span>
        <div class="tmap-country-bar"><div style="width:${pct}%"></div></div>
        <span class="tmap-country-count">${c.count}</span>
      </div>`;
    }).join('');
  }

  function renderSensorBreakdown(sensors) {
    const el = document.getElementById('tmap-sensor-breakdown');
    if (!el) return;
    if (!sensors.length) { el.innerHTML = '<div class="tmap-empty">No sensor data</div>'; return; }
    const max = Math.max(...sensors.map(s => s.hits || 0), 1);
    el.innerHTML = sensors.map(s => {
      const meta = tmapPortMeta(s.port);
      const pct = Math.round(((s.hits || 0) / max) * 100);
      return `<div class="tmap-type-row">
        <span class="tmap-type-dot" style="background:${meta.color};box-shadow:0 0 6px ${meta.color}"></span>
        <span class="tmap-type-name">${s.protocol} :${s.port}</span>
        <div class="tmap-type-bar"><div style="width:${pct}%;background:${meta.color}"></div></div>
        <span class="tmap-type-pct">${s.hits || 0}</span>
      </div>`;
    }).join('');
  }

  function renderTypeBreakdown(byType) {
    const el = document.getElementById('tmap-type-breakdown');
    if (!el) return;
    if (!byType.length) { el.innerHTML = '<div class="tmap-empty">No event data yet</div>'; return; }
    const total = byType.reduce((a, b) => a + (b.count || 0), 0) || 1;
    el.innerHTML = byType.slice(0, 8).map(t => {
      const key = t._id || 'unknown';
      const pct = Math.round(((t.count || 0) / total) * 100);
      const color = tmapSeverityColor(key === 'brute_force' || key === 'command_injection' || key === 'malware_upload' || key === 'protocol_anomaly' ? 'high' : key === 'port_scan' || key === 'tool_fingerprint' ? 'medium' : 'low');
      return `<div class="tmap-type-row">
        <span class="tmap-type-dot" style="background:${color};box-shadow:0 0 6px ${color}"></span>
        <span class="tmap-type-name">${key.replace(/_/g, ' ')}</span>
        <div class="tmap-type-bar"><div style="width:${pct}%;background:${color}"></div></div>
        <span class="tmap-type-pct">${t.count || 0}</span>
      </div>`;
    }).join('');
  }

  function renderLog() {
    const el = document.getElementById('tmap-log');
    if (!el) return;
    if (!logEntries.length) { el.innerHTML = '<div class="tmap-empty">Waiting for attacks…</div>'; return; }
    el.innerHTML = logEntries.slice(0, LOG_DISPLAY_MAX).map(e => {
      const color = tmapSeverityColor(e.severity);
      const t = e.timestamp ? new Date(e.timestamp * 1000).toLocaleTimeString('en-GB') : '--:--:--';
      return `<div class="tmap-log-row" title="${(e.attack_type||'').replace(/_/g,' ')} → :${e.dst_port||'?'}">
        <span class="tmap-log-ts">${t}</span>
        <span class="tmap-log-sep">|</span>
        <span class="tmap-log-ip">${e.src_ip || '—'}</span>
        <span class="tmap-log-sep">|</span>
        <span class="tmap-log-country">${e.src_country || '?'}</span>
        <span class="tmap-log-sep">|</span>
        <span class="tmap-log-type" style="color:${color}">${(e.attack_type || '').replace(/_/g, ' ')}</span>
      </div>`;
    }).join('');
  }

  /* ── Server marker popup: same KPI data as the Dashboard top cards ─── */

  async function showServerPopup() {
    let statsHtml = '<i class="fa-solid fa-circle-notch fa-spin"></i> Loading…';
    serverMarker.bindPopup(`<div class="tmap-server-popup">${statsHtml}</div>`).openPopup();
    try {
      const [stats, hp] = await Promise.all([
        fetch('/api/events/stats').then(r => r.json()),
        fetch('/api/honeypots').then(r => r.json()),
      ]);
      const lvl = (stats.escalated_ips > 5 || stats.active_sessions > 10) ? 'CRITICAL'
        : stats.active_sessions > 3 ? 'HIGH' : stats.total_events > 0 ? 'MEDIUM' : 'LOW';
      const onlineSensors = (hp.sensors || []).filter(s => s.status === 'online').length;
      const html = `<div class="tmap-server-popup">
        <div class="tmap-server-popup-title">NeuroTrap CADN</div>
        <div class="tmap-server-popup-row"><span>Total hits today</span><b>${(stats.total_events || 0).toLocaleString()}</b></div>
        <div class="tmap-server-popup-row"><span>Active sensors</span><b>${onlineSensors}</b></div>
        <div class="tmap-server-popup-row"><span>IPs escalated</span><b>${stats.escalated_ips || 0}</b></div>
        <div class="tmap-server-popup-row"><span>Threat level</span><b class="tmap-lvl-${lvl.toLowerCase()}">${lvl}</b></div>
      </div>`;
      serverMarker.setPopupContent(html);
    } catch (_) {
      serverMarker.setPopupContent('<div class="tmap-server-popup">Stats unavailable</div>');
    }
  }

  /* ── Interactivity: arc hover tooltip, origin dot tooltip, country click ── */

  function distToSeg(px, py, x0, y0, x1, y1) {
    const dx = x1 - x0, dy = y1 - y0;
    const len2 = dx * dx + dy * dy || 1;
    let t = ((px - x0) * dx + (py - y0) * dy) / len2;
    t = Math.max(0, Math.min(1, t));
    const cx = x0 + t * dx, cy = y0 + t * dy;
    return Math.hypot(px - cx, py - cy);
  }

  let lastMoveTs = 0;
  function onMapMouseMove(e) {
    const now = performance.now();
    if (now - lastMoveTs < 40) return;
    lastMoveTs = now;
    if (!attacks.length || !serverGeo) { hideTooltip(); return; }
    const mx = e.containerPoint.x, my = e.containerPoint.y;
    const p1 = project(serverGeo.lat, serverGeo.lon);
    if (!p1) return;

    let hit = null, bestDist = 9;
    for (const a of attacks) {
      const p0 = project(a.srcLat, a.srcLon);
      if (!p0) continue;
      const ctrl = computeArc(p0, p1);
      const segs = 10;
      let prev = p0;
      for (let i = 1; i <= segs; i++) {
        const pt = quadPoint(p0, ctrl, p1, i / segs);
        const d = distToSeg(mx, my, prev[0], prev[1], pt[0], pt[1]);
        if (d < bestDist) { bestDist = d; hit = a; }
        prev = pt;
      }
    }
    const tip = document.getElementById('tmap-tooltip');
    if (!tip) return;
    if (hit) {
      const portMeta = tmapPortMeta(hit.dstPort);
      const t = hit.ts ? new Date(hit.ts * 1000).toLocaleTimeString('en-GB') : '';
      tip.style.display = 'block';
      tip.style.left = (mx + 14) + 'px';
      tip.style.top = (my + 10) + 'px';
      tip.innerHTML = `<b style="color:${hit.color}">${hit.srcIp}</b> <span class="tmap-tooltip-mono">(${hit.srcCountry || '?'})</span><br/>
        <span>${(hit.attackType||'').replace(/_/g,' ')} → :${hit.dstPort || '?'} ${portMeta.label}</span><br/>
        <span class="tmap-tooltip-mono">${t}</span>`;
    } else {
      hideTooltip();
    }
  }

  function showOriginTooltip(marker, ip) {
    const tip = document.getElementById('tmap-tooltip');
    if (!tip) return;
    const count = ipAttackCounts.get(ip) || 0;
    const meta = ipMeta.get(ip) || {};
    const pt = map.latLngToContainerPoint(marker.getLatLng());
    tip.style.display = 'block';
    tip.style.left = (pt.x + 14) + 'px';
    tip.style.top = (pt.y + 10) + 'px';
    tip.innerHTML = `<b style="color:#FF1744">${ip}</b><br/>
      <span>${count} attack${count!==1?'s':''} captured</span><br/>
      ${meta.threatScore != null ? `<span>Threat score <b>${Math.round(meta.threatScore)}</b> · ${(meta.tier||'').replace(/_/g,' ')}</span>` : '<span class="tmap-tooltip-mono">no profile yet</span>'}`;
  }

  function hideTooltip() {
    const tip = document.getElementById('tmap-tooltip');
    if (tip) tip.style.display = 'none';
  }

  function showCountryFlyout(rawName) {
    const code = resolveCountryCode(rawName);
    const panel = document.getElementById('tmap-country-flyout');
    const body = document.getElementById('tmap-flyout-body');
    if (!panel || !body) return;
    const agg = code ? countryAgg.get(code) : null;
    const ips = agg ? [...agg.ips.entries()].sort((a, b) => b[1] - a[1]) : [];
    const top = ips[0];
    body.innerHTML = `
      <div class="tmap-flyout-flag">${code ? tmapFlag(code) : '🏳️'}</div>
      <div class="tmap-flyout-name">${rawName}</div>
      <div class="tmap-flyout-stats">
        <div><span>${agg ? agg.count : 0}</span><label>Attacks</label></div>
        <div><span>${ips.length}</span><label>Unique IPs</label></div>
      </div>
      ${top ? `<div class="tmap-flyout-top">Top attacker: <b>${top[0]}</b> (${top[1]})</div>` : '<div class="tmap-flyout-top">No captured attacks from here yet</div>'}`;
    panel.style.display = 'block';
  }
  function closeCountryFlyout() {
    const panel = document.getElementById('tmap-country-flyout');
    if (panel) panel.style.display = 'none';
  }

  function normalizeCountryName(n) {
    return (n || '').toLowerCase()
      .replace(/\(.*?\)/g, '')
      .replace(/\b(the|republic of|democratic republic of|islamic republic of|kingdom of|state of|people's)\b/g, '')
      .replace(/[^a-z]/g, '').trim();
  }
  const NORM_LOOKUP = (() => {
    const m = {};
    TMAP_COUNTRIES.forEach(([code, name]) => { m[normalizeCountryName(name)] = code; });
    return m;
  })();
  function resolveCountryCode(rawName) {
    const key = (rawName || '').toLowerCase().trim();
    if (NAME_ALIASES[key]) return NAME_ALIASES[key];
    const norm = normalizeCountryName(rawName);
    if (NORM_LOOKUP[norm]) return NORM_LOOKUP[norm];
    for (const k in NORM_LOOKUP) { if (k && (norm.includes(k) || k.includes(norm))) return NORM_LOOKUP[k]; }
    return null;
  }

  /* ── Legend / filters / controls ─────────────────────────────────────── */

  function buildLegend() {
    const el = document.getElementById('tmap-legend-rows');
    if (!el) return;
    const sevRows = [['high', 'HIGH', '#FF1744'], ['medium', 'MEDIUM', '#FF9100'], ['low', 'LOW', '#FFD600']].map(([k, label, color]) => {
      return `<div class="geo-legend-row tmap-legend-toggle tmap-sev-toggle active" data-sev="${k}" onclick="ThreatMap.toggleSeverity('${k}')">
        <div class="geo-legend-dot" style="background:${color};box-shadow:0 0 8px ${color}99"></div>${label}
      </div>`;
    }).join('');
    const sensorRows = Object.entries(TMAP_SENSOR_PORTS).map(([k, port]) => {
      const meta = tmapPortMeta(port);
      return `<div class="geo-legend-row tmap-legend-toggle tmap-sensor-toggle active" data-sensor="${k}" onclick="ThreatMap.toggleSensor('${k}')">
        <div class="geo-legend-dot" style="background:${meta.color};box-shadow:0 0 8px ${meta.color}99"></div>${meta.label} :${port}
      </div>`;
    }).join('');
    el.innerHTML =
      `<div class="tmap-legend-hdr">Severity</div>` + sevRows +
      `<div class="tmap-legend-hdr" style="margin-top:8px">Sensor</div>` + sensorRows +
      `<div style="border-top:1px solid rgba(255,82,82,0.07);margin-top:6px;padding-top:7px">
        <div class="geo-legend-row"><div class="geo-legend-dot" style="background:#FF1744;box-shadow:0 0 10px #FF174499"></div>NeuroTrap Server</div>
      </div>`;
  }
  function toggleSeverity(k) {
    const row = document.querySelector(`.tmap-sev-toggle[data-sev="${k}"]`);
    if (enabledSeverities.has(k)) { enabledSeverities.delete(k); if (row) row.classList.remove('active'); }
    else { enabledSeverities.add(k); if (row) row.classList.add('active'); }
  }
  function toggleSensor(k) {
    const row = document.querySelector(`.tmap-sensor-toggle[data-sensor="${k}"]`);
    if (enabledSensors.has(k)) { enabledSensors.delete(k); if (row) row.classList.remove('active'); }
    else { enabledSensors.add(k); if (row) row.classList.add('active'); }
  }

  function togglePlay() {
    running = !running;
    const btn = document.getElementById('tmap-play-btn');
    if (btn) btn.innerHTML = running ? '<i class="fa-solid fa-pause"></i>' : '<i class="fa-solid fa-play"></i>';
    if (running) {
      if (pausedAt != null) {
        const delta = performance.now() - pausedAt;
        attacks.forEach(a => { a.startTs += delta; });
        pausedAt = null;
      }
    } else {
      pausedAt = performance.now();
    }
  }

  function resetZoom() {
    if (map) map.setView([25, 10], 2);
  }

  /* ── Public API ────────────────────────────────────────────────────── */

  return {
    init, resume, pause, resize: onWindowResize,
    togglePlay, resetZoom, toggleSeverity, toggleSensor,
    setWindow, closeCountryFlyout, pushEvent,
  };
})();
