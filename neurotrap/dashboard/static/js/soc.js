'use strict';
/* ════════════════════════════════════════════════════════════
   NeuroTrap CADN — Innovation 06 · AI SOC Analyst
   Loaded after app.js; uses the shared `state`, setText, timeSince.
════════════════════════════════════════════════════════════ */

state.socQueue = [];
state.socSelected = null;

const SOC_RISK = {
  critical: {c:'#ff1744', label:'CRITICAL'},
  high:     {c:'#e53935', label:'HIGH'},
  elevated: {c:'#ffc107', label:'ELEVATED'},
  low:      {c:'#4caf50', label:'LOW'},
};
// This is a deception platform — we never block/isolate-to-disconnect an
// attacker. Higher-risk actors get MORE engagement, not ejection.
const SOC_ACTION = {
  escalate:       {c:'#448AFF', icon:'fa-eye',             label:'Escalate Monitoring'},
  deep_capture:   {c:'#E040FB', icon:'fa-layer-group',     label:'Deep Capture'},
  adaptive_delay: {c:'#FFD600', icon:'fa-hourglass-half',  label:'Adaptive Delay'},
  monitor:        {c:'#4caf50', icon:'fa-eye',             label:'Monitor'},
};

const SOC_CHAT_KEY = 'neurotrap_soc_chat_history';
const SOC_DISMISSED_KEY = 'neurotrap_soc_dismissed_triage';

function socLoadChatHistory(){
  try { return JSON.parse(sessionStorage.getItem(SOC_CHAT_KEY) || '[]'); } catch { return []; }
}
function socSaveChatHistory(hist){
  try { sessionStorage.setItem(SOC_CHAT_KEY, JSON.stringify(hist.slice(-100))); } catch {}
}
function socLoadDismissed(){
  try { return new Set(JSON.parse(sessionStorage.getItem(SOC_DISMISSED_KEY) || '[]')); } catch { return new Set(); }
}
function socSaveDismissed(set){
  try { sessionStorage.setItem(SOC_DISMISSED_KEY, JSON.stringify([...set])); } catch {}
}

async function loadSOC(){
  await Promise.all([socLoadSummary(), socLoadQueue()]);
  if (state.socQueue.length && !state.socSelected) socSelect(state.socQueue[0].src_ip);
  const log = document.getElementById('soc-chat-log');
  if (log && !log.childElementCount){
    const hist = socLoadChatHistory();
    if (hist.length){
      hist.forEach(m => socPush(m.who, m.text, false));
    } else {
      socPush('analyst', 'Hi — I\'m your AI SOC analyst. Ask about the top threats, a specific IP, or where to focus deception efforts.');
    }
  }
}

async function socRefresh(){
  const btn = document.getElementById('soc-refresh-btn');
  if (btn){ btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Refreshing…'; }
  state.socSelected = null;
  await loadSOC();
  if (btn){ btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-rotate"></i> Refresh'; }
}

async function socLoadSummary(){
  let s = {};
  try { s = await (await fetch('/api/soc/summary')).json(); } catch {}
  setText('soc-kpi-actors', s.actors_tracked ?? '—');
  setText('soc-kpi-action', s.needs_action ?? '—');
  setText('soc-kpi-events', s.events_in_window ?? '—');
  let reps = 0;
  try { reps = (await (await fetch('/api/soc/reports')).json()).reports.length; } catch {}
  setText('soc-kpi-reports', reps);
  const badge = document.getElementById('soc-llm-badge');
  if (badge){
    if (s.llm_enabled){ badge.style.color = '#4caf50'; badge.innerHTML = '<i class="fa-solid fa-circle" style="font-size:7px"></i> Anthropic LLM active'; }
    else { badge.style.color = '#ef5350'; badge.innerHTML = '<i class="fa-solid fa-circle" style="font-size:7px"></i> Heuristic mode (set ANTHROPIC_API_KEY)'; }
  }
}

async function socLoadQueue(){
  try { state.socQueue = (await (await fetch('/api/soc/triage')).json()).queue || []; }
  catch { state.socQueue = []; }
  socRenderQueue();
}

function socRenderQueue(){
  const el = document.getElementById('soc-queue'); if(!el) return;
  const dismissed = socLoadDismissed();
  const visible = state.socQueue.filter(t => !dismissed.has(t.src_ip));
  if(!visible.length){ el.innerHTML = '<div style="color:var(--t4);text-align:center;padding:32px;font-size:12px">' + (state.socQueue.length ? 'All items reviewed.' : 'Queue empty — attack a honeypot, then Refresh.') + '</div>'; return; }
  el.innerHTML = visible.map(t=>{
    const r = SOC_RISK[t.risk] || SOC_RISK.low;
    const a = SOC_ACTION[t.recommended_action] || SOC_ACTION.monitor;
    const sel = state.socSelected===t.src_ip ? 'border-color:#b71c1c;background:rgba(183,28,28,0.08)' : '';
    const ip = t.src_ip;
    return '<div onclick="socSelect(\'' + ip + '\')" style="cursor:pointer;border:1px solid var(--bd);border-radius:10px;padding:10px 12px;margin-bottom:8px;transition:.15s;' + sel + '">'
      + '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">'
      + '<span style="font-family:var(--mono);font-size:12px;font-weight:600;color:var(--t1)">' + ip + '</span>'
      + '<span style="margin-left:auto;font-size:9px;font-weight:700;letter-spacing:.5px;color:' + r.c + ';background:' + r.c + '1a;border:1px solid ' + r.c + '33;padding:2px 6px;border-radius:5px">' + r.label + '</span>'
      + '</div>'
      + '<div style="display:flex;align-items:center;gap:6px;font-size:10px;color:var(--t3);margin-bottom:8px">'
      + '<span>' + (t.intent||'unknown').replace(/_/g,' ') + '</span><span>·</span><span>score ' + t.threat_score + '</span>'
      + '<span style="margin-left:auto;font-size:9px;color:var(--t4)">' + timeSince(t.last_seen) + '</span></div>'
      + '<div style="display:flex;align-items:center;gap:6px;font-size:9px" onclick="event.stopPropagation()">'
      + '<span style="font-weight:700;color:' + a.c + ';margin-right:auto"><i class="fa-solid ' + a.icon + '"></i> ' + a.label + '</span>'
      + '<button class="soc-triage-btn" onclick="socEscalate(\'' + ip + '\')" title="Escalate monitoring"><i class="fa-solid fa-eye"></i></button>'
      + '<button class="soc-triage-btn" onclick="socDeployBait(\'' + ip + '\')" title="Deploy bait"><i class="fa-solid fa-syringe"></i></button>'
      + '<button class="soc-triage-btn" onclick="socAssignTwin(\'' + ip + '\')" title="Assign digital twin"><i class="fa-solid fa-clone"></i></button>'
      + '<button class="soc-triage-btn" onclick="socDismiss(\'' + ip + '\')" title="Mark reviewed"><i class="fa-solid fa-check"></i></button>'
      + '</div></div>';
  }).join('');
}
function socDismiss(ip){
  const dismissed = socLoadDismissed();
  dismissed.add(ip);
  socSaveDismissed(dismissed);
  socRenderQueue();
}
async function socEscalate(ip){
  try { await fetch('/api/response/block', {method:'POST', headers:{'Content-Type':'application/json', ...AUTH.header()}, body:JSON.stringify({src_ip:ip})}); } catch {}
  socPush('analyst', 'Escalated monitoring on ' + ip + ' — full capture, bait injection, and digital twin triggered.');
}
async function socDeployBait(ip){
  try {
    const r = await fetch('/api/cbee/deploy', {method:'POST', headers:{'Content-Type':'application/json', ...AUTH.header()}, body:JSON.stringify({src_ip:ip})});
    const d = await r.json();
    socPush('analyst', d.deployed ? 'Bait deployed to ' + ip + ' (injection #' + d.injection_count + ').' : 'No new bait deployed for ' + ip + ' — injection cap may already be reached.');
  } catch { socPush('analyst', 'Bait deployment failed for ' + ip + '.'); }
}
async function socAssignTwin(ip){
  try {
    await fetch('/api/twin/build', {method:'POST', headers:{'Content-Type':'application/json', ...AUTH.header()}, body:JSON.stringify({src_ip:ip})});
    socPush('analyst', 'Digital twin built/refreshed for ' + ip + '.');
  } catch { socPush('analyst', 'Digital twin build failed for ' + ip + '.'); }
}

async function socSelect(ip){
  state.socSelected = ip;
  socRenderQueue();
  setText('soc-report-ip', ip);
  const box = document.getElementById('soc-report');
  box.innerHTML = '<div style="color:var(--t4);text-align:center;padding:48px;font-size:12px"><i class="fa-solid fa-spinner fa-spin"></i> Generating incident report for ' + ip + '…</div>';
  setText('soc-report-src', '');
  let r;
  try { r = await (await fetch('/api/soc/report', {method:'POST', headers:{'Content-Type':'application/json', ...AUTH.header()}, body:JSON.stringify({src_ip:ip})})).json(); }
  catch { box.innerHTML = '<div style="color:var(--t4);text-align:center;padding:40px">Report failed.</div>'; return; }
  socRenderReport(r);
  socLoadSummary();  // refresh "reports filed" count
}

function socRenderReport(r){
  const box = document.getElementById('soc-report'); if(!box) return;
  const a = SOC_ACTION[r.recommended_action] || SOC_ACTION.monitor;
  const rk = SOC_RISK[r.risk] || SOC_RISK.low;
  const srcBadge = r.source==='anthropic'
    ? '<span style="color:#4caf50"><i class="fa-solid fa-robot"></i> Anthropic</span>'
    : '<span style="color:#ef5350"><i class="fa-solid fa-gears"></i> Heuristic</span>';
  setText('soc-report-src', '');
  document.getElementById('soc-report-src').innerHTML = srcBadge;
  const banner = '<div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px">'
    + '<span style="font-size:11px;font-weight:700;color:' + rk.c + ';background:' + rk.c + '1a;border:1px solid ' + rk.c + '33;padding:4px 10px;border-radius:6px">' + rk.label + ' · ' + r.threat_score + '/100</span>'
    + '<span style="font-size:11px;font-weight:700;color:' + a.c + ';background:' + a.c + '1a;border:1px solid ' + a.c + '33;padding:4px 10px;border-radius:6px"><i class="fa-solid ' + a.icon + '"></i> ' + a.label + '</span>'
    + '<button class="btn btn-sm btn-primary" style="margin-left:auto" onclick="socEscalate(\'' + r.src_ip + '\')"><i class="fa-solid fa-eye"></i> Escalate Monitoring</button></div>';
  box.innerHTML = banner + '<div class="soc-md" style="font-size:12.5px;line-height:1.6;color:var(--t2)">' + socMarkdown(r.report_md) + '</div>';
}

// Minimal Markdown → HTML for the report body (headings, bold, code, lists).
function socMarkdown(md){
  if(!md) return '';
  const esc = s => s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  const lines = md.split('\n'); let html=''; let inList=false;
  for(let raw of lines){
    let line = raw.trimEnd();
    if(/^#{1,6}\s/.test(line)){
      if(inList){html+='</ul>';inList=false;}
      const txt = line.replace(/^#{1,6}\s/,'');
      html += '<div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#ffcdd2;margin:14px 0 6px">' + inline(esc(txt)) + '</div>';
    } else if(/^[-*]\s/.test(line)){
      if(!inList){html+='<ul style="margin:4px 0 4px 18px;padding:0">';inList=true;}
      html += '<li style="margin:2px 0">' + inline(esc(line.replace(/^[-*]\s/,''))) + '</li>';
    } else if(line===''){
      if(inList){html+='</ul>';inList=false;}
    } else {
      if(inList){html+='</ul>';inList=false;}
      html += '<p style="margin:4px 0">' + inline(esc(line)) + '</p>';
    }
  }
  if(inList) html+='</ul>';
  function inline(s){
    return s.replace(/`([^`]+)`/g,'<code style="font-family:var(--mono);background:rgba(255,82,82,0.06);padding:1px 5px;border-radius:4px;font-size:11px">$1</code>')
            .replace(/\*\*([^*]+)\*\*/g,'<strong style="color:var(--t1)">$1</strong>');
  }
  return html;
}

// ── Analyst chat ─────────────────────────────────────────────────────────────
function socPush(who, text, persist=true){
  const log = document.getElementById('soc-chat-log'); if(!log) return;
  const mine = who==='you';
  const bubble = document.createElement('div');
  bubble.style.cssText = 'max-width:85%;padding:8px 12px;border-radius:10px;font-size:12px;line-height:1.5;'
    + (mine ? 'align-self:flex-end;background:rgba(183,28,28,0.15);border:1px solid rgba(183,28,28,0.3);color:var(--t1)'
            : 'align-self:flex-start;background:var(--bg3,rgba(255,82,82,0.04));border:1px solid var(--bd);color:var(--t2)');
  bubble.innerHTML = (mine?'':'<i class="fa-solid fa-user-shield" style="color:#b71c1c;margin-right:6px"></i>') + text;
  log.appendChild(bubble);
  log.scrollTop = log.scrollHeight;
  if (persist){
    const hist = socLoadChatHistory();
    hist.push({ who, text, ts: Date.now() });
    socSaveChatHistory(hist);
  }
}

function socQuickAction(kind){
  const prompts = {
    who_to_bait: 'Which attackers should I deploy bait to?',
    deepest_session: 'Who has the deepest session?',
    most_sophisticated: 'Which attacker is most sophisticated?',
    deception_tactics: 'Recommend deception tactics for top threats',
  };
  const input = document.getElementById('soc-chat-input');
  if (input) { input.value = prompts[kind] || ''; socAsk(); }
}

async function socAsk(){
  const input = document.getElementById('soc-chat-input');
  const q = (input.value||'').trim(); if(!q) return;
  input.value = '';
  socPush('you', q.replace(/</g,'&lt;'));
  const thinking = document.createElement('div');
  thinking.id='soc-thinking';
  thinking.style.cssText='align-self:flex-start;color:var(--t4);font-size:11px;padding:4px 8px';
  thinking.innerHTML='<i class="fa-solid fa-spinner fa-spin"></i> analyzing…';
  document.getElementById('soc-chat-log').appendChild(thinking);
  let res;
  try {
    const r = await fetch('/api/soc/chat', {method:'POST', headers:{'Content-Type':'application/json', ...AUTH.header()}, body:JSON.stringify({question:q})});
    res = await r.json();
    if (r.status === 401 || r.status === 403) res = {answer:'⚠️ Admin login required — please log in first.'};
  } catch { res = {answer:'Sorry — the analyst is unreachable.'}; }
  thinking.remove();
  socPush('analyst', (res.answer||'No answer.').replace(/</g,'&lt;'));
}
