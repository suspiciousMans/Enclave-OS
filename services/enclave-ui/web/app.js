'use strict';

/* Enclave OS console.
   Everything here is drawn from /api/overview, which the server assembles from
   the machine itself. Nothing is faked in the page: if the engine is not
   answering, or the pack has a failing check, this shows it. */

const root = document.getElementById('root');

const state = {
  session: null,
  view: 'overview',
  ov: null,
  err: '',
  busy: false,
  chat: { msgs: [], draft: '', agent: '', data_class: '', model: 'local/default', busy: false, last: null },
  filter: '',
  timer: null,
};

/* ---------- helpers ---------- */

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = (n) => (typeof n === 'number' ? n.toLocaleString() : esc(n));
const gb = (n) => (n >= 1 ? n.toFixed(1) + ' GB' : Math.round(n * 1024) + ' MB');
// "repo/name@sha256:1b2c3d4e…": the digest is the point, the 64 hex isn't.
function shortImage(image) {
  const s = image || '';
  const i = s.indexOf('@sha256:');
  if (i < 0) return s;
  return `${s.slice(0, i)}@sha256:${s.slice(i + 8, i + 20)}…`;
}

const hum = (bytes) => {
  if (!bytes) return '—';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(0) + ' KB';
  if (bytes < 1024 * 1024 * 1024) return (bytes / 1048576).toFixed(1) + ' MB';
  return (bytes / 1073741824).toFixed(2) + ' GB';
};

// One audit entry's data, as something a person can read across a table row.
function summarise(d) {
  if (!d) return '';
  const bits = [];
  if (d.model) bits.push(d.model);
  if (d.data_class) bits.push('class ' + d.data_class);
  if (d.asked) bits.push('asked ' + d.asked);
  if (d.enforced) bits.push('enforced ' + d.enforced);
  if (d.host) bits.push(d.host);
  if (d.status) bits.push('HTTP ' + d.status);
  if (d.denied) bits.push(String(d.denied).slice(0, 90));
  if (d.backend) bits.push('→ ' + d.backend);
  if (d.path) bits.push(d.path);
  if (d.agent) bits.push('agent ' + d.agent);
  if (!bits.length) return Object.keys(d).slice(0, 3).join(', ');
  return bits.join(' · ');
}
function ago(t) {
  if (!t) return 'never';
  const d = (Date.now() - new Date(t).getTime()) / 1000;
  if (!isFinite(d)) return 'never';
  if (d < 45) return 'just now';
  if (d < 3600) return Math.round(d / 60) + ' min ago';
  if (d < 172800) return Math.round(d / 3600) + ' h ago';
  return Math.round(d / 86400) + ' days ago';
}
function uptime(sec) {
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return d ? d + 'd ' + h + 'h' : h ? h + 'h ' + m + 'm' : m + 'm';
}
function clock(t) {
  const d = new Date(t);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

async function api(path, opts = {}) {
  const res = await fetch(path, { credentials: 'same-origin', ...opts });
  let data = null;
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) data = await res.json().catch(() => null);
  if (res.status === 401) { state.session = null; signIn(); }
  return { ok: res.ok, status: res.status, data, res };
}

/* ---------- sign in ---------- */

const BRAND_NAME = 'Enclave';
const BRAND_SUB = 'Operating System';

function watermark() {
  return `<div class="wm"><img src="/mark.svg" alt=""><span>${BRAND_NAME}</span></div>`;
}

function brand(size) {
  return `<a class="brand" href="#/overview">
    <img class="mark" src="/mark.svg" alt="" width="${size}" height="${size}">
    <span><b>${BRAND_NAME}</b><small>${BRAND_SUB}</small></span></a>`;
}

function brandBand() {
  return `<div class="brandband" aria-label="${BRAND_NAME} ${BRAND_SUB}">
    <img src="/mark.svg" alt=""><b>${BRAND_NAME}</b><small>${BRAND_SUB}</small></div>`;
}

function signIn() {
  clearInterval(state.timer);
  root.innerHTML = `${watermark()}
  <div class="signin"><div class="panel">
    ${brand(38)}
    <h1>Sign in to this machine</h1>
    <p>${esc(location.hostname)} is an Enclave appliance. Administration happens here, on the box.</p>
    ${state.err ? `<div class="err">${esc(state.err)}</div>` : ''}
    <form id="signin-form">
      <label class="f" for="token">Administration token</label>
      <input id="token" type="password" autocomplete="off" spellcheck="false" placeholder="from the machine's screen">
      <div class="row" style="margin-top:16px">
        <button class="btn primary" type="submit" ${state.busy ? 'disabled' : ''}>${state.busy ? 'Signing in…' : 'Sign in'}</button>
      </div>
    </form>
    <div class="hint">The token is printed on this machine's screen at first boot and kept at
    <code>/var/lib/enclave/ui/admin-token</code> (0600). There is no remote account: this console
    only signs in people who can already reach the box.</div>
  </div></div>
  ${brandBand()}`;
  document.getElementById('signin-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    state.busy = true; state.err = '';
    const r = await api('/api/session', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: document.getElementById('token').value }),
    });
    state.busy = false;
    if (!r.ok) { state.err = (r.data && r.data.error) || 'sign-in failed'; signIn(); return; }
    state.session = r.data;
    await enter();
  });
}

/* ---------- shell ---------- */

const nav = [
  ['overview', 'Overview', 'M3 12l9-8 9 8v8a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z'],
  ['chat', 'Ask the box', 'M4 5h16v10H8l-4 4z'],
  ['agents', 'Agents', 'M12 3v3M12 18v3M3 12h3M18 12h3M7 7l2 2M15 15l2 2M17 7l-2 2M9 15l-2 2'],
  ['models', 'Models', 'M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10'],
  ['audit', 'Audit log', 'M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 16h7'],
  ['policy', 'Policy', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'],
  ['backups', 'Backups', 'M4 7h16v12H4zM4 7l3-3h10l3 3M9 13h6'],
  ['fleet', 'Fleet', 'M4 20V9l8-5 8 5v11M9 20v-6h6v6'],
  ['harness', 'Harness', 'M9 4h6v3h3v6h-3v3H9v-3H6V7h3z'],
  ['about', 'About', 'M12 8v.01M12 11v6M12 21a9 9 0 1 1 0-18 9 9 0 0 1 0 18z'],
];

function shellHTML() {
  return `${watermark()}
  <div class="shell">
    <aside class="rail">
      ${brand(30)}
      <nav>${nav.map(([id, label, d]) => `<a href="#/${id}" data-nav="${id}">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"
          stroke-linecap="round"><path d="${d}"/></svg><span>${label}</span></a>`).join('')}</nav>
      <div class="foot">
        <div class="mono" id="rail-host">${esc(state.ov?.host?.name || '')}</div>
        <div>Enclave OS ${esc(state.ov?.host?.version || '')}</div>
        <div>${esc(state.ov?.client?.display_name || '')}</div>
      </div>
    </aside>
    <div class="main">
      <header class="top">
        <div><h1 id="top-title"></h1><div class="sub" id="top-sub"></div></div>
        <div class="spacer"></div>
        <div class="chips" id="top-chips"></div>
        <button class="btn ghost sm" id="signout">Sign out</button>
      </header>
      <div class="page" id="view"></div>
    </div>
    ${brandBand()}
  </div>`;
}

function pillFor(cls, text) {
  const k = cls === 'local' ? 'local' : cls === 'cloud' ? 'cloud' : cls === 'deny' ? 'deny' : 'neutral';
  return `<span class="pill ${k}">${text}</span>`;
}

function updateTop() {
  const ov = state.ov;
  if (!ov) return;
  const titles = Object.fromEntries(nav.map(([id, label]) => [id, label]));
  document.getElementById('top-title').textContent = titles[state.view] || 'Overview';
  const e = ov.engine || {};
  const g = ov.gateway || {};
  const p = ov.policy;
  const sub = [];
  if (e.model) sub.push(e.model);
  if (e.ctx) sub.push(e.ctx.toLocaleString() + ' ctx');
  document.getElementById('top-sub').textContent = sub.join(' · ');
  const posture = (p && p.cloud_allowed_for && p.cloud_allowed_for.length)
    ? `<span class="chip"><span class="dot warn"></span>Cloud for <b>${esc(p.cloud_allowed_for.join(', '))}</b></span>`
    : `<span class="chip"><span class="dot ok"></span>Nothing leaves this machine</span>`;
  document.getElementById('top-chips').innerHTML =
    `<span class="chip"><span class="dot ${g.ok ? 'ok' : 'bad'}"></span>Gateway</span>` +
    `<span class="chip"><span class="dot ${e.local_ok ? 'ok' : 'bad'}"></span>Engine <b>${esc((e.accel || 'cpu').toUpperCase())}</b></span>` +
    posture +
    `<span class="chip mono">${clock(ov.now)}</span>`;
}

async function enter() {
  await load();
  mount();
  state.timer = setInterval(load, 5000);
}

function mount() {
  root.innerHTML = shellHTML();
  document.getElementById('signout').addEventListener('click', async () => {
    await api('/api/session', { method: 'DELETE' });
    state.session = null; signIn();
  });
  document.querySelectorAll('a[data-nav]').forEach((a) =>
    a.addEventListener('click', (e) => { e.preventDefault(); go(a.dataset.nav); }));
  updateTop();
  renderView();
}

function go(view) {
  state.view = view;
  if (location.hash !== '#/' + view) history.replaceState(null, '', '#/' + view);
  document.querySelectorAll('a[data-nav]').forEach((a) => a.classList.toggle('on', a.dataset.nav === view));
  renderView();
}

async function load() {
  const r = await api('/api/overview');
  if (!r.ok) { state.err = (r.data && r.data.error) || 'could not read this machine'; return; }
  state.ov = r.data;
  state.err = '';
  if (!state.chat.agent && state.ov.agents && state.ov.agents.length) state.chat.agent = state.ov.agents[0].name;
  if (!document.querySelector('.shell')) return;
  updateTop();
  // Don't yank a page out from under someone mid-sentence or mid-keystroke.
  const el = document.activeElement;
  const typing = el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') && document.getElementById('view')?.contains(el);
  if (state.view !== 'chat' && !typing) renderView();
  else if (state.view === 'chat') renderChatSide();
}

/* ---------- views ---------- */

const views = {};

function renderView() {
  if (!state.ov) { document.getElementById('view').innerHTML = `<div class="empty">Reading this machine…</div>`; return; }
  // The header belongs to the page, so it changes with it — not on the next poll.
  updateTop();
  document.querySelectorAll('a[data-nav]').forEach((a) => a.classList.toggle('on', a.dataset.nav === state.view));
  const fn = views[state.view] || views.overview;
  document.getElementById('view').innerHTML = (state.err ? `<div class="err">${esc(state.err)}</div>` : '') + fn();
  labelTables();
  bindView();
}

// On a phone a seven-column table cannot fit. Keep one table, but let CSS
// stack each row as labelled fields instead of clipping or side-scrolling.
function labelTables() {
  document.querySelectorAll('#view table').forEach((t) => {
    const heads = [...t.rows[0].cells];
    if (!heads.length || heads.some((c) => c.tagName !== 'TH')) return;
    const labels = heads.map((c) => c.textContent.trim());
    for (let r = 1; r < t.rows.length; r++) {
      [...t.rows[r].cells].forEach((c, i) => { c.dataset.label = labels[i] || ''; });
    }
    t.classList.add('stackable');
  });
}

function card(title, body, extra = '') {
  return `<section class="card"><h2>${esc(title)}<span class="spacer"></span>${extra}</h2><div class="body">${body}</div></section>`;
}

views.overview = () => {
  const ov = state.ov, e = ov.engine || {}, p = ov.policy, a = ov.audit || {};
  const classes = ['local-only', 'internal', 'public'];
  const cloud = (p && p.cloud_allowed_for) || [];
  const matrix = `<table><tr><th>Data class</th><th>Where it may go</th></tr>${classes.map((c) => {
    const allowed = cloud.includes(c);
    return `<tr><td><span class="mono">${c}</span></td><td>${allowed
      ? pillFor('cloud', 'this machine or a provider')
      : pillFor('local', 'this machine only')}</td></tr>`;
  }).join('')}</table>`;

  const checks = (p ? p.results : []).slice(0, 7).map((r) =>
    `<div class="check"><span class="${r.ok ? 'ok' : 'bad'}">${r.ok ? '✓' : '✕'}</span>
     <span>${esc(r.title)}${r.detail ? `<div class="dim mono">${esc(r.detail)}</div>` : ''}</span></div>`).join('');

  const recent = (a.recent || []).slice(0, 8).map((x) =>
    `<tr><td class="mono dim">${clock(x.time)}</td><td class="mono">${esc(x.actor)}</td>
     <td>${esc(x.action)}</td><td class="mono dim">${esc(x.data?.model || x.data?.backend || '')}</td></tr>`).join('');

  return `<p class="lead">${esc(ov.host.name)} runs Enclave OS. Models run here; anything that leaves the
  machine is decided by its policy pack and written to a hash-chained log.</p>
  <div class="tiles">
    <div class="tile"><div class="k">Engine</div><div class="v">${esc((e.accel || 'cpu').toUpperCase())}
      ${e.npu ? '<span class="pill neutral">NPU</span>' : ''}</div>
      <div class="n">${e.gpus ? esc(e.gpus.split(',').length) + ' GPU(s) · ' + gb(e.vram_gb || 0) + ' video memory' : 'no discrete GPU · ' + gb(e.ram_gb || 0) + ' RAM'}</div></div>
    <div class="tile"><div class="k">Local model</div><div class="v long">${esc((e.model || 'none').replace(/-Q4_K_M\.gguf$/i, '').replace(/\.gguf$/i, ''))}</div>
      <div class="n">${e.ctx ? e.ctx.toLocaleString() + ' token context · ' : ''}${e.missing ? 'larger model recommended' : 'fitting this hardware'}</div></div>
    <div class="tile"><div class="k">Data posture</div><div class="v">${cloud.length ? 'Guarded' : 'Enclave'}</div>
      <div class="n">${cloud.length ? 'providers allowed for ' + esc(cloud.join(', ')) : 'no provider calls possible'}</div></div>
    <div class="tile"><div class="k">Audit log</div><div class="v">${num(a.entries || 0)}
      ${a.verified ? pillFor('local', 'verified') : pillFor('deny', 'broken')}</div>
      <div class="n">hash-chained · ${(a.files || []).length} file(s)</div></div>
  </div>
  <div class="grid2">
    ${card('Where data may go', matrix + `<p class="mute" style="font-size:12.5px;margin:12px 0 0">
      The gateway reads the agent's manifest, not the request: an agent marked local-only cannot
      ask its way onto a provider.</p>`)}
    ${card('Policy · ' + esc(p ? p.title : 'none'), checks || `<div class="empty">No policy pack applied.</div>`,
      p ? `<span class="mono dim">${p.passed}/${p.total}</span>` : '')}
  </div>
  ${card('Recent activity', recent ? `<table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Model</th></tr>${recent}</table>` : `<div class="empty">Nothing logged yet.</div>`,
    `<a class="btn sm ghost" href="#/audit">Open the log</a>`)}`;
};

/* ---- chat ---- */

views.chat = () => `<p class="lead">Ask the box. The request goes to the gateway as an agent, and the manifest
  decides whether the answer comes from the local model or may leave.</p>
  <div class="chatwrap">
    <div>
      <div class="thread" id="thread"></div>
      <div class="composer">
        <textarea id="draft" placeholder="What is this machine allowed to do?"></textarea>
        <div class="row">
          <button class="btn primary" id="send">Send</button>
          <span class="mute" style="font-size:12px">Answers stream from the engine on this box.</span>
        </div>
      </div>
    </div>
    <div id="chat-side"></div>
  </div>`;

function decisionHTML() {
  const v = state.chat.last;
  if (!v) return `<div class="empty">Nothing asked yet.</div>`;
  return `
    <div class="verdict">${v.failed
      ? pillFor('deny', 'request failed')
      : v.refused
        ? pillFor('deny', 'refused by policy')
        : v.backend === 'local'
          ? pillFor('local', 'kept on this machine')
          : pillFor('cloud', 'left via ' + (v.backend || 'provider'))}
      ${v.rerouted ? pillFor('neutral', 'policy rerouted it') : ''}</div>
    <dl class="kv" style="margin-top:12px">
      <dt>Agent</dt><dd class="mono">${esc(v.agent)}</dd>
      <dt>Asked for</dt><dd class="mono">${esc(v.data_class || 'manifest default')}</dd>
      <dt>Backend</dt><dd class="mono">${esc(v.backend || '—')}</dd>
    </dl>`;
}

function chatSideHTML() {
  const agents = (state.ov && state.ov.agents) || [];
  const opts = agents.map((a) => `<option value="${esc(a.name)}" ${state.chat.agent === a.name ? 'selected' : ''}>${esc(a.name)} · ${esc(a.data_class)}</option>`).join('');
  const classes = ['', 'local-only', 'internal', 'public'].map((c) =>
    `<option value="${c}" ${state.chat.data_class === c ? 'selected' : ''}>${c || 'agent default'}</option>`).join('');
  return card('Route this request', `
      <label class="f" for="agent">Agent (its manifest decides the data class)</label>
      <select id="agent">${opts || '<option value="">no agents installed</option>'}</select>
      <div style="height:12px"></div>
      <label class="f" for="class">Data class</label>
      <select id="class">${classes}</select>
      <div style="height:12px"></div>
      <label class="f" for="model">Model</label>
      <input id="model" type="text" value="${esc(state.chat.model)}">`)
    + `<div id="last-decision">${card('Last decision', decisionHTML())}</div>`;
}

function renderChatSide() {
  const side = document.getElementById('chat-side');
  if (!side) return;
  // A poll must not replace a field someone is typing in.
  if (side.contains(document.activeElement)) return;
  side.innerHTML = chatSideHTML();
  const agent = side.querySelector('#agent'), cls = side.querySelector('#class'), model = side.querySelector('#model');
  if (agent) agent.addEventListener('change', () => { state.chat.agent = agent.value; });
  if (cls) cls.addEventListener('change', () => { state.chat.data_class = cls.value; });
  if (model) model.addEventListener('change', () => { state.chat.model = model.value.trim() || 'local/default'; });
}

function updateDecision() {
  const el = document.getElementById('last-decision');
  if (el) el.innerHTML = card('Last decision', decisionHTML());
}

function addMsg(kind, text, opts = {}) {
  const thread = document.getElementById('thread');
  const el = document.createElement('div');
  el.className = 'msg ' + kind;
  el.innerHTML = `<div class="who">${kind === 'me' ? 'You' : 'Enclave'}<span class="verdict" data-v></span></div>
    <div class="text${opts.cursor ? ' cursor' : ''}" data-t></div>`;
  thread.appendChild(el);
  const t = el.querySelector('[data-t]');
  if (text) t.textContent = text;
  thread.scrollTop = thread.scrollHeight;
  return { el, text: t, verdict: el.querySelector('[data-v]') };
}

// Stream one answer as SSE over XHR. A fetch body reader leaves Chromium
// marking the completed stream as canceled; XHR closes it normally.
function streamChat(payload, onStart, onDelta) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/chat');
    xhr.setRequestHeader('Content-Type', 'application/json');
    let seen = 0, buf = '', started = false;
    const start = () => {
      if (started) return;
      started = true;
      onStart(xhr.getResponseHeader('X-Enclave-Backend') || '',
        xhr.getResponseHeader('X-Enclave-Rerouted') === 'true', xhr.status);
    };
    const read = () => {
      const all = xhr.responseText;
      if (all.length <= seen) return;
      buf += all.slice(seen);
      seen = all.length;
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line.startsWith('data:')) continue;
        try {
          const j = JSON.parse(line.slice(5).trim());
          const delta = j.choices?.[0]?.delta?.content ?? j.choices?.[0]?.text ?? '';
          if (delta) onDelta(delta);
        } catch (_) { /* keep-alive or a partial chunk */ }
      }
    };
    xhr.onprogress = () => { start(); read(); };
    xhr.onload = () => { start(); read(); resolve({ status: xhr.status, text: xhr.responseText }); };
    xhr.onerror = () => reject(new Error('the network request failed'));
    xhr.onabort = () => reject(new Error('the request was aborted'));
    xhr.send(JSON.stringify(payload));
  });
}

// Policy denies with 403; an unattested egress target is refused with 503.
// Other HTTP failures are transport/server failures, not policy decisions.
const policyRefusal = (status) => status === 403 || status === 503;

async function send() {
  const box = document.getElementById('draft');
  const text = box.value.trim();
  if (!text || state.chat.busy) return;
  box.value = '';
  state.chat.busy = true;
  const sendBtn = document.getElementById('send');
  if (sendBtn) sendBtn.disabled = true;
  document.body.dataset.chatBusy = '1';
  addMsg('me', text);
  state.chat.msgs.push({ role: 'user', content: text });
  const bubble = addMsg('bot', '', { cursor: true });
  const payload = {
    agent: state.chat.agent,
    data_class: state.chat.data_class,
    model: state.chat.model,
    messages: state.chat.msgs,
  };
  let answer = '';
  try {
    const end = await streamChat(payload, (backend, rerouted, status) => {
      const failed = status >= 400 && !policyRefusal(status);
      state.chat.last = { agent: payload.agent, data_class: payload.data_class, backend, rerouted, refused: policyRefusal(status), failed };
      updateDecision();
      if (status >= 400) return;
      bubble.verdict.innerHTML = backend === 'local'
        ? pillFor('local', 'kept on this machine')
        : pillFor('cloud', 'left via ' + (backend || 'provider'));
      if (rerouted) bubble.verdict.insertAdjacentHTML('beforeend', pillFor('neutral', 'policy rerouted'));
    }, (delta) => {
      answer += delta;
      bubble.text.textContent = answer;
      document.getElementById('thread').scrollTop = 1e6;
    });
    if (end.status >= 400) {
      let msg = `the gateway answered ${end.status}`;
      try {
        const body = JSON.parse(end.text);
        msg = body?.error?.message || body?.error || msg;
      } catch (_) { /* not JSON */ }
      bubble.text.textContent = msg;
      bubble.verdict.innerHTML = pillFor('deny', policyRefusal(end.status) ? 'refused' : 'request failed');
      return;
    }
  } catch (err) {
    bubble.text.textContent = 'the stream failed: ' + err.message;
    bubble.verdict.innerHTML = pillFor('deny', 'request failed');
    state.chat.last = { agent: payload.agent, data_class: payload.data_class, backend: '', rerouted: false, refused: false, failed: true };
    updateDecision();
    return;
  } finally {
    bubble.text.classList.remove('cursor');
    state.chat.busy = false;
    delete document.body.dataset.chatBusy;
    if (sendBtn) sendBtn.disabled = false;
  }
  if (!answer) bubble.text.textContent = bubble.text.textContent || '(no answer)';
  state.chat.msgs.push({ role: 'assistant', content: answer });
}

/* ---- agents ---- */

views.agents = () => {
  const agents = state.ov.agents || [];
  if (!agents.length) {
    return `<p class="lead">No agent manifests on this machine.</p>` +
      card('Install an agent', `<p class="mute" style="margin:0 0 12px">Agents are JSON manifests in
      <code>/etc/enclave/agents</code>. They ship inside the client image; nothing is installed at runtime.</p>
      <pre>{\n  "name": "intake",\n  "image": "ghcr.io/acme/agent@sha256:…",\n  "data_class": "local-only",\n  "isolation": "gvisor",\n  "limits": { "cpu": "2", "memory": "4G", "timeout": "20m" }\n}</pre>`);
  }
  const rows = agents.map((a) => `<tr>
    <td><b>${esc(a.name)}</b><div class="dim mono" style="font-size:11.5px">${esc(shortImage(a.image))}</div></td>
    <td>${pillFor(a.data_class === 'public' ? 'cloud' : 'local', a.data_class)}</td>
    <td class="mono">${esc(a.isolate)}</td>
    <td class="mono dim">${esc(a.model || '—')}<div style="font-size:11.5px">${esc(a.cpu || '—')} cpu · ${esc(a.memory || '—')}</div></td>
    <td class="mono dim">${esc((a.triggers || []).join(', ') || 'manual')}</td>
    <td>${a.problems.length ? a.problems.map((p) => `<div class="warn" style="font-size:12px">${esc(p)}</div>`).join('') : '<span class="ok" style="font-size:12px">clean</span>'}</td>
    <td><button class="btn sm ghost" data-plan="${esc(a.name)}">Plan run</button></td></tr>`).join('');
  return `<p class="lead">Every agent is a manifest, every manifest is bounded: an image, a data class,
  a sandbox, resource limits and the tool actions that need a person to say yes.</p>
  <section class="card"><h2>Manifests<span class="spacer"></span><span class="mono dim">${agents.length}</span></h2>
  <div style="overflow:auto"><table><tr><th>Agent</th><th>Data class</th><th>Isolation</th><th>Model / limits</th>
  <th>Trigger</th><th>Check</th><th></th></tr>${rows}</table></div></section>
  <div id="plan"></div>`;
};

/* ---- models ---- */

views.models = () => {
  const e = state.ov.engine || {};
  const disk = (e.on_disk || []).map((m) => `<tr><td class="mono">${esc(m.name)} ${m.in_use ? pillFor('local', 'running') : ''}</td>
    <td class="mono dim">${gb(m.gb)}</td></tr>`).join('') || '<tr><td colspan="2" class="dim">No model files in /var/lib/enclave/models.</td></tr>';
  const diskTable = `<table><tr><th>Model</th><th>Size</th></tr>${disk}</table>`;
  return `<p class="lead">${esc(e.reason || 'The engine probe has not run yet.')}</p>
  <div class="tiles">
    <div class="tile"><div class="k">Accelerator</div><div class="v">${esc((e.accel || 'cpu').toUpperCase())}</div>
      <div class="n">${e.npu ? 'NPU present' : 'no NPU'}</div></div>
    <div class="tile"><div class="k">Memory budget</div><div class="v">${gb(e.model_budget_gb || 0)}</div>
      <div class="n">${gb(e.ram_gb || 0)} RAM · ${gb(e.vram_gb || 0)} GPU</div></div>
    <div class="tile"><div class="k">Context</div><div class="v">${(e.ctx || 0).toLocaleString()}</div><div class="n">tokens</div></div>
    <div class="tile"><div class="k">Engine state</div><div class="v">${e.local_ok ? 'Answering' : 'Down'}</div>
      <div class="n">llama.cpp on 127.0.0.1:8081</div></div>
  </div>
  <div class="grid2">
    ${card('On disk', diskTable)}
    ${card('Recommendation', `<dl class="kv">
      <dt>Fits this box</dt><dd class="mono">${esc(e.recommended || '—')}</dd>
      <dt>Running</dt><dd class="mono">${esc(e.model || 'none')}</dd>
      <dt>Missing</dt><dd>${e.missing ? '<span class="warn">the recommended model is not on disk</span>' : '<span class="ok">no</span>'}</dd>
      </dl>
      ${e.missing && e.url ? `<p class="mute" style="font-size:12.5px;margin:14px 0 8px">Fetch it on the machine (needs its own network):
      </p><pre>enclave-models pull</pre>` : ''}
      <p class="mute" style="font-size:12.5px;margin:14px 0 0">Models are per-machine data, not part of the
      signed OS image, so a model swap never touches the boot chain.</p>`)}
  </div>`;
};

/* ---- audit ---- */

views.audit = () => {
  const a = state.ov.audit || {};
  const files = (a.files || []).map((f) => `<tr><td class="mono">${esc(f.path)}</td><td class="mono">${num(f.entries)}</td>
    <td class="mono dim">${hum(f.bytes)}</td>
    <td>${f.verified ? pillFor('local', 'chain intact') : pillFor('deny', 'broken')}</td></tr>`).join('');
  const q = state.filter.toLowerCase();
  const rows = (a.recent || []).filter((x) => !q || JSON.stringify(x).toLowerCase().includes(q)).map((x) => `<tr>
    <td class="mono dim" style="white-space:nowrap">${clock(x.time)}</td><td class="mono">${esc(x.actor)}</td>
    <td class="mono">${esc(x.action)}</td><td class="mono dim">${esc(summarise(x.data))}</td></tr>`).join('');
  return `<p class="lead">Every model call, policy refusal and agent run lands here. Each entry hashes the
  one before it, so an edit or a deleted line breaks the chain and the machine says so.</p>
  <div class="tiles">
    <div class="tile"><div class="k">Entries</div><div class="v">${num(a.entries || 0)}</div><div class="n">across ${(a.files || []).length} log(s)</div></div>
    <div class="tile"><div class="k">Chain</div><div class="v">${a.verified ? '<span class="ok">Verified</span>' : '<span class="bad">Broken</span>'}</div>
      <div class="n">${a.error ? esc(a.error) : 're-walked from genesis on every read'}</div></div>
    <div class="tile"><div class="k">Last sequence</div><div class="v mono">#${num(a.last_seq || 0)}</div><div class="n">highest entry seen</div></div>
  </div>
  ${card('Log files', files ? `<table><tr><th>Path</th><th>Entries</th><th>Size</th><th>Status</th></tr>${files}</table>` : '<div class="empty">No audit log on this machine yet.</div>')}
  ${card('Recent entries', `<div class="row" style="margin-bottom:12px">
      <input id="filter" type="text" placeholder="Filter by actor, action or data" value="${esc(state.filter)}" style="max-width:340px">
    </div>${rows ? `<div style="overflow:auto"><table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Data</th></tr>${rows}</table></div>`
      : '<div class="empty">Nothing matches.</div>'}`)}`;
};

/* ---- policy ---- */

views.policy = () => {
  const p = state.ov.policy;
  if (!p) return `<p class="lead">No policy pack on this machine.</p>` + card('Packs',
    `<p class="mute" style="margin:0">A client image names its pack in <code>client.json</code>; the pack becomes
    config at build time and is checked here every hour.</p>`);
  const checks = p.results.map((r) => `<div class="check"><span class="${r.ok ? 'ok' : 'bad'}">${r.ok ? '✓' : '✕'}</span>
    <span>${esc(r.title)}${r.detail ? `<div class="dim mono">${esc(r.detail)}</div>` : ''}</span></div>`).join('');
  return `<p class="lead">${esc(p.description || '')}</p>
  <div class="tiles">
    <div class="tile"><div class="k">Pack</div><div class="v" style="font-size:17px">${esc(p.title)}</div><div class="n mono">${esc(p.name)}</div></div>
    <div class="tile"><div class="k">Checks passing</div><div class="v">${p.passed}/${p.total}</div>
      <div class="n">${p.passed === p.total ? 'machine meets its pack' : 'attention needed'}</div></div>
    <div class="tile"><div class="k">Cloud models</div><div class="v">${p.cloud_allowed_for.length ? esc(p.cloud_allowed_for.join(', ')) : 'none'}</div>
      <div class="n">${{ 0: 'no provider calls possible' }[p.cloud_allowed_for.length] || 'allowed data classes'}</div></div>
  </div>
  ${card('Checks', checks, `<button class="btn sm ghost" id="recheck">Re-run now</button>`)}
  ${p.disclaimer ? card('Scope', `<p class="mute" style="margin:0">${esc(p.disclaimer)}</p>`) : ''}`;
};

/* ---- backups / fleet / harness / about ---- */

views.backups = () => {
  const b = state.ov.backup || {};
  const ok = b.last && b.age_hours < 48;
  return `<p class="lead">Backups are encrypted on this machine before they leave it. The control plane can
  store them and cannot open them.</p>
  <div class="tiles">
    <div class="tile"><div class="k">Last backup</div><div class="v">${b.last ? ago(b.last) : 'never'}</div>
      <div class="n">${b.destination === 'off' ? 'backups are off' : 'destination ' + esc(b.destination)}</div></div>
    <div class="tile"><div class="k">State</div><div class="v">${ok ? '<span class="ok">Current</span>' : b.last ? '<span class="warn">Overdue</span>' : '<span class="bad">None</span>'}</div>
      <div class="n">${b.key_sealed ? 'key sealed to this TPM' : 'no sealed key on this box'}</div></div>
    <div class="tile"><div class="k">Held copies</div><div class="v">${num(b.files || 0)}</div><div class="n">${b.latest ? esc(b.latest) : '—'}</div></div>
  </div>
  ${card('How this works', `<dl class="kv">
    <dt>Format</dt><dd>AES-256-GCM in 1 MB chunks; any edit, reorder or truncation fails to decrypt.</dd>
    <dt>Key</dt><dd>Sealed to this machine's TPM. The recovery code is the only copy that leaves the box.</dd>
    <dt>Contents</dt><dd>Settings, sealed keys, the audit log, fleet identity and people's files. Models are re-downloadable and left out.</dd>
  </dl><p class="mute" style="margin:14px 0 0;font-size:12.5px">Restore onto a new machine with
  <code>enclave-backup restore -code … FILE</code>. Provider keys sealed to the old TPM are re-entered.</p>`)}`;
};

views.fleet = () => {
  const f = state.ov.fleet;
  if (!f) return `<p class="lead">No control plane configured on this machine (standalone or air-gapped).</p>`;
  const rows = (f.machines || []).map((m) => `<tr><td><b>${esc(m.hostname || m.id)}</b><div class="dim mono" style="font-size:11.5px">${esc(m.id)}</div></td>
    <td>${esc(m.client)}</td><td>${pillFor(m.state === 'healthy' ? 'local' : m.state === 'offline' ? 'neutral' : 'cloud', m.state)}</td>
    <td class="mono dim">${esc((m.image || '').replace(/^.*\//, ''))}</td><td class="mono dim">${num(m.audit_entries)}</td>
    <td class="mono dim">${esc(m.seen ? new Date(m.seen).toLocaleString() : '—')}</td></tr>`).join('');
  return `<p class="lead">${f.reachable ? `${num(f.devices)} machine(s) reporting to the control plane.` : esc(f.error || 'the control plane is not reachable')}</p>
  ${f.reachable ? card('Machines', `<div style="overflow:auto"><table><tr><th>Machine</th><th>Client</th><th>State</th>
    <th>Image</th><th>Audit entries</th><th>Last seen</th></tr>${rows}</table></div>`) : card('Control plane', `<p class="mute" style="margin:0">${esc(f.error || '')}</p>`)}`;
};

views.harness = () => {
  const h = state.ov.harness || { checks: [], bundled_agents: [] };
  const checks = (h.checks || []).map((c) => `<div class="check"><span class="${c.ok ? 'ok' : 'bad'}">${c.ok ? '✓' : '✕'}</span>
    <span>${esc(c.name)}<div class="dim mono">${esc(c.detail)}</div></span></div>`).join('');
  return `<p class="lead">The Harness is the client layer that runs on this OS. This page checks the contract it
  depends on, so a support call starts with "would it work here" instead of a guess.</p>
  <div class="tiles">
    <div class="tile"><div class="k">Contract</div><div class="v">v${num(h.contract_version || 0)}</div><div class="n">docs/harness.md</div></div>
    <div class="tile"><div class="k">Checks</div><div class="v">${h.passed}/${h.total}</div><div class="n">${h.present ? 'bundle installed' : 'no bundle on this box'}</div></div>
    <div class="tile"><div class="k">Bundle</div><div class="v" style="font-size:15px">${esc(h.version || '—')}</div>
      <div class="n mono">${esc(h.dir || '')}</div></div>
  </div>
  ${card('Contract checks', checks || '<div class="empty">Nothing to check.</div>',
    `<button class="btn sm ghost" id="harness-recheck">Check now</button>`)}
  ${(h.bundled_agents || []).length ? card('Agents shipped with the bundle', `<div class="row">${h.bundled_agents.map((a) => `<code>${esc(a)}</code>`).join('')}</div>`) : ''}`;
};

views.about = () => {
  const ov = state.ov, h = ov.host || {}, c = ov.client || {};
  return `<p class="lead">Enclave OS turns a machine into a sealed AI appliance: local models first,
  provider calls only where policy allows, every action written down.</p>
  <div class="grid2">
    ${card('Machine', `<dl class="kv">
      <dt>Hostname</dt><dd class="mono">${esc(h.name)}</dd>
      <dt>Kernel</dt><dd class="mono">${esc(h.kernel || '—')}</dd>
      <dt>Architecture</dt><dd class="mono">${esc(h.arch)} · ${num(h.cpus)} CPUs · ${gb((h.mem_total_mb || 0) / 1024)} RAM</dd>
      <dt>Uptime</dt><dd>${uptime(h.uptime_sec || 0)}</dd>
      <dt>Image</dt><dd class="mono">${esc(h.image || 'not a bootc system (dev tree)')}</dd>
      ${h.staged ? `<dt>Staged</dt><dd class="mono">${esc(h.staged)}</dd>` : ''}
    </dl>`)}
    ${card('Client', `<dl class="kv">
      <dt>Client</dt><dd>${esc(c.display_name || '—')}</dd>
      <dt>Policy pack</dt><dd class="mono">${esc(c.policy_pack || '—')}</dd>
      <dt>Desktop</dt><dd class="mono">${esc(c.desktop || 'none')}</dd>
      <dt>Channel</dt><dd class="mono">${esc(c.update_channel || '—')}</dd>
      <dt>Models</dt><dd class="mono">${esc((c.models || []).join(', ') || '—')}</dd>
    </dl>`)}
  </div>
  ${card('How this machine reaches the outside world', `<dl class="kv">
    <dt>Model API</dt><dd class="mono">${esc(ov.gateway?.url || '')} (this machine)</dd>
    <dt>Control plane</dt><dd class="mono">${esc(ov.fleet ? 'reachable' : 'not configured')}</dd>
    <dt>Console egress</dt><dd>loopback and named endpoints only (<code>allow_hosts</code>)</dd>
  </dl><p class="mute" style="margin:14px 0 0;font-size:12.5px">Enclave OS ${esc(h.version || '')} ·
  console built from <code>services/enclave-ui</code> · the same source as the appliance image.</p>`)}`;
};

/* ---------- actions ---------- */

function bindView() {
  if (state.view === 'chat') {
    renderChatSide();
    const box = document.getElementById('draft');
    box.value = state.chat.draft;
    box.addEventListener('input', () => { state.chat.draft = box.value; });
    box.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); send(); }
    });
    document.getElementById('send').addEventListener('click', send);
    if (!document.getElementById('thread').children.length) {
      if (state.chat.msgs.length) {
        // Coming back to the tab: show the conversation that is still in context.
        state.chat.msgs.forEach((m) => addMsg(m.role === 'user' ? 'me' : 'bot', m.content));
      } else {
        const hello = addMsg('bot', 'I am the model on this machine. Ask me anything — the gateway decides whether the answer can leave, and the log records the decision.');
        hello.verdict.innerHTML = pillFor('neutral', 'ready');
      }
    }
    document.getElementById('thread').scrollTop = 1e6;
    box.focus();
  }
  if (state.view === 'agents') {
    document.querySelectorAll('button[data-plan]').forEach((b) => b.addEventListener('click', async () => {
      const name = b.dataset.plan;
      b.disabled = true;
      const r = await api(`/api/agents/${encodeURIComponent(name)}/plan`, { method: 'POST' });
      b.disabled = false;
      const d = r.data || {};
      document.getElementById('plan').innerHTML = card(`Sandboxed command · ${name}`,
        `<p class="mute" style="margin:0 0 10px;font-size:12.5px">Generated by the runtime itself, so this is
        exactly what would run.</p><pre>${esc(d.command || d.error || 'no output')}</pre>`);
    }));
  }
  if (state.view === 'policy') {
    const b = document.getElementById('recheck');
    if (b) b.addEventListener('click', async () => {
      b.disabled = true;
      const r = await api('/api/policy/recheck', { method: 'POST' });
      b.disabled = false;
      if (r.ok) { state.ov.policy = r.data; renderView(); }
    });
  }
  if (state.view === 'harness') {
    const b = document.getElementById('harness-recheck');
    if (b) b.addEventListener('click', async () => {
      b.disabled = true;
      const r = await api('/api/harness');
      if (r.ok) { state.ov.harness = r.data; state.err = ''; }
      else state.err = (r.data && r.data.error) || 'could not check the harness';
      renderView();
    });
  }
  if (state.view === 'audit') {
    const f = document.getElementById('filter');
    if (f) f.addEventListener('input', () => {
      state.filter = f.value;
      const pos = f.selectionStart;
      renderView();
      const g = document.getElementById('filter');
      if (g) { g.focus(); g.setSelectionRange(pos, pos); }
    });
  }
}

/* ---------- boot ---------- */

(async function boot() {
  const hash = (location.hash || '').replace(/^#\/?/, '');
  if (hash && Object.prototype.hasOwnProperty.call(views, hash)) state.view = hash;
  const r = await fetch('/api/session', { credentials: 'same-origin' });
  const s = await r.json().catch(() => ({}));
  if (!s.signed_in) { signIn(); return; }
  state.session = s;
  await enter();
})();

window.addEventListener('hashchange', () => {
  const v = (location.hash || '').replace(/^#\/?/, '');
  if (v && Object.prototype.hasOwnProperty.call(views, v) && v !== state.view) go(v);
});
