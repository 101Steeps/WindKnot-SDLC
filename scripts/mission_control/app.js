'use strict';
// Mission Control client. Every value shown comes from the engine's recorded state.
// Untrusted text (URLs, findings, patches) is only ever inserted with textContent.

const view = document.getElementById('view');

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function get(path) {
  const response = await fetch('/api/' + path, { credentials: 'same-origin' });
  if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error || response.status);
  return response.json();
}

const fmt = {
  n: (value) => (value === null || value === undefined ? '—' : Number(value).toLocaleString()),
  short: (value, size = 12) => (value ? String(value).slice(0, size) : '—'),
  ms: (value) => (value === null || value === undefined ? '—' : value >= 1000 ? (value / 1000).toFixed(1) + ' s' : value + ' ms'),
  ago(epoch) {
    if (!epoch) return '—';
    const seconds = Math.max(0, Date.now() / 1000 - epoch);
    if (seconds < 90) return 'just now';
    if (seconds < 5400) return Math.round(seconds / 60) + ' min ago';
    if (seconds < 129600) return Math.round(seconds / 3600) + ' h ago';
    return Math.round(seconds / 86400) + ' days ago';
  },
  time: (iso) => (iso ? new Date(iso).toLocaleString() : '—'),
};

function issueLabel(url) {
  const match = /github\.com\/([^/]+\/[^/]+)\/issues\/(\d+)/i.exec(url || '');
  return match ? `${match[1]} #${match[2]}` : url || 'local requirement';
}

const STATUS = {
  READY_FOR_INTEGRATION: ['ok', 'Ready'], SCOPED_VERIFIED: ['ok', 'Verified'],
  AWAITING_CLOUD_REVIEW: ['warn', 'Awaiting cloud review'], HANDOFF_PREPARED: ['info', 'Handoff prepared'],
  BLOCKED: ['bad', 'Blocked'], running: ['info', 'Running'], pending: ['plain', 'Pending'],
  approved: ['info', 'Approved'], commit_prepared: ['info', 'Committing'],
};

function statusBadge(mission) {
  if (mission.resolution === 'accepted') return h('span', { class: 'badge ok' }, 'Accepted');
  if (mission.resolution === 'abandoned') return h('span', { class: 'badge plain' }, 'Abandoned');
  const [tone, label] = STATUS[mission.status] || ['plain', mission.status];
  return h('span', { class: 'badge ' + tone }, label);
}

function stageLabel(stage) {
  return stage ? stage.replaceAll('_', ' ') : '—';
}

function link(url, text) {
  return /^https:\/\//.test(url || '') ? h('a', { href: url, target: '_blank', rel: 'noreferrer' }, text) : text;
}

// ---- pages -------------------------------------------------------------------------

async function overview() {
  const [runtime, models, missions, decisions] = await Promise.all(
    ['runtime', 'models', 'missions', 'decisions'].map(get));
  const list = missions.missions;
  const active = list.filter((m) => ['running', 'approved', 'pending', 'commit_prepared'].includes(m.status));
  const tokens = list.reduce((sum, m) => sum + m.tokens.prompt + m.tokens.output, 0);
  const loaded = new Set(models.loaded.map((m) => m.model));
  return [
    h('h1', {}, 'Overview'),
    h('p', { class: 'sub' }, 'What WindKnot is running, with which models, and what needs you.'),
    h('div', { class: 'stat-row' },
      stat(decisions.decisions.length, 'decisions waiting for you', '#/approvals'),
      stat(active.length, 'missions in progress'),
      stat(list.length, 'missions recorded', '#/missions'),
      stat(tokens.toLocaleString(), 'local model tokens used')),
    h('div', { class: 'grid' },
      h('section', { class: 'card' }, h('h2', {}, 'Models'),
        h('table', {},
          h('tr', {}, h('th', {}, 'Role'), h('th', {}, 'Model'), h('th', {}, 'State')),
          models.roles.map((role) => h('tr', {},
            h('td', {}, role.role),
            h('td', {}, h('span', { class: 'mono' }, role.model || '—')),
            h('td', {}, roleState(role, loaded))))),
        h('p', { class: 'muted' }, models.ollama.reachable
          ? `Ollama ${models.ollama.version} · ${models.loaded.length ? models.loaded.length + ' loaded in memory' : 'nothing loaded'}`
          : 'Ollama is not reachable on this machine.')),
      h('section', { class: 'card' }, h('h2', {}, 'Runtime'),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Stable release'), h('dd', {}, h('span', { class: 'mono' },
            runtime.stable && runtime.stable.selected ? fmt.short(runtime.stable.selected) : 'none promoted')),
          h('dt', {}, 'Candidates'), h('dd', {}, (runtime.releases.candidate || []).map((c) => h('span', { class: 'mono' }, fmt.short(c) + ' '))),
          h('dt', {}, 'Engine source'), h('dd', {}, h('span', { class: 'mono' }, runtime.install.source_name || '—')),
          h('dt', {}, 'Consumer capability'), h('dd', {}, runtime.policy && runtime.policy.consumer_approved ? 'approved' : 'none'),
          h('dt', {}, 'Standing policy'), h('dd', {}, runtime.policy && runtime.policy.standing_policy ? 'active' : 'none'),
          h('dt', {}, 'Required checks'), h('dd', {}, runtime.policy ? runtime.policy.required_checks.join(', ') : '—'),
          h('dt', {}, 'Cloud escalation'), h('dd', {}, runtime.cloud_escalation)),
        runtime.blockers.length ? h('h3', {}, 'Blockers') : null,
        runtime.blockers.map((b) => h('div', { class: 'notice warn' }, h('b', {}, b.explanation || b.code), h('span', { class: 'code' }, b.code)))),
      h('section', { class: 'card span' }, h('h2', {}, 'Recent missions'), missionTable(list.slice(0, 6)))),
  ];
}

function roleState(role, loaded) {
  if (role.cloud) return h('span', { class: 'badge info' }, 'cloud');
  if (role.enabled === false) return h('span', { class: 'badge plain' }, 'not enabled');
  if (role.model && loaded.has(role.model)) return h('span', { class: 'badge ok' }, 'loaded');
  if (role.installed === true) return h('span', { class: 'badge plain' }, 'installed');
  if (role.installed === false) return h('span', { class: 'badge bad' }, 'missing');
  return h('span', { class: 'badge plain' }, 'not configured');
}

function stat(value, label, href) {
  const body = [h('div', { class: 'n' }, value), h('div', { class: 'l' }, label)];
  return href ? h('a', { class: 'stat', href }, body) : h('div', { class: 'stat' }, body);
}

function missionTable(list) {
  if (!list.length) return h('p', { class: 'empty' }, 'No missions recorded in this installation yet.');
  return h('table', {},
    h('tr', {}, h('th', {}, 'Issue'), h('th', {}, 'Scope'), h('th', {}, 'Status'), h('th', {}, 'Stage'),
      h('th', {}, 'Models'), h('th', { class: 'num' }, 'Tokens'), h('th', {}, 'Updated')),
    list.map((m) => h('tr', { class: 'click', onclick: () => { location.hash = '#/missions/' + m.id; } },
      h('td', {}, issueLabel(m.url)),
      h('td', {}, h('span', { class: 'mono' }, m.scope.source || '—')),
      h('td', {}, statusBadge(m)),
      h('td', {}, stageLabel(m.stage)),
      h('td', {}, h('span', { class: 'mono' }, m.models.join(', ') || '—')),
      h('td', { class: 'num' }, fmt.n(m.tokens.prompt + m.tokens.output)),
      h('td', { class: 'muted' }, fmt.ago(m.updated)))));
}

async function missionsPage() {
  const { missions } = await get('missions');
  return [h('h1', {}, 'Missions'),
    h('p', { class: 'sub' }, 'Every issue WindKnot has worked on in this installation, newest first.'),
    h('section', { class: 'card' }, missionTable(missions))];
}

async function missionPage(id) {
  const m = await get('missions/' + encodeURIComponent(id));
  const e = m.enrollment || {};
  const review = e.review || {};
  return [
    h('a', { class: 'back', href: '#/missions' }, '← All missions'),
    h('h1', {}, link(m.url, issueLabel(m.url)), ' ', statusBadge(m)),
    h('p', { class: 'sub' }, `Scope ${m.scope.source || '—'} · stage ${stageLabel(m.stage)}`),
    m.reason ? h('div', { class: 'notice bad' }, h('b', {}, m.explanation || 'Blocked'), h('span', { class: 'code' }, m.reason)) : null,
    m.resolution === 'accepted'
      ? h('div', { class: 'notice ok' }, h('b', {}, 'Accepted by the owner'),
        `Branch ${m.branch || '—'} at ${fmt.short(m.commit)}`) : null,
    h('div', { class: 'grid' },
      h('section', { class: 'card wide' }, h('h2', {}, 'Run timeline'),
        m.runs.length ? h('ol', { class: 'timeline' }, m.runs.map(runItem))
          : h('p', { class: 'empty' }, 'No model runs recorded.')),
      h('section', { class: 'card' }, h('h2', {}, 'Gates and evidence'),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Engineer'), h('dd', {}, h('span', { class: 'mono' }, m.models.join(', ') || '—')),
          h('dt', {}, 'Reviewer'), h('dd', {}, review.kind === 'cloud' ? `cloud (${review.provider})` : review.kind ? 'local' : '—'),
          h('dt', {}, 'Review verdict'), h('dd', {}, m.review_verdict || '—'),
          h('dt', {}, 'Focused checks'), h('dd', {}, m.verification.checks ? m.verification.checks.length + ' recorded' : '—'),
          h('dt', {}, 'Security scan'), h('dd', {}, m.security.scan || '—'),
          h('dt', {}, 'Model calls'), h('dd', {}, `${fmt.n(m.calls.engineering)} engineering · ${fmt.n(m.calls.review)} review · ${fmt.n(m.calls.cloud)} cloud`),
          h('dt', {}, 'Local tokens'), h('dd', {}, `${fmt.n(m.tokens.prompt)} in · ${fmt.n(m.tokens.output)} out`),
          h('dt', {}, 'Approved'), h('dd', {}, e.approved_at ? `${fmt.time(e.approved_at)} (${e.approved_by.replaceAll('_', ' ')})` : '—'),
          h('dt', {}, 'Expected tests'), h('dd', {}, fmt.n(e.expected_tests))),
        m.integration_attempts.length ? [h('h3', {}, 'Trusted integration'),
          m.integration_attempts.map((a) => h('div', { class: 'notice ' + (a.status === 'pass' ? 'ok' : 'warn') },
            h('b', {}, `${a.status} · ${fmt.n(a.tests)} tests`), h('span', { class: 'code' }, fmt.time(a.started))))] : null,
        findingsBlock(m)),
      h('section', { class: 'card span' }, h('h2', {}, 'Candidate change'),
        m.patch ? diff(m.patch) : h('p', { class: 'empty' }, 'No candidate patch recorded.'))),
  ];
}

function runItem(run) {
  const failed = /block|fail/i.test(run.status || '') || run.execution === 'fail';
  return h('li', { class: failed ? 'bad' : run.execution === 'executable_pass' ? 'ok' : '' },
    h('div', { class: 'head' }, h('b', {}, run.run.replaceAll('_', ' ')),
      run.execution && run.execution !== 'pending' ? h('span', { class: 'badge ' + (run.execution === 'executable_pass' ? 'ok' : 'plain') }, run.execution.replaceAll('_', ' ')) : null,
      run.status ? h('span', { class: 'muted' }, run.status.replaceAll('_', ' ')) : null),
    run.calls.length ? h('table', { class: 'calls' }, run.calls.map((c) => h('tr', {},
      h('td', {}, stageLabel(c.stage)), h('td', { class: 'nowrap' }, h('span', { class: 'mono' }, c.model || '—')),
      h('td', { class: 'num nowrap' }, `${fmt.n(c.prompt_tokens)} → ${fmt.n(c.output_tokens)} tok`),
      h('td', { class: 'num nowrap' }, fmt.ms(c.elapsed_ms)),
      h('td', { class: 'muted' }, (c.status || '').replaceAll('_', ' '))))) : h('div', { class: 'muted' }, 'no model calls'));
}

function findingsBlock(m) {
  const findings = m.reviews.flatMap((r) => (r.findings || []).map((f) => ({ ...f, file: r.file })));
  if (!findings.length) return null;
  const decisions = {};
  for (const record of m.executable_review) for (const [fid, decision] of record.decisions || []) decisions[fid] = decision;
  return [h('h3', {}, 'Review findings'), findings.map((f) => {
    const decision = decisions[f.id];
    return h('div', { class: 'notice' }, h('b', {}, f.title || f.id || 'finding'),
      f.detail ? h('div', {}, f.detail) : null,
      decision ? h('span', { class: 'code' }, 'executable check: ' + String(decision).replaceAll('_', ' ')) : null);
  })];
}

function diff(text) {
  return h('pre', { class: 'diff' }, text.split('\n').map((line) => {
    const cls = line.startsWith('+++') || line.startsWith('---') ? 'meta'
      : line.startsWith('+') ? 'add' : line.startsWith('-') ? 'del' : line.startsWith('@@') ? 'hunk' : '';
    return h('span', { class: cls }, line || ' ');
  }));
}

const DECISION_ACTION = {
  resolve: ['Accept', 'Abandon'], integrate: ['Run integration check'], cloud_review: ['Submit review'],
  adjudicate: ['Adjudicate'], hybrid: ['Continue with cloud', 'Leave blocked'], promote: ['Promote', 'Decline'],
};

async function approvalsPage() {
  const { decisions } = await get('decisions');
  return [h('h1', {}, 'Approvals'),
    h('p', { class: 'sub' }, 'Every decision WindKnot is waiting on. Nothing proceeds until you act.'),
    decisions.length ? decisions.map((d) => h('section', { class: 'card decision' },
      h('div', { class: 'body' }, h('h2', {}, d.title),
        h('div', {}, d.detail),
        d.mission ? h('a', { href: '#/missions/' + d.mission }, issueLabel(d.url)) : h('span', { class: 'mono' }, d.commit)),
      h('div', { class: 'actions' }, (DECISION_ACTION[d.kind] || []).map((label, i) =>
        h('button', { class: i === 0 ? 'primary' : '', disabled: true, title: 'Owner actions arrive in the next phase' }, label)))))
      : h('section', { class: 'card' }, h('p', { class: 'empty' }, 'Nothing needs your decision right now.'))];
}

async function activityPage() {
  const { events } = await get('events');
  return [h('h1', {}, 'Activity'), h('p', { class: 'sub' }, 'Runtime lifecycle events, newest first.'),
    h('section', { class: 'card' }, events.length ? h('table', {},
      h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Event'), h('th', {}, 'Detail')),
      events.map((e) => h('tr', {}, h('td', { class: 'muted' }, fmt.time(e.time)), h('td', {}, (e.event || '').replaceAll('_', ' ')),
        h('td', {}, h('span', { class: 'mono' }, e.reason || (e.commit ? fmt.short(e.commit) : '')))))
    ) : h('p', { class: 'empty' }, 'No runtime events recorded.'))];
}

// ---- shell ---------------------------------------------------------------------------

async function render() {
  const route = location.hash.replace(/^#/, '') || '/';
  const [, page, id] = route.split('/');
  for (const a of document.querySelectorAll('[data-nav]')) a.classList.toggle('active', a.dataset.nav === (page || 'home'));
  try {
    const content = page === 'missions' && id ? await missionPage(id)
      : page === 'missions' ? await missionsPage()
        : page === 'approvals' ? await approvalsPage()
          : page === 'activity' ? await activityPage() : await overview();
    view.replaceChildren(...[content].flat(Infinity).filter(Boolean));
  } catch (error) {
    view.replaceChildren(h('div', { class: 'notice bad' }, h('b', {}, 'Could not load this view'), String(error.message || error)));
  }
  refreshCount();
}

async function refreshCount() {
  try {
    const { decisions } = await get('decisions');
    const badge = document.getElementById('approval-count');
    badge.textContent = decisions.length;
    badge.hidden = !decisions.length;
  } catch (_) { /* shown on next render */ }
}

async function start() {
  try {
    const who = await get('whoami');
    const mode = document.getElementById('mode');
    mode.hidden = false;
    mode.textContent = who.read_only
      ? `Read-only view of ${who.home}. Approvals and runs are done from the windknot owner window.`
      : `Owner window for ${who.home}.`;
  } catch (_) { /* locked page is served by the server */ }
  window.addEventListener('hashchange', render);
  await render();
  // The first render is already fresh, so live updates can start a moment later.
  setTimeout(live, 8000);
}

function live() {
  const dot = document.getElementById('live-dot');
  const text = document.getElementById('live-text');
  const source = new EventSource('/api/stream');
  let first = true;
  source.addEventListener('changed', () => { if (!first) render(); first = false; });
  source.onopen = () => { dot.className = 'dot on'; text.textContent = 'live'; };
  source.onerror = () => { dot.className = 'dot off'; text.textContent = 'reconnecting'; };
}

start();
