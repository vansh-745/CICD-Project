'use strict';
// ReleaseGuard dashboard. Dependency-free; every value from the API is rendered with textContent.

const API = '/api/v1/';
const $ = (id) => document.getElementById(id);
const state = { token: '', role: null, selected: null, view: 'overview', health: null };

const REASONS = {
  RISK_ACCEPTABLE: 'Risk below the review threshold for this context.',
  RISK_REVIEW: 'Risk at or above the review threshold. A reviewer may grant a time-limited exception.',
  RISK_BLOCK: 'Risk at or above the block threshold.',
  EVIDENCE_INCOMPLETE: 'Evidence is incomplete, so this cannot be approved. Fix the pipeline and reassess.',
  CONFIRMED_SECRET: 'Gitleaks reported a credential in the workload source.',
  KEV_EXPOSED_PRODUCTION: 'A CISA Known Exploited Vulnerability is reachable in exposed production.',
  ARTIFACT_INTEGRITY_INVALID: 'Artifact integrity check failed.',
  ARTIFACT_DIGEST_MISMATCH: 'Scan evidence was produced for a different artifact digest.',
  SYNTHETIC_EVIDENCE_NOT_PERMITTED: 'Synthetic evidence was submitted to a gate not running in demo mode.',
  CONTEXT_MISSING: 'No asset context is registered for this service and environment.',
  ARTIFACT_INTEGRITY_UNKNOWN: 'Artifact integrity was not verified by the CI runner.',
  THREAT_UNKNOWN: 'No EPSS score for at least one CVE.',
  INTELLIGENCE_STALE_OR_MISSING: 'Threat-intelligence snapshot is stale or missing.',
  DEMO_INTELLIGENCE_NOT_PERMITTED: 'Demo intelligence snapshot used outside demo mode.',
};

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}
const clear = (n) => n.replaceChildren();
const msg = (t, ok) => { const m = $('message'); m.textContent = t || ''; m.className = ok ? 'ok' : ''; };
const pill = (s) => el('span', s, 'pill ' + s);
const pct = (v) => (v === null || v === undefined ? 'n/a' : (v * 100).toFixed(v < 0.01 ? 2 : 1) + '%');

function link(text, href) {
  if (!/^https:\/\//.test(href || '')) return el('span', text);
  const a = el('a', text); a.href = href; a.target = '_blank'; a.rel = 'noopener noreferrer'; return a;
}

function ago(iso) {
  if (!iso) return '';
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 0) return 'in ' + Math.round(-s / 60) + ' min';
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' d ago';
}
const stamp = (iso) => (iso ? new Date(iso).toLocaleString() : '—');

async function api(path, body) {
  const r = await fetch(API + path, {
    method: body ? 'POST' : 'GET',
    headers: { Authorization: 'Bearer ' + state.token, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) {
    let detail = (await r.text()).slice(0, 300);
    try { detail = JSON.parse(detail).detail; detail = typeof detail === 'string' ? detail : JSON.stringify(detail); } catch (_) { /* keep text */ }
    throw Error('Request failed (' + r.status + '): ' + detail);
  }
  return r.json();
}

function kv(target, pairs) {
  clear(target);
  for (const [k, v] of pairs) {
    const row = el('div', undefined, 'kvrow');
    row.append(el('span', k, 'muted'), typeof v === 'object' && v instanceof Node ? v : el('span', v === undefined || v === null ? '—' : String(v)));
    target.append(row);
  }
}

// ---------------------------------------------------------------- overview
async function overview() {
  const all = await api('assessments');
  const metrics = $('metrics'); clear(metrics);
  const counts = [['Assessments', all.length, ''], ['Allowed', all.filter((x) => x.status === 'ALLOW').length, 'ALLOW'],
    ['Needs review', all.filter((x) => x.status === 'REVIEW').length, 'REVIEW'], ['Blocked', all.filter((x) => x.status === 'BLOCK').length, 'BLOCK']];
  for (const [name, value, cls] of counts) {
    const m = el('div', undefined, 'metric ' + cls); m.append(el('span', name), el('strong', value)); metrics.append(m);
  }
  const fs = $('fstatus').value, fe = $('fenv').value;
  const ds = all.filter((d) => (!fs || d.status === fs) && (!fe || d.release.environment === fe));
  const rows = $('rows'); clear(rows);
  for (const d of ds) {
    const tr = el('tr'); tr.tabIndex = 0; if (d.id === state.selected) tr.className = 'selected';
    const service = el('td'); service.append(el('strong', d.release.service), el('small', 'run ' + d.release.run_id + ' · ' + d.release.commit.slice(0, 7)));
    const risk = el('td', undefined, 'riskcell'); risk.append(el('span', d.risk.toFixed(1)));
    const bar = el('div', undefined, 'minibar ' + d.status); const fill = el('i'); fill.style.width = Math.min(100, d.risk) + '%'; bar.append(fill); risk.append(bar);
    const status = el('td'); status.append(pill(d.status));
    tr.append(service, el('td', d.release.environment), risk, status, el('td', ago(d.created_at), 'muted'));
    tr.onclick = () => inspect(d.id).then(() => markSelected(tr)).catch((e) => msg(e.message));
    tr.onkeydown = (e) => { if (e.key === 'Enter') tr.click(); };
    rows.append(tr);
  }
  if (!all.length) { msg('No assessments yet. Submit a scanner manifest or start the gate with RG_DEMO_SEED=1.'); return; }
  if (ds.length) await inspect(ds.some((d) => d.id === state.selected) ? state.selected : ds[0].id);
}

function markSelected(tr) {
  document.querySelectorAll('#rows tr').forEach((r) => r.classList.toggle('selected', r === tr));
}

function findingCard(f) {
  const n = el('div', undefined, 'finding');
  const head = el('div', undefined, 'spread');
  const title = el('strong'); title.append(link(f.id, f.reference));
  const badges = el('span', undefined, 'badges');
  badges.append(el('span', f.source, 'tag'));
  if (f.kind === 'vulnerability') {
    badges.append(el('span', 'CVSS ' + f.severity.toFixed(1), 'tag'), el('span', 'EPSS ' + pct(f.epss), 'tag' + (f.epss === null ? ' warn' : '')));
    if (f.kev) badges.append(el('span', 'KEV', 'tag danger'));
  } else badges.append(el('span', f.kind, 'tag' + (f.kind === 'secret' ? ' danger' : '')));
  head.append(title, el('span', 'risk ' + f.risk.toFixed(1), 'muted'));
  n.append(head, badges);
  if (f.title) n.append(el('p', f.title));
  n.append(el('p', f.location, 'muted mono'), el('p', '→ ' + f.fix, 'fix'));
  return n;
}

async function inspect(id) {
  state.selected = id;
  const d = await api('assessments/' + id);
  const a = $('detail'); clear(a);
  const rel = d.release, labels = rel.labels || {};
  a.append(el('p', 'DECISION INSPECTOR', 'eyebrow'), el('h2', rel.service + ' → ' + rel.environment));
  const top = el('div', undefined, 'spread'); const left = el('div');
  left.append(pill(d.status), el('div', d.risk.toFixed(1), 'risk'), el('small', 'risk score / 100 · ' + stamp(d.created_at)));
  top.append(left); a.append(top);

  const meta = el('div', undefined, 'kv');
  kv(meta, [['Repository', labels.repository], ['Image / artifact', labels.image || labels.artifact], ['Commit', rel.commit.slice(0, 12)],
    ['Run', rel.run_id + (labels.actor ? ' · ' + labels.actor : '')], ['Owner', d.context.owner],
    ['Policy', d.policy_version + ' · intel ' + d.intel_mode + ' · evidence ' + (rel.evidence_mode || 'live')], ['Decision expires', stamp(d.expires_at)]]);
  a.append(meta);

  a.append(el('h3', 'Why'));
  for (const x of [...d.reasons, ...d.issues]) {
    const item = el('div', undefined, 'item'); item.append(el('strong', x), el('p', REASONS[x.split(':')[0]] || '', 'muted')); a.append(item);
  }

  a.append(el('h3', 'Top risk drivers'));
  if (d.findings.length) {
    for (const [k, v] of Object.entries(d.findings[0].contributions)) {
      const r = el('div', undefined, 'spread'); r.append(el('span', k), el('span', (v >= 0 ? '+' : '') + v.toFixed(1)));
      const bar = el('div', undefined, 'bar' + (v < 0 ? ' neg' : '')), i = el('i'); i.style.width = Math.min(100, (Math.abs(v) / 30) * 100) + '%'; bar.append(i);
      a.append(r, bar);
    }
  } else a.append(el('p', 'No normalized findings.', 'muted'));

  a.append(el('h3', 'Findings (' + d.findings.length + ')'));
  for (const f of d.findings) a.append(findingCard(f));

  a.append(el('h3', 'Artifact & evidence'), el('p', rel.digest, 'item mono'));
  for (const e of d.evidence) {
    const row = el('div', undefined, 'spread evidence');
    row.append(el('span', e.tool + ' · ' + e.status), el('span', ago(e.scanned_at) + ' · sha256:' + e.report_hash.slice(0, 12), 'muted mono'));
    a.append(row);
  }

  if (d.approval) {
    const item = el('div', undefined, 'item approved');
    item.append(el('strong', 'Exception approved by ' + d.approval.actor + ' until ' + stamp(d.approval.expires_at)), el('p', d.approval.justification, 'muted'));
    a.append(item);
  } else if (d.overridable) {
    if (state.role === 'reviewer') {
      const form = el('form', undefined, 'approve'), input = el('input');
      input.placeholder = 'Justification (15+ characters, e.g. ticket reference)'; input.minLength = 15; input.required = true;
      input.setAttribute('aria-label', 'Approval justification');
      form.append(input, el('button', 'Approve for 15 min'));
      form.onsubmit = async (e) => {
        e.preventDefault();
        try { await api('assessments/' + id + '/approve', { justification: input.value, minutes: 15 }); msg('Approval recorded. CI must still verify before deployment.', true); await inspect(id); } catch (err) { msg(err.message); }
      };
      a.append(el('h3', 'Reviewer exception'), form);
    } else a.append(el('p', 'Score-only review: a reviewer key can grant a 15-minute exception.', 'item muted'));
  }
}

// ---------------------------------------------------------------- other views
async function alerts() {
  const target = $('alertlist'); clear(target);
  const list = await api('alerts');
  if (!list.length) target.append(el('p', 'No alerts. ALLOW decisions do not notify.', 'muted'));
  for (const x of list) {
    const n = el('div', undefined, 'item alert');
    const head = el('div', undefined, 'spread'); const h = el('div'); h.append(pill(x.status), el('strong', ' ' + x.service + ' → ' + x.environment));
    head.append(h, el('span', x.delivered ? '✓ Delivered to Slack' : '● Pending delivery', x.delivered ? 'okText' : 'warnText'));
    n.append(head, el('p', x.reasons.join(', ') + ' · risk ' + Number(x.risk).toFixed(1)), el('small', 'Owner: ' + x.owner + ' · ' + ago(x.created_at) + ' · decision ' + x.decision_id.slice(0, 8)));
    target.append(n);
  }
}

async function audit() {
  const d = await api('audit');
  const st = $('auditstate'); st.textContent = d.valid ? '✓ Hash chain verified: ' + d.events.length + ' recent events, each linked to its predecessor by SHA-256' : '✗ WARNING: hash chain invalid';
  st.className = d.valid ? 'okText' : 'warnText';
  const list = $('auditlist'); clear(list);
  for (const x of d.events) {
    const n = el('div', undefined, 'item');
    const head = el('div', undefined, 'spread'); head.append(el('strong', '#' + x.seq + ' ' + x.event + ' · ' + x.actor), el('span', stamp(x.at), 'muted'));
    n.append(head, el('p', 'hash ' + x.hash.slice(0, 24) + '… ← ' + x.previous.slice(0, 12) + '…', 'muted mono'), el('p', JSON.stringify(x.data), 'mono small'));
    list.append(n);
  }
}

async function intel() {
  const d = await api('intel');
  const sources = el('div'); for (const s of d.sources || []) sources.append(el('div', s, 'mono small'));
  kv($('intelmeta'), [['Mode', d.mode === 'demo' ? 'demo (local provider mocks)' : d.mode], ['Fetched', stamp(d.fetched_at) + ' (' + ago(d.fetched_at) + ')'],
    ['EPSS as of', stamp(d.source_as_of)], ['KEV catalog', (d.kev_catalog_version || '—') + ' · ' + d.kev_count + ' entries'],
    ['KEV published', stamp(d.kev_published_at)], ['Snapshot hash', (d.hash || '').slice(0, 16)], ['Sources', sources]]);
  const rows = $('intelrows'); clear(rows);
  for (const r of d.epss) {
    const tr = el('tr'); const id = el('td'); id.append(link(r.cve, 'https://nvd.nist.gov/vuln/detail/' + r.cve));
    const kev = el('td'); if (r.kev) kev.append(el('span', 'KEV', 'tag danger')); else kev.append(el('span', '—', 'muted'));
    tr.append(id, el('td', pct(r.epss)), el('td', r.percentile === null || r.percentile === undefined ? 'n/a' : (r.percentile * 100).toFixed(1)), kev);
    rows.append(tr);
  }
}

async function policy() {
  const d = await api('policy'); const p = d.policy;
  kv($('policymeta'), [['Version', p.version + ' · ' + d.policy_hash.slice(0, 12)], ['Formula', d.formula], ['REVIEW at', 'risk ≥ ' + p.review], ['BLOCK at', 'risk ≥ ' + p.block],
    ['Hard blocks', 'secret · integrity invalid · digest mismatch · KEV in exposed production'], ['Required scanners', p.required_tools.join(', ')],
    ['Max scan age', p.max_scan_age_hours + ' h'], ['Max intel age', p.max_feed_age_hours + ' h'], ['Decision TTL', p.decision_ttl_minutes + ' min']]);
  const rows = $('contextrows'); clear(rows);
  for (const [svc, envs] of Object.entries(d.contexts)) {
    for (const [env, c] of Object.entries(envs)) {
      const tr = el('tr'); tr.append(el('td', svc), el('td', env), el('td', c.exposure), el('td', c.impact), el('td', c.control), el('td', c.owner)); rows.append(tr);
    }
  }
}

async function alertBadge() {
  try {
    const pending = (await api('alerts')).filter((a) => !a.delivered).length;
    const b = $('alertcount'); b.textContent = pending; b.hidden = !pending;
  } catch (_) { /* ignore */ }
}

const VIEWS = { overview, alerts, audit, intel, policy, submit: async () => {} };
const TITLES = { overview: 'Release overview', alerts: 'Security alerts', audit: 'Audit trail', intel: 'Threat intelligence', policy: 'Policy & context', submit: 'Assess release' };
const SUBTITLES = {
  overview: 'Evidence-driven deployment decisions across your delivery pipeline.',
  alerts: 'REVIEW and BLOCK decisions routed to service owners.',
  audit: 'Every assessment, approval and verification, hash-chained.',
  intel: 'Exploit likelihood (EPSS) and known exploitation (KEV) used for scoring.',
  policy: 'Thresholds, hard blocks and the server-side asset context registry.',
  submit: 'Run a manifest through the gate exactly as CI does.',
};

async function load() {
  msg('');
  if (!state.token) { msg('Enter a CI, reader or reviewer token to connect.'); return; }
  try { await VIEWS[state.view](); alertBadge(); } catch (e) { msg(e.message); }
}

async function health() {
  try {
    const r = await fetch(API + 'health'); const h = await r.json(); state.health = h;
    $('gatestatus').textContent = 'Gate online' + (h.demo ? ' · demo' : '');
    $('gateversion').textContent = 'ReleaseGuard API v' + h.version + ' · intel ' + h.intel_mode;
    $('statusdot').className = 'dot ' + (h.demo ? 'demo' : 'live');
    $('demobanner').hidden = !h.demo; $('demokeys').hidden = !h.demo;
  } catch (_) {
    $('gatestatus').textContent = 'Gate unreachable'; $('statusdot').className = 'dot down';
  }
}

async function connect(token) {
  state.token = token; state.selected = null;
  ['rows', 'metrics', 'alertlist', 'auditlist', 'intelrows', 'contextrows'].forEach((id) => clear($(id)));
  try {
    const s = await api('session'); state.role = s.role;
    const w = $('whoami'); w.textContent = 'Signed in as ' + s.role + (s.can_approve ? ' · can approve reviews' : s.can_submit ? ' · can submit manifests' : ' · read-only'); w.hidden = false;
  } catch (e) { state.token = ''; state.role = null; $('whoami').hidden = true; msg(e.message); return; }
  load();
}

document.querySelectorAll('nav button').forEach((b) => {
  b.onclick = () => {
    state.view = b.dataset.view;
    document.querySelectorAll('nav button').forEach((n) => n.classList.toggle('active', n === b));
    document.querySelectorAll('main > section').forEach((s) => { s.hidden = s.id !== state.view; });
    $('heading').textContent = TITLES[state.view]; $('subtitle').textContent = SUBTITLES[state.view];
    load();
  };
});
$('login').onsubmit = (e) => { e.preventDefault(); const t = $('token').value; $('token').value = ''; connect(t); };
document.querySelectorAll('#demokeys button').forEach((b) => { b.onclick = () => connect(b.dataset.key); });
$('refresh').onclick = load;
$('fstatus').onchange = load;
$('fenv').onchange = load;
$('submitform').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const file = $('manifest').files[0];
    const text = file ? await file.text() : $('manifesttext').value;
    if (!text.trim()) throw Error('Choose a manifest file or paste JSON.');
    const d = await api('assessments', JSON.parse(text));
    $('result').textContent = JSON.stringify(d, null, 2);
    msg('Assessment stored: ' + d.status + ' (risk ' + d.risk.toFixed(1) + ')', true);
  } catch (err) { msg(err.message); }
};

health();
setInterval(health, 30000);
msg('Enter a CI, reader or reviewer token to connect.');
