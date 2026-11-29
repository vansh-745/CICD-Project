import json, logging, os, re, secrets, sqlite3, uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from . import __version__
from .engine import Context, Release, Strict, fingerprint, fresh, utcnow, canonical
from .intel import load
from .mocks import router as mock_router
from .service import config, evaluate
from .store import audit, db, get, record

log = logging.getLogger('releaseguard')
ROLES = ('ci', 'reviewer', 'reader')


@asynccontextmanager
async def lifespan(app):
    if os.getenv('RG_DEMO') == '1' and os.getenv('RG_DEMO_SEED') == '1':
        from .seed import seed_demo
        n = seed_demo()
        log.warning('RG_DEMO=1: synthetic evidence accepted; seeded %s demo assessments', n)
    yield


app = FastAPI(
    title='ReleaseGuard API',
    version=__version__,
    summary='Context-aware security risk assessment and deployment gate for CI/CD pipelines.',
    description=(
        'CI posts normalized scanner evidence (Trivy, Semgrep, Gitleaks) for an exact artifact digest. '
        'The gate scores it with EPSS/KEV threat intelligence and the server-side asset context, returns '
        'ALLOW / REVIEW / BLOCK, and must be asked to **verify** the decision immediately before deployment.\n\n'
        'Authenticate with `Authorization: Bearer <key>`. Roles: `ci`, `reviewer`, `reader`.'),
    openapi_tags=[
        {'name': 'assessments', 'description': 'Submit releases, inspect decisions, approve score-only reviews and verify before deploy.'},
        {'name': 'operations', 'description': 'Alert outbox, tamper-evident audit trail, policy and threat-intelligence state.'},
        {'name': 'system', 'description': 'Liveness and build metadata.'},
    ],
    lifespan=lifespan,
)


@app.middleware('http')
async def request_context(request: Request, call_next):
    rid = request.headers.get('X-Request-ID', '')
    if not re.fullmatch(r'[A-Za-z0-9._-]{8,64}', rid): rid = 'req_' + uuid.uuid4().hex[:20]
    response = await call_next(request)
    response.headers['X-Request-ID'] = rid
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    if request.url.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store'
    elif not request.url.path.startswith(('/docs', '/redoc', '/openapi')):
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
    return response


def auth(authorization: str = Header(default='', description='Bearer API key')):
    token = authorization.removeprefix('Bearer ')
    configured = [os.getenv('RG_' + r.upper() + '_KEY', '') for r in ROLES]
    nonempty = [k for k in configured if k]
    if len(set(nonempty)) != len(nonempty): raise HTTPException(503, 'Role keys must be distinct')
    for role in ROLES:
        key = os.getenv('RG_' + role.upper() + '_KEY', '')
        if key and authorization.startswith('Bearer ') and secrets.compare_digest(token, key): return role
    raise HTTPException(401, 'Valid bearer token required', headers={'WWW-Authenticate': 'Bearer'})


def require(*roles):
    def check(role=Depends(auth)):
        if role not in roles: raise HTTPException(403, 'Role not permitted')
        return role
    return check


class Approval(Strict):
    justification: str = Field(min_length=15, max_length=1000, examples=['AppSec reviewed: exploit path not reachable behind WAF (SEC-2207).'])
    minutes: int = Field(default=15, ge=1, le=60)


class Verify(Strict):
    digest: str = Field(pattern=r'^sha256:[a-f0-9]{64}$')
    service: str
    environment: str
    run_id: str
    commit: str


api = APIRouter()


@api.get('/health', tags=['system'], summary='Liveness probe')
def health():
    intel = load()
    return {'status': 'ok', 'service': 'releaseguard', 'version': __version__, 'demo': os.getenv('RG_DEMO') == '1',
            'intel_mode': intel.get('mode'), 'time': utcnow().isoformat()}


@api.get('/session', tags=['system'], summary='Role bound to the presented API key')
def session(role=Depends(auth)):
    return {'role': role, 'can_submit': role == 'ci', 'can_approve': role == 'reviewer'}


@api.post('/assessments', status_code=201, tags=['assessments'], summary='Assess a release manifest')
def assessment(release: Release, role=Depends(require('ci'))):
    result = evaluate(release)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        record(c, result, role)
    return result


@api.get('/assessments', tags=['assessments'], summary='List recent decisions (newest first)')
def history(role=Depends(auth), limit: int = Query(200, ge=1, le=200), status: Literal['ALLOW', 'REVIEW', 'BLOCK'] | None = None,
            service: str | None = None, environment: str | None = None):
    with db() as c:
        rows = [json.loads(r['payload']) for r in c.execute('SELECT payload FROM decisions ORDER BY rowid DESC LIMIT 1000')]
    rows = [d for d in rows if (not status or d['status'] == status) and (not service or d['release']['service'] == service)
            and (not environment or d['release']['environment'] == environment)]
    return rows[:limit]


@api.get('/assessments/{id}', tags=['assessments'], summary='Inspect a decision and its approval')
def detail(id: str, role=Depends(auth)):
    with db() as c:
        d = get(c, id)
        if not d: raise HTTPException(404, 'Decision not found')
        a = c.execute('SELECT payload FROM approvals WHERE decision_id=?', (id,)).fetchone()
        return {**d, 'approval': json.loads(a['payload']) if a else None}


@api.post('/assessments/{id}/approve', tags=['assessments'], summary='Time-limited exception for a score-only REVIEW')
def approve(id: str, body: Approval, role=Depends(require('reviewer'))):
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); d = get(c, id)
        if not d: raise HTTPException(404, 'Decision not found')
        if not d['overridable'] or utcnow() >= datetime.fromisoformat(d['expires_at']): raise HTTPException(409, 'Not eligible for approval')
        expiry = min(utcnow() + timedelta(minutes=body.minutes), datetime.fromisoformat(d['expires_at']))
        a = {'decision_id': id, 'actor': role, 'justification': body.justification, 'expires_at': expiry.isoformat()}
        try: c.execute('INSERT INTO approvals VALUES(?,?)', (id, canonical(a)))
        except sqlite3.IntegrityError: raise HTTPException(409, 'Approval already exists')
        audit(c, 'APPROVE', role, a)
    return a


@api.post('/assessments/{id}/verify', tags=['assessments'], summary='Authorize deployment of the exact assessed artifact')
def verify(id: str, body: Verify, role=Depends(require('ci'))):
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); d = get(c, id)
        if not d: raise HTTPException(404, 'Decision not found')
        p, contexts = config(); current = contexts.get(body.service, {}).get(body.environment)
        same = all(d['release'].get(k) == v for k, v in body.model_dump().items())
        current_ctx = Context.model_validate(current).model_dump() if current else None
        intel = load()
        unchanged = d['policy_hash'] == fingerprint(p.model_dump()) and d['context_hash'] == fingerprint(current_ctx) and d['intel_hash'] == fingerprint(intel)
        needs_intel = any(f['kind'] == 'vulnerability' for f in d['findings'])
        intel_valid = not needs_intel or (intel.get('fetched_at') and fresh(intel['fetched_at'], utcnow(), p.max_feed_age_hours) and fresh(intel.get('source_as_of') or intel['fetched_at'], utcnow(), p.max_feed_age_hours) and (intel.get('mode') != 'demo' or os.getenv('RG_DEMO') == '1'))
        mode_valid = d['release'].get('evidence_mode', 'live') != 'synthetic' or os.getenv('RG_DEMO') == '1'
        valid = same and unchanged and intel_valid and mode_valid and utcnow() < datetime.fromisoformat(d['expires_at']) and all(utcnow() < datetime.fromisoformat(e['scanned_at']) + timedelta(hours=p.max_scan_age_hours) for e in d['evidence'] if e['status'] == 'success')
        a = c.execute('SELECT payload FROM approvals WHERE decision_id=?', (id,)).fetchone()
        allowed = bool(valid and (d['status'] == 'ALLOW' or (d['overridable'] and a and utcnow() < datetime.fromisoformat(json.loads(a['payload'])['expires_at']))))
        audit(c, 'VERIFY', role, {'id': id, 'allowed': allowed})
    return {'allowed': allowed, 'status': d['status'], 'decision_id': id}


@api.get('/audit', tags=['operations'], summary='Verify the audit hash chain and list recent events')
def events(role=Depends(auth)):
    with db() as c:
        rows = c.execute('SELECT * FROM audit ORDER BY seq').fetchall(); prev = '0' * 64; valid = True; result = []
        for row in rows:
            payload = json.loads(row['payload']); valid &= payload['previous'] == prev and fingerprint(payload) == row['hash']; prev = row['hash']; result.append({'seq': row['seq'], **payload, 'hash': prev})
    return {'valid': bool(valid), 'events': result[-200:][::-1]}


@api.get('/alerts', tags=['operations'], summary='REVIEW/BLOCK notification outbox')
def alerts(role=Depends(auth)):
    with db() as c: return [dict(id=r['id'], delivered=bool(r['delivered']), **json.loads(r['payload'])) for r in c.execute('SELECT * FROM outbox ORDER BY id DESC LIMIT 200')]


@api.get('/intel', tags=['operations'], summary='Threat-intelligence snapshot used for scoring')
def intel_state(role=Depends(auth)):
    intel = load(); kev = set(intel.get('kev', [])); pct = intel.get('epss_percentile', {})
    return {k: intel.get(k) for k in ('mode', 'fetched_at', 'source_as_of', 'kev_published_at', 'kev_catalog_version', 'sources')} | {
        'kev_count': len(kev), 'hash': fingerprint(intel),
        'epss': sorted(({'cve': c, 'epss': v, 'percentile': pct.get(c), 'kev': c in kev} for c, v in intel.get('epss', {}).items()), key=lambda r: -r['epss'])}


@api.get('/policy', tags=['operations'], summary='Active policy, risk weights and asset contexts')
def policy_state(role=Depends(auth)):
    p, contexts = config()
    return {'policy': p.model_dump(), 'policy_hash': fingerprint(p.model_dump()), 'contexts': contexts,
            'formula': 'risk = clamp(30*S + 25*T + 20*E + 25*B - 15*C, 0, 100)'}


app.include_router(api, prefix='/api/v1')
app.include_router(api, prefix='/api', include_in_schema=False)  # unversioned alias kept for older CI scripts
app.include_router(mock_router, prefix='/mock')
app.mount('/', StaticFiles(directory=Path(__file__).parent / 'static', html=True), name='dashboard')
