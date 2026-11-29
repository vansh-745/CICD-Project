from datetime import timedelta
import json, os, shutil
import pytest
from fastapi.testclient import TestClient
from releaseguard.api import app
from releaseguard.engine import Release, utcnow
from releaseguard.service import evaluate
from scripts.demo import manifest, seed

API = '/api/v1'
KEV_CVE = 'CVE-2023-44487'      # HTTP/2 Rapid Reset, listed in the (mock) CISA KEV catalog
UNKNOWN_CVE = 'CVE-2024-0000'    # never assigned; absent from the EPSS snapshot


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv('RG_DB', str(tmp_path / 'db.sqlite')); monkeypatch.setenv('RG_INTEL', str(tmp_path / 'intel.json')); monkeypatch.setenv('RG_DEMO', '1')
    monkeypatch.setenv('RG_CI_KEY', 'ci-test'); monkeypatch.setenv('RG_REVIEWER_KEY', 'review-test'); monkeypatch.setenv('RG_READER_KEY', 'read-test')
    monkeypatch.delenv('RG_DEMO_SEED', raising=False)
    seed(tmp_path / 'intel.json'); return TestClient(app)


def headers(role='ci'): return {'Authorization': 'Bearer ' + role + '-test'}


def submit(c, m):
    r = c.post(API + '/assessments', json=m, headers=headers()); assert r.status_code == 201, r.text; return r.json()


def verify(c, d, m): return c.post(API + '/assessments/' + d['id'] + '/verify', json={k: m[k] for k in ('digest', 'service', 'environment', 'run_id', 'commit')}, headers=headers()).json()['allowed']


def clear_vulns(m):
    for r in next(s for s in m['scans'] if s['tool'] == 'trivy')['report']['Results']: r.pop('Vulnerabilities', None)
    return m


@pytest.mark.parametrize('environment,expected,risk', [('development', 'ALLOW', 38.8775), ('production', 'REVIEW', 74.3775)])
def test_same_cve_context(client, environment, expected, risk):
    d = submit(client, manifest(environment)); assert (d['status'], d['risk']) == (expected, risk)


@pytest.mark.parametrize('kwargs,reason', [({'secret': True}, 'CONFIRMED_SECRET'), ({'integrity': 'invalid'}, 'ARTIFACT_INTEGRITY_INVALID'), ({'environment': 'production', 'cve': KEV_CVE}, 'KEV_EXPOSED_PRODUCTION')])
def test_hard_blocks(client, kwargs, reason):
    m = manifest(**kwargs); d = submit(client, m); assert d['status'] == 'BLOCK' and reason in d['reasons']; assert not verify(client, d, m)
    assert client.post(API + '/assessments/' + d['id'] + '/approve', headers=headers('review'), json={'justification': 'Not allowed to override'}).status_code == 409


@pytest.mark.parametrize('mode', ['missing', 'stale', 'malformed', 'unknown_integrity', 'unknown_threat', 'unknown_context'])
def test_incomplete(client, mode):
    m = manifest()
    if mode == 'missing': m['scans'].pop()
    if mode == 'stale': m['scans'][0]['scanned_at'] = (utcnow() - timedelta(days=3)).isoformat()
    if mode == 'malformed': m['scans'][0]['report'] = {}
    if mode == 'unknown_integrity': m['integrity'] = 'unknown'
    if mode == 'unknown_threat': m = manifest(cve=UNKNOWN_CVE)
    if mode == 'unknown_context': m['service'] = 'not-registered'
    d = submit(client, m); assert d['status'] != 'ALLOW' and not d['overridable'] and not verify(client, d, m)


def test_mismatch(client):
    m = manifest(); m['scans'][0]['digest'] = 'sha256:' + 'b' * 64; d = submit(client, m); assert 'ARTIFACT_DIGEST_MISMATCH' in d['reasons']


def test_allow_verify_binding(client):
    m = manifest(); d = submit(client, m); assert verify(client, d, m); m['run_id'] = 'different'; assert not verify(client, d, m)


def test_approval(client):
    m = manifest('production'); d = submit(client, m); assert not verify(client, d, m); path = API + '/assessments/' + d['id'] + '/approve'; body = {'justification': 'Security team reviewed mitigation.'}
    assert client.post(path, headers=headers(), json=body).status_code == 403; assert client.post(path, headers=headers('review'), json=body).status_code == 200
    assert verify(client, d, m); assert client.post(path, headers=headers('review'), json=body).status_code == 409


def test_audit_alerts_redaction(client):
    d = submit(client, manifest(secret=True)); text = json.dumps(d)
    assert '"Secret"' not in text and 'REDACTED' not in text and 'Fingerprint' not in text
    a = client.get(API + '/audit', headers=headers()).json(); assert a['valid'] and a['events']; assert len(client.get(API + '/alerts', headers=headers()).json()) == 1


def test_auth(client):
    assert client.get(API + '/assessments').status_code == 401; assert client.post(API + '/assessments', headers=headers('read'), json=manifest()).status_code == 403


def test_demo_disabled(client, monkeypatch):
    monkeypatch.setenv('RG_DEMO', '0'); d = submit(client, manifest()); assert d['status'] == 'BLOCK' and 'SYNTHETIC_EVIDENCE_NOT_PERMITTED' in d['reasons']


def test_dedup(client):
    m = manifest(); m['scans'].append(m['scans'][0]); d = submit(client, m); assert len(d['findings']) == 1


def test_repeatability(client):
    m = Release.model_validate(manifest()); a = evaluate(m); b = evaluate(m)
    assert all(a[k] == b[k] for k in ['status', 'risk', 'reasons', 'findings', 'policy_hash', 'context_hash', 'intel_hash'])


def test_changed_feed_invalidates(client):
    m = manifest(); d = submit(client, m); seed(os.environ['RG_INTEL']); assert not verify(client, d, m)


def test_ui(client):
    r = client.get('/'); assert r.status_code == 200 and 'ReleaseGuard' in r.text and 'frame-ancestors' in r.headers['content-security-policy']
    assert client.get('/app.js').status_code == 200


def test_demo_clean_evidence_never_allowed_when_disabled(client, monkeypatch):
    m = clear_vulns(manifest())
    d = submit(client, m); assert d['status'] == 'ALLOW'; monkeypatch.setenv('RG_DEMO', '0'); assert not verify(client, d, m)
    d = submit(client, m); assert d['status'] == 'BLOCK' and 'SYNTHETIC_EVIDENCE_NOT_PERMITTED' in d['reasons']


def test_duplicate_role_keys_fail_closed(client, monkeypatch):
    monkeypatch.setenv('RG_REVIEWER_KEY', 'ci-test'); assert client.get(API + '/assessments', headers=headers()).status_code == 503


@pytest.mark.parametrize('tool,report', [('trivy', {'Results': []}), ('trivy', {'Results': [{'Target': 'image', 'Vulnerabilities': {}}]}), ('trivy', {'Results': [{'Vulnerabilities': []}]}), ('semgrep', {'results': [], 'errors': ['scan failed']})])
def test_invalid_report_cannot_pass(client, tool, report):
    m = manifest(); next(s for s in m['scans'] if s['tool'] == tool)['report'] = report
    d = submit(client, m); assert d['status'] != 'ALLOW' and not d['overridable']


def live_clean():
    m = clear_vulns(manifest()); m['evidence_mode'] = 'live'; return m


def test_live_clean(client, monkeypatch):
    monkeypatch.setenv('RG_DEMO', '0'); m = live_clean(); d = submit(client, m); assert d['status'] == 'ALLOW' and verify(client, d, m)


@pytest.mark.parametrize('tool', ['trivy', 'semgrep'])
def test_live_requires_coverage(client, tool):
    m = live_clean(); report = next(s for s in m['scans'] if s['tool'] == tool)['report']
    report['Results'][0].pop('Class') if tool == 'trivy' else report.pop('paths')
    d = submit(client, m); assert d['status'] != 'ALLOW' and not d['overridable']


def test_expired_approval(client):
    from releaseguard.store import db
    m = manifest('production'); d = submit(client, m); path = API + '/assessments/' + d['id'] + '/approve'
    assert client.post(path, headers=headers('review'), json={'justification': 'Reviewed synthetic evaluation case'}).status_code == 200
    with db() as c:
        a = json.loads(c.execute('SELECT payload FROM approvals WHERE decision_id=?', (d['id'],)).fetchone()[0]); a['expires_at'] = (utcnow() - timedelta(seconds=1)).isoformat()
        c.execute('UPDATE approvals SET payload=? WHERE decision_id=?', (json.dumps(a), d['id']))
    assert not verify(client, d, m)


def test_policy_change_invalidates(client, monkeypatch, tmp_path):
    config = tmp_path / 'config'; shutil.copytree('config', config); monkeypatch.setenv('RG_CONFIG', str(config)); m = manifest(); d = submit(client, m)
    path = config / 'policy.json'; p = json.loads(path.read_text()); p['version'] = '2.0'; path.write_text(json.dumps(p)); assert not verify(client, d, m)


def test_context_change_invalidates(client, monkeypatch, tmp_path):
    config = tmp_path / 'config'; shutil.copytree('config', config); monkeypatch.setenv('RG_CONFIG', str(config)); m = manifest(); d = submit(client, m)
    path = config / 'contexts.json'; p = json.loads(path.read_text()); p['checkout']['development']['exposure'] = .9; path.write_text(json.dumps(p)); assert not verify(client, d, m)


def test_expired_decision(client, monkeypatch):
    import releaseguard.api as api
    m = manifest(); d = submit(client, m); monkeypatch.setattr(api, 'utcnow', lambda: utcnow() + timedelta(hours=2)); assert not verify(client, d, m)


def test_all_scope_fields_checked(client):
    m = manifest(); d = submit(client, m)
    for key, val in {'digest': 'sha256:' + 'b' * 64, 'service': 'internal-api', 'environment': 'production', 'run_id': 'different', 'commit': 'different'}.items():
        assert not verify(client, d, {**m, key: val})


def test_cli_remote_insecure_http_denied(monkeypatch):
    from releaseguard.cli import request
    monkeypatch.setenv('RG_URL', 'http://example.org'); monkeypatch.setenv('RG_CI_KEY', 'example')
    with pytest.raises(ValueError, match='HTTPS'): request('/api/v1/assessments', {})


# --- v2: realistic demo data, provider mocks, production-style API ------------------------

def test_realistic_report_shapes():
    m = manifest(extra_cves=('CVE-2022-40897',), code=('formatted-sql-query',), secret=True)
    trivy, semgrep, gitleaks = (s['report'] for s in m['scans'])
    assert trivy['SchemaVersion'] == 2 and trivy['ArtifactType'] == 'container_image'
    assert [r['Class'] for r in trivy['Results']] == ['os-pkgs', 'lang-pkgs']
    v = trivy['Results'][0]['Vulnerabilities'][0]
    assert v['VulnerabilityID'] == 'CVE-2024-6387' and v['CVSS']['nvd']['V3Score'] == 8.1 and v['PrimaryURL'].startswith('https://avd.aquasec.com/nvd/')
    assert semgrep['paths']['scanned'] and semgrep['results'][0]['check_id'].startswith('python.lang.security')
    assert gitleaks[0]['Secret'] == 'REDACTED' and len(m['commit']) == 40 and m['digest'] != 'sha256:' + 'a' * 64


def test_findings_carry_titles_and_references(client):
    d = submit(client, manifest('production', extra_cves=('CVE-2023-5363',)))
    top = d['findings'][0]
    assert top['id'] == 'CVE-2024-6387' and 'regreSSHion' in top['title'] and top['reference'].startswith('https://')
    assert top['fix'].startswith('Upgrade openssh-client') and d['release']['labels']['repository'] == 'acme-retail/checkout-service'


def test_mock_feeds_mirror_official_apis(client):
    r = client.get('/mock/first/data/v1/epss', params={'cve': 'CVE-2024-6387,CVE-2023-44487'}).json()
    assert r['status'] == 'OK' and r['status-code'] == 200 and {x['cve'] for x in r['data']} == {'CVE-2024-6387', 'CVE-2023-44487'}
    assert isinstance(r['data'][0]['epss'], str)  # FIRST returns scores as strings
    kev = client.get('/mock/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json').json()
    assert kev['count'] == len(kev['vulnerabilities']) and KEV_CVE in {v['cveID'] for v in kev['vulnerabilities']}
    assert client.get('/mock/first/data/v1/epss', params={'cve': 'bogus'}).status_code == 400
    assert client.post('/mock/slack/services/T/B/x', content=b'not json').status_code == 400


def test_mocks_disabled_outside_demo(client, monkeypatch):
    monkeypatch.setenv('RG_DEMO', '0'); assert client.get('/mock/first/data/v1/epss').status_code == 404


def test_refresh_against_mock_is_marked_demo(client, monkeypatch, tmp_path):
    import releaseguard.intel as intel
    monkeypatch.setattr(intel, 'fetch', lambda url: client.get(url.replace('http://127.0.0.1:8000', '')).json())
    monkeypatch.setenv('RG_KEV_URL', 'http://127.0.0.1:8000/mock/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json')
    monkeypatch.setenv('RG_EPSS_URL', 'http://127.0.0.1:8000/mock/first/data/v1/epss')
    data = intel.refresh(['CVE-2024-6387', KEV_CVE], tmp_path / 'snap.json')
    assert data['mode'] == 'demo' and data['epss']['CVE-2024-6387'] == pytest.approx(0.2031) and KEV_CVE in data['kev']
    assert json.loads((tmp_path / 'snap.json').read_text())['mode'] == 'demo'


def test_mock_slack_and_notifier(client, monkeypatch):
    import scripts.notify as notify
    submit(client, manifest('production'))
    sent = []
    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): pass
    def fake_urlopen(req, timeout):
        body = json.loads(req.data); sent.append(body)
        assert client.post(req.full_url.replace('http://127.0.0.1:8000', ''), json=body).text == 'ok'; return Resp()
    monkeypatch.setattr(notify.urllib.request, 'urlopen', fake_urlopen)
    monkeypatch.setenv('RG_SLACK_WEBHOOK', 'http://127.0.0.1:8000/mock/slack/services/T0DEMO/B0DEMO/demo')
    assert notify.main() == 0 and len(sent) == 1 and 'REVIEW' in sent[0]['text']
    assert all(a['delivered'] for a in client.get(API + '/alerts', headers=headers()).json())
    assert client.get('/mock/slack/messages').json()[0]['blocks']


def test_notifier_rejects_arbitrary_webhook(monkeypatch):
    import scripts.notify as notify
    monkeypatch.setenv('RG_SLACK_WEBHOOK', 'http://evil.example/hook'); assert notify.main() == 2


def test_v1_api_metadata(client):
    h = client.get(API + '/health'); assert h.json()['status'] == 'ok' and h.json()['demo'] is True and h.headers['x-request-id']
    assert client.get(API + '/health', headers={'X-Request-ID': 'trace-12345678'}).headers['x-request-id'] == 'trace-12345678'
    spec = client.get('/openapi.json').json()
    assert '/api/v1/assessments' in spec['paths'] and '/api/assessments' not in spec['paths'] and not any(p.startswith('/mock') for p in spec['paths'])
    assert client.get('/api/health').status_code == 200  # unversioned alias still served


def test_labels_are_bounded(client):
    m = manifest(); m['labels'] = {'k' * 65: 'v'}
    assert client.post(API + '/assessments', json=m, headers=headers()).status_code == 422


def test_list_filters_and_intel_policy(client):
    submit(client, manifest()); submit(client, manifest('production'))
    assert [d['status'] for d in client.get(API + '/assessments', params={'status': 'REVIEW'}, headers=headers('read')).json()] == ['REVIEW']
    assert len(client.get(API + '/assessments', params={'limit': 1}, headers=headers('read')).json()) == 1
    intel = client.get(API + '/intel', headers=headers('read')).json()
    assert intel['mode'] == 'demo' and intel['kev_count'] >= 1 and intel['epss'][0]['cve'] == KEV_CVE and intel['epss'][0]['kev']
    pol = client.get(API + '/policy', headers=headers('read')).json(); assert pol['policy']['block'] == 75 and 'checkout' in pol['contexts']


def test_demo_seed_history(client, monkeypatch):
    from releaseguard.seed import seed_demo
    assert seed_demo() == 14 and seed_demo() == 0  # idempotent on a non-empty database
    rows = client.get(API + '/assessments', headers=headers('read')).json()
    assert {d['status'] for d in rows} == {'ALLOW', 'REVIEW', 'BLOCK'} and len({d['release']['service'] for d in rows}) == 5
    assert not any('STALE' in i or 'UNKNOWN' in i for d in rows for i in d['issues'])
    approved = [d for d in rows if client.get(API + '/assessments/' + d['id'], headers=headers('read')).json()['approval']]
    assert len(approved) == 2
    assert client.get(API + '/audit', headers=headers('read')).json()['valid']


def test_seed_requires_demo(monkeypatch):
    from releaseguard.seed import seed_demo
    monkeypatch.setenv('RG_DEMO', '0')
    with pytest.raises(RuntimeError): seed_demo()
