"""Demo data that looks and behaves like the real upstream systems.

Everything here is synthetic but uses the *exact response shapes* of the real tools and
feeds, so the same parsing code runs in demo and in live mode:

* Trivy ``--format json`` (SchemaVersion 2) container-image reports
* Semgrep ``--json`` reports
* Gitleaks ``--report-format json`` (redacted) reports
* FIRST EPSS API ``/data/v1/epss`` responses
* CISA KEV ``known_exploited_vulnerabilities.json`` catalog

CVE identifiers, affected packages and CVSS v3.1 vectors refer to real, public
vulnerabilities. EPSS scores/percentiles are frozen illustrative values so the demo is
reproducible; they are NOT current FIRST data. Run ``python -m releaseguard.cli refresh``
against the official feeds for real numbers. Demo artifacts are always labelled
``evidence_mode: synthetic`` / ``mode: demo`` and are refused unless RG_DEMO=1.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta

from .engine import utcnow

ORG = 'acme-retail'
REGISTRY = 'ghcr.io/' + ORG
MOCK_BASE = 'http://127.0.0.1:8000/mock'
SCANNER_VERSIONS = {'trivy': '0.76.2', 'semgrep': '1.177.0', 'gitleaks': '8.24.3'}

# --- Vulnerability catalog -------------------------------------------------------------
# kind: os (Debian package) or python (site-packages). epss/percentile: frozen demo values.
CVES = {
    'CVE-2024-6387': dict(kind='os', pkg='openssh-client', src='openssh', installed='1:9.2p1-2+deb12u2', fixed='1:9.2p1-2+deb12u3',
        cvss=8.1, vector='CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', severity='HIGH', cwe='CWE-364', published='2024-07-01T13:15:01.683Z',
        title='openssh: regreSSHion - race condition in sshd signal handler allows unauthenticated remote code execution',
        epss=0.2031, percentile=0.9561),
    'CVE-2023-44487': dict(kind='os', pkg='libnghttp2-14', src='nghttp2', installed='1.52.0-1', fixed='1.52.0-1+deb12u1',
        cvss=7.5, vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', severity='HIGH', cwe='CWE-400', published='2023-10-10T14:15:10.883Z',
        title='HTTP/2: Multiple HTTP/2 enabled web servers are vulnerable to a DDoS attack (Rapid Reset Attack)',
        epss=0.9446, percentile=0.9998),
    'CVE-2023-4863': dict(kind='os', pkg='libwebp7', src='libwebp', installed='1.2.4-0.2', fixed='1.2.4-0.2+deb12u1',
        cvss=8.8, vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', severity='HIGH', cwe='CWE-787', published='2023-09-12T15:15:24.327Z',
        title='libwebp: Heap buffer overflow in WebP Codec',
        epss=0.4712, percentile=0.9771),
    'CVE-2023-38545': dict(kind='os', pkg='libcurl4', src='curl', installed='7.88.1-10+deb12u3', fixed='7.88.1-10+deb12u4',
        cvss=9.8, vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', severity='CRITICAL', cwe='CWE-787', published='2023-10-18T04:15:11.077Z',
        title='curl: heap based buffer overflow in the SOCKS5 proxy handshake',
        epss=0.2214, percentile=0.9590),
    'CVE-2023-45853': dict(kind='os', pkg='zlib1g', src='zlib', installed='1:1.2.13.dfsg-1', fixed='', status='will_not_fix',
        cvss=9.8, vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', severity='CRITICAL', cwe='CWE-190', published='2023-10-14T02:15:09.323Z',
        title='zlib: integer overflow and resultant heap-based buffer overflow in zipOpenNewFileInZip4_6',
        epss=0.0124, percentile=0.7853),
    'CVE-2023-5363': dict(kind='os', pkg='libssl3', src='openssl', installed='3.0.11-1~deb12u1', fixed='3.0.11-1~deb12u2',
        cvss=7.5, vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', severity='HIGH', cwe='CWE-325', published='2023-10-25T18:17:43.613Z',
        title='openssl: Incorrect cipher key and IV length processing',
        epss=0.0029, percentile=0.6942),
    'CVE-2022-40897': dict(kind='python', pkg='setuptools', installed='65.5.0', fixed='65.5.1',
        cvss=5.9, vector='CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H', severity='MEDIUM', cwe='CWE-1333', published='2022-12-23T00:15:13.987Z',
        title='pypa-setuptools: Regular Expression Denial of Service (ReDoS) in package_index.py',
        epss=0.0039, percentile=0.7210),
    'CVE-2024-6345': dict(kind='python', pkg='setuptools', installed='65.5.0', fixed='70.0.0',
        cvss=8.8, vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', severity='HIGH', cwe='CWE-94', published='2024-07-15T01:15:01.730Z',
        title='pypa/setuptools: Remote code execution via download functions in the package_index module',
        epss=0.0071, percentile=0.7104),
}

# Entries shaped like the CISA KEV catalog. Only a handful of real catalog entries are mirrored.
KEV_ENTRIES = [
    {'cveID': 'CVE-2021-44228', 'vendorProject': 'Apache', 'product': 'Log4j2', 'vulnerabilityName': 'Apache Log4j2 Remote Code Execution Vulnerability',
     'dateAdded': '2021-12-10', 'shortDescription': 'Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other JNDI endpoints, allowing remote code execution.',
     'requiredAction': 'For all affected software assets for which updates exist, the only acceptable remediation actions are: 1) Apply updates; OR 2) remove affected assets from agency networks.',
     'dueDate': '2021-12-24', 'knownRansomwareCampaignUse': 'Known', 'notes': 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228', 'cwes': ['CWE-20', 'CWE-400', 'CWE-502']},
    {'cveID': 'CVE-2023-4863', 'vendorProject': 'Google', 'product': 'Chromium WebP', 'vulnerabilityName': 'Google Chromium WebP Heap-Based Buffer Overflow Vulnerability',
     'dateAdded': '2023-09-13', 'shortDescription': 'Google Chromium WebP contains a heap-based buffer overflow which allows a remote attacker to perform an out-of-bounds memory write via a crafted HTML page.',
     'requiredAction': 'Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.',
     'dueDate': '2023-10-04', 'knownRansomwareCampaignUse': 'Unknown', 'notes': 'https://nvd.nist.gov/vuln/detail/CVE-2023-4863', 'cwes': ['CWE-787']},
    {'cveID': 'CVE-2023-44487', 'vendorProject': 'IETF', 'product': 'HTTP/2', 'vulnerabilityName': 'HTTP/2 Rapid Reset Attack Vulnerability',
     'dateAdded': '2023-10-10', 'shortDescription': 'HTTP/2 contains a rapid reset vulnerability that allows for a distributed denial-of-service attack (DDoS).',
     'requiredAction': 'Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.',
     'dueDate': '2023-10-31', 'knownRansomwareCampaignUse': 'Unknown', 'notes': 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487', 'cwes': ['CWE-400']},
    {'cveID': 'CVE-2023-4911', 'vendorProject': 'GNU', 'product': 'GNU C Library', 'vulnerabilityName': 'GNU C Library Buffer Overflow Vulnerability',
     'dateAdded': '2023-11-21', 'shortDescription': "GNU C Library's dynamic loader ld.so contains a buffer overflow vulnerability when processing the GLIBC_TUNABLES environment variable, allowing a local attacker to execute code with elevated privileges.",
     'requiredAction': 'Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.',
     'dueDate': '2023-12-12', 'knownRansomwareCampaignUse': 'Unknown', 'notes': 'https://nvd.nist.gov/vuln/detail/CVE-2023-4911', 'cwes': ['CWE-122']},
]
KEV_IDS = {e['cveID'] for e in KEV_ENTRIES}

# Real Semgrep registry rules, used for demo code findings.
CODE_RULES = {
    'subprocess-shell-true': dict(check_id='python.lang.security.audit.subprocess-shell-true.subprocess-shell-true', severity='ERROR', cwe='CWE-78',
        message='Found \'subprocess\' function \'run\' with \'shell=True\'. This is dangerous because this call will spawn the command using a shell process. Use \'shell=False\' instead.',
        shortlink='https://sg.run/J92w', source='https://semgrep.dev/r/python.lang.security.audit.subprocess-shell-true.subprocess-shell-true'),
    'formatted-sql-query': dict(check_id='python.lang.security.audit.formatted-sql-query.formatted-sql-query', severity='WARNING', cwe='CWE-89',
        message='Detected possible formatted SQL query. Use parameterized queries instead.',
        shortlink='https://sg.run/EkWw', source='https://semgrep.dev/r/python.lang.security.audit.formatted-sql-query.formatted-sql-query'),
    'disabled-cert-validation': dict(check_id='python.requests.security.disabled-cert-validation.disabled-cert-validation', severity='ERROR', cwe='CWE-295',
        message='Certificate verification has been explicitly disabled. This permits insecure connections to insecure servers. Re-enable certification validation.',
        shortlink='https://sg.run/AlYp', source='https://semgrep.dev/r/python.requests.security.disabled-cert-validation.disabled-cert-validation'),
}

SERVICES = {
    'checkout': dict(repo='checkout-service', version='1.14.2', base='debian 12.8', paths=['app/main.py', 'app/payments.py', 'app/cart.py', 'app/settings.py']),
    'storefront-web': dict(repo='storefront', version='3.8.0', base='debian 12.8', paths=['server/app.py', 'server/views.py', 'server/search.py']),
    'payments-api': dict(repo='payments-api', version='2.21.4', base='debian 12.8', paths=['payments/api.py', 'payments/ledger.py', 'payments/webhooks.py']),
    'internal-api': dict(repo='internal-api', version='0.42.1', base='debian 12.8', paths=['internal/routes.py', 'internal/jobs.py']),
    'notifications-worker': dict(repo='notifications-worker', version='1.3.7', base='debian 12.8', paths=['worker/consumer.py', 'worker/templates.py']),
}


def _hex(*parts, n=64):
    return hashlib.sha256(':'.join(map(str, parts)).encode()).hexdigest()[:n]


def digest_for(service, version):
    return 'sha256:' + _hex('image', service, version)


def commit_for(service, version):
    return _hex('commit', service, version, n=40)


def _iso(dt):
    return dt.isoformat()


# --- Scanner reports -------------------------------------------------------------------
def _vuln(cve):
    c = CVES.get(cve) or dict(kind='os', pkg='libgnutls30', src='gnutls28', installed='3.7.9-2', fixed='3.7.9-2+deb12u1', cvss=7.5,
                              vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', severity='HIGH', cwe='CWE-203',
                              published='2024-01-16T14:15:48.330Z', title='gnutls: vulnerability pending triage')
    os_pkg = c['kind'] == 'os'
    purl = (f"pkg:deb/debian/{c['pkg']}@{c['installed']}?arch=amd64&distro=debian-12.8" if os_pkg else f"pkg:pypi/{c['pkg']}@{c['installed']}")
    v = {
        'VulnerabilityID': cve,
        'PkgID': f"{c['pkg']}@{c['installed']}",
        'PkgName': c['pkg'],
        'PkgIdentifier': {'PURL': purl, 'UID': _hex('uid', cve, c['pkg'], n=16)},
        'InstalledVersion': c['installed'],
        'Status': c.get('status', 'fixed'),
        'Layer': {'DiffID': 'sha256:' + _hex('layer', c['pkg'])},
        'SeveritySource': 'nvd',
        'PrimaryURL': 'https://avd.aquasec.com/nvd/' + cve.lower(),
        'DataSource': ({'ID': 'debian', 'Name': 'Debian Security Tracker', 'URL': 'https://salsa.debian.org/security-tracker-team/security-tracker'} if os_pkg
                       else {'ID': 'ghsa', 'Name': 'GitHub Security Advisory pip', 'URL': 'https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip'}),
        'Title': c['title'],
        'Description': c['title'] + '. See the referenced advisories for affected versions and remediation.',
        'Severity': c['severity'],
        'CweIDs': [c['cwe']],
        'VendorSeverity': {'nvd': {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}[c['severity']]},
        'CVSS': {'nvd': {'V3Vector': c['vector'], 'V3Score': c['cvss']}},
        'References': ['https://nvd.nist.gov/vuln/detail/' + cve, 'https://www.cve.org/CVERecord?id=' + cve],
        'PublishedDate': c['published'],
        'LastModifiedDate': '2025-11-04T20:16:28.160Z',
    }
    if c.get('fixed'): v['FixedVersion'] = c['fixed']
    return v


def trivy_report(service, version, cves, now):
    meta = SERVICES.get(service, SERVICES['checkout'])
    image = f'{REGISTRY}/{service}:{version}'
    os_vulns = [_vuln(c) for c in cves if (CVES.get(c) or {'kind': 'os'})['kind'] == 'os']
    py_vulns = [_vuln(c) for c in cves if (CVES.get(c) or {}).get('kind') == 'python']
    os_result = {'Target': f"{image} ({meta['base']})", 'Class': 'os-pkgs', 'Type': 'debian'}
    if os_vulns: os_result['Vulnerabilities'] = os_vulns
    results = [os_result]
    if py_vulns:
        results.append({'Target': 'Python', 'Class': 'lang-pkgs', 'Type': 'python-pkg', 'Vulnerabilities': py_vulns})
    return {
        'SchemaVersion': 2,
        'CreatedAt': _iso(now),
        'ArtifactName': image,
        'ArtifactType': 'container_image',
        'Metadata': {
            'Size': 151220224,
            'OS': {'Family': 'debian', 'Name': meta['base'].split()[-1]},
            'ImageID': 'sha256:' + _hex('config', service, version),
            'RepoTags': [image],
            'RepoDigests': [f'{REGISTRY}/{service}@{digest_for(service, version)}'],
        },
        'Results': results,
    }


def semgrep_report(service, rules, now):
    meta = SERVICES.get(service, SERVICES['checkout'])
    results = []
    for i, name in enumerate(rules):
        r = CODE_RULES[name]; path = meta['paths'][i % len(meta['paths'])]; line = 40 + 17 * i
        results.append({
            'check_id': r['check_id'], 'path': path,
            'start': {'line': line, 'col': 9, 'offset': line * 31},
            'end': {'line': line, 'col': 58, 'offset': line * 31 + 49},
            'extra': {
                'message': r['message'], 'severity': r['severity'], 'fingerprint': 'requires login', 'lines': 'requires login',
                'metadata': {'category': 'security', 'cwe': [r['cwe']], 'confidence': 'MEDIUM', 'likelihood': 'MEDIUM', 'impact': 'HIGH',
                             'license': 'Semgrep Rules License v1.0', 'source': r['source'], 'shortlink': r['shortlink']},
                'engine_kind': 'OSS', 'validation_state': 'NO_VALIDATOR', 'is_ignored': False,
            },
        })
    return {'version': SCANNER_VERSIONS['semgrep'], 'results': results, 'errors': [], 'paths': {'scanned': list(meta['paths'])},
            'interfile_languages_used': [], 'skipped_rules': []}


def gitleaks_report(service, version, now):
    meta = SERVICES.get(service, SERVICES['checkout']); commit = commit_for(service, version); path = meta['paths'][-1]
    return [{
        'RuleID': 'generic-api-key',
        'Description': 'Detected a Generic API Key, potentially exposing access to various services and sensitive operations.',
        'StartLine': 12, 'EndLine': 12, 'StartColumn': 18, 'EndColumn': 61,
        'Match': 'REDACTED', 'Secret': 'REDACTED',  # gitleaks --redact=100 output; no secret material in the repo
        'File': path, 'SymlinkFile': '', 'Commit': commit, 'Link': '',
        'Entropy': 4.6875, 'Author': 'ci-bot', 'Email': 'ci-bot@users.noreply.github.com',
        'Date': _iso(now - timedelta(hours=3)), 'Message': 'chore: wire payment provider settings', 'Tags': [],
        'Fingerprint': f'{commit}:{path}:generic-api-key:12',
    }]


def manifest(environment='development', cve='CVE-2024-6387', secret=False, integrity='verified', missing=False, run_id=None,
             service='checkout', version=None, extra_cves=(), code=(), now=None, actor='github-actions[bot]'):
    """Release manifest shaped like the payload CI posts to POST /api/v1/assessments."""
    now = now or utcnow(); meta = SERVICES.get(service, SERVICES['checkout']); version = version or meta['version']
    digest = digest_for(service, version); scanned = _iso(now - timedelta(minutes=4))
    cves = [c for c in [cve, *extra_cves] if c]
    reports = [('trivy', trivy_report(service, version, cves, now)), ('semgrep', semgrep_report(service, list(code), now)),
               ('gitleaks', gitleaks_report(service, version, now) if secret else [])]
    run_id = run_id or f"{int(_hex('run', service, version, environment, n=8), 16) % 9_000_000_000 + 10_000_000_000}-1"
    return {
        'evidence_mode': 'synthetic', 'service': service, 'environment': environment, 'run_id': run_id,
        'commit': commit_for(service, version), 'digest': digest, 'integrity': integrity,
        'labels': {'repository': f"{ORG}/{meta['repo']}", 'ref': 'refs/heads/main', 'image': f'{REGISTRY}/{service}:{version}',
                   'pipeline': 'github-actions', 'actor': actor},
        'scans': [{'tool': t, 'digest': digest, 'scanned_at': scanned, 'status': 'success', 'report': r}
                  for t, r in reports if not (missing and t == 'semgrep')],
    }


# --- Threat-intel feed mocks (official API shapes) --------------------------------------
def kev_catalog(now=None):
    now = now or utcnow(); released = (now - timedelta(hours=9)).replace(microsecond=0)
    return {'title': 'CISA Catalog of Known Exploited Vulnerabilities', 'catalogVersion': released.strftime('%Y.%m.%d'),
            'dateReleased': released.strftime('%Y-%m-%dT%H:%M:%S.0000Z'), 'count': len(KEV_ENTRIES), 'vulnerabilities': KEV_ENTRIES}


def epss_rows(cves=None, now=None):
    day = (now or utcnow()).date().isoformat(); ids = sorted(CVES) if cves is None else [c for c in cves if c in CVES]
    return [{'cve': c, 'epss': f"{CVES[c]['epss']:.9f}", 'percentile': f"{CVES[c]['percentile']:.9f}", 'date': day} for c in ids]


def epss_response(cves=None, offset=0, limit=100, now=None):
    rows = epss_rows(cves, now)
    return {'status': 'OK', 'status-code': 200, 'version': '1.0', 'access': 'public', 'total': len(rows), 'offset': offset,
            'limit': limit, 'data': rows[offset:offset + limit]}


def snapshot(now=None):
    from .intel import build_snapshot
    now = now or utcnow()
    sources = [MOCK_BASE + '/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json', MOCK_BASE + '/first/data/v1/epss']
    return build_snapshot(kev_catalog(now), epss_rows(now=now), sources, 'demo', now=now)


# --- Realistic history for the dashboard ------------------------------------------------
# (minutes ago, service, environment, version, primary CVE, extra CVEs, code rules, secret, approve, actor)
HISTORY = [
    (355, 'internal-api', 'development', '0.42.0', 'CVE-2023-5363', (), (), False, False, 'renovate[bot]'),
    (331, 'checkout', 'development', '1.14.1', 'CVE-2024-6387', ('CVE-2023-5363',), (), False, False, 'github-actions[bot]'),
    (318, 'storefront-web', 'staging', '3.7.9', 'CVE-2023-5363', ('CVE-2022-40897',), (), False, False, 'github-actions[bot]'),
    (296, 'payments-api', 'production', '2.21.3', 'CVE-2023-44487', ('CVE-2023-5363',), (), False, False, 'github-actions[bot]'),
    (271, 'notifications-worker', 'staging', '1.3.6', 'CVE-2023-5363', (), (), False, False, 'dependabot[bot]'),
    (244, 'checkout', 'production', '1.14.1', 'CVE-2024-6387', ('CVE-2023-5363',), (), False, True, 'github-actions[bot]'),
    (220, 'storefront-web', 'production', '3.7.9', 'CVE-2023-38545', ('CVE-2023-45853',), (), False, False, 'github-actions[bot]'),
    (188, 'payments-api', 'staging', '2.21.4', 'CVE-2023-5363', (), ('formatted-sql-query',), False, False, 'github-actions[bot]'),
    (161, 'checkout', 'development', '1.14.2', 'CVE-2022-40897', (), (), True, False, 'github-actions[bot]'),
    (139, 'internal-api', 'production', '0.42.1', 'CVE-2023-5363', (), (), False, False, 'github-actions[bot]'),
    (97, 'notifications-worker', 'production', '1.3.7', 'CVE-2024-6345', ('CVE-2022-40897',), (), False, False, 'github-actions[bot]'),
    (64, 'storefront-web', 'production', '3.8.0', 'CVE-2023-45853', (), (), False, True, 'github-actions[bot]'),
    (31, 'payments-api', 'production', '2.21.4', 'CVE-2023-4863', (), (), False, False, 'github-actions[bot]'),
    (12, 'checkout', 'staging', '1.14.2', 'CVE-2022-40897', (), (), False, False, 'github-actions[bot]'),
]


def history(now=None):
    """Yield (timestamp, manifest, approve) tuples for the demo timeline, oldest first."""
    now = now or utcnow()
    for ago, service, env, version, cve, extra, code, secret, approve, actor in HISTORY:
        t = now - timedelta(minutes=ago)
        yield t, manifest(env, cve, secret=secret, service=service, version=version, extra_cves=extra, code=code, now=t, actor=actor), approve
