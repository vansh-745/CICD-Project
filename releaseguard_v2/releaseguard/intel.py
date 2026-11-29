"""Snapshot-based threat intelligence; no network dependence during decisions.

`refresh` talks to the official CISA KEV feed and FIRST EPSS API by default. Both
base URLs can be overridden (RG_KEV_URL / RG_EPSS_URL) so the exact same code path
can run against the demo mock endpoints served by the gate in RG_DEMO=1 mode.
A snapshot built from anything other than the official feeds is marked
`mode: demo`, which a gate running without RG_DEMO=1 refuses to use.
"""
import json, os, re, urllib.request, urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from .engine import utcnow

KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS = 'https://api.first.org/data/v1/epss'
CVE_ID = re.compile(r'CVE-\d{4}-\d{4,}')


def endpoints():
    return os.environ.get('RG_KEV_URL', KEV), os.environ.get('RG_EPSS_URL', EPSS)


def load():
    path = Path(os.environ.get('RG_INTEL', 'data/intelligence.json'))
    if not path.exists(): return {'mode': 'missing', 'fetched_at': None, 'kev': [], 'epss': {}}
    return json.loads(path.read_text())


def fetch(url):
    parts = urllib.parse.urlsplit(url)
    local = parts.scheme == 'http' and parts.hostname in ('127.0.0.1', 'localhost', '::1')
    if parts.scheme != 'https' and not local: raise ValueError('HTTPS required for intelligence feeds')
    req = urllib.request.Request(url, headers={'User-Agent': 'ReleaseGuard/2.0 (+threat-intel-refresh)', 'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as r: return json.load(r)


def build_snapshot(catalog, epss_rows, sources, mode, now=None):
    """Validate a KEV catalog + EPSS rows (official API shapes) and return a gate snapshot."""
    now = now or utcnow()
    if not isinstance(catalog.get('vulnerabilities'), list) or not catalog['vulnerabilities']: raise ValueError('Invalid KEV catalog')
    if catalog.get('count') != len(catalog['vulnerabilities']): raise ValueError('Incomplete KEV catalog')
    # KEV is a cumulative catalog; an unchanged publication date is not a stale retrieval.
    kev_date = datetime.fromisoformat(catalog['dateReleased'].replace('Z', '+00:00'))
    if kev_date.tzinfo is None or kev_date > now: raise ValueError('Invalid KEV publication date')
    epss, percentile, stamps = {}, {}, [now]
    for row in epss_rows:
        if not CVE_ID.fullmatch(str(row.get('cve', ''))): raise ValueError('Invalid EPSS row')
        score = float(row['epss'])
        if not 0 <= score <= 1: raise ValueError('EPSS out of range')
        epss[row['cve']] = score
        if row.get('percentile') is not None: percentile[row['cve']] = float(row['percentile'])
        stamps.append(datetime.fromisoformat(row['date']).replace(tzinfo=timezone.utc))
    return {
        'mode': mode,
        'fetched_at': now.isoformat(),
        'source_as_of': min(stamps).isoformat(),
        'kev_published_at': kev_date.isoformat(),
        'kev_catalog_version': catalog.get('catalogVersion'),
        'kev': [x['cveID'] for x in catalog['vulnerabilities']],
        'epss': epss,
        'epss_percentile': percentile,
        'sources': list(sources),
    }


def write(data, path):
    p = Path(path); p.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode='w', dir=p.parent, delete=False, encoding='utf-8') as f:
        tmp = Path(f.name); json.dump(data, f, indent=2)
    try: tmp.replace(p)
    finally: tmp.unlink(missing_ok=True)
    return data


def refresh(cves, path):
    ids = sorted(set(cves))
    if not all(CVE_ID.fullmatch(x) for x in ids): raise ValueError('Invalid CVE')
    kev_url, epss_url = endpoints()
    catalog = fetch(kev_url); rows = []
    for i in range(0, len(ids), 80):
        result = fetch(epss_url + '?' + urllib.parse.urlencode({'cve': ','.join(ids[i:i + 80]), 'limit': 100}))
        if result.get('status-code', 200) != 200 or not isinstance(result.get('data'), list): raise ValueError('EPSS API error')
        rows.extend(result['data'])
    mode = 'live' if (kev_url, epss_url) == (KEV, EPSS) else 'demo'
    return write(build_snapshot(catalog, rows, [kev_url, epss_url], mode), path)
