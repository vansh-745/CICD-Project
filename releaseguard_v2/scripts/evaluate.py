"""Small authored scenario suite; labels are illustrative rubric labels, not expert/real-world data.

Each case pairs a real CVE (real CVSS v3.1 base score, frozen demo EPSS, real CISA KEV membership)
with a deployment context, and compares three gate designs against the authored label.
"""
import csv, json, os, statistics, tempfile, time
from pathlib import Path
from releaseguard.demo import CVES, KEV_IDS
from releaseguard.engine import Release
from releaseguard.service import evaluate
from scripts.demo import manifest, seed

# (scenario, environment, CVE, secret reported?, authored label). Labels follow the scenario narrative.
CASES = [
    ('isolated high severity, moderate threat', 'development', 'CVE-2024-6387', False, 'ALLOW'),
    ('public high severity, moderate threat', 'production', 'CVE-2024-6387', False, 'REVIEW'),
    ('known exploited (KEV) in public production', 'production', 'CVE-2023-44487', False, 'BLOCK'),
    ('secret committed in dev', 'development', 'CVE-2022-40897', True, 'BLOCK'),
    ('low threat isolated', 'development', 'CVE-2022-40897', False, 'ALLOW'),
    ('low threat public', 'production', 'CVE-2022-40897', False, 'REVIEW'),
    ('critical CVSS, isolated, low threat', 'development', 'CVE-2023-45853', False, 'ALLOW'),
    ('critical CVSS, public, low threat', 'production', 'CVE-2023-45853', False, 'REVIEW'),
    ('known exploited in isolated dev', 'development', 'CVE-2023-44487', False, 'REVIEW'),
    ('known exploited in staging', 'staging', 'CVE-2023-4863', False, 'REVIEW'),
    ('critical CVSS, public, elevated threat', 'production', 'CVE-2023-38545', False, 'BLOCK'),
    ('low threat staging', 'staging', 'CVE-2022-40897', False, 'ALLOW'),
]


def main():
    rows = []; lat = []
    with tempfile.TemporaryDirectory() as tmp:
        os.environ['RG_INTEL'] = tmp + '/intel.json'; os.environ['RG_DEMO'] = '1'; seed(os.environ['RG_INTEL'])
        for name, env, cve, secret, label in CASES:
            m = Release.model_validate(manifest(env, cve, secret=secret)); d = evaluate(m)
            sev = CVES[cve]['cvss']; epss = CVES[cve]['epss']; kev = cve in KEV_IDS
            severity = 'BLOCK' if secret or sev >= 7 else 'ALLOW'
            threat = 'BLOCK' if secret or kev or (sev >= 7 and epss >= .5) else ('REVIEW' if sev >= 7 else 'ALLOW')
            rows.append(dict(scenario=name, environment=env, cve=cve, cvss=sev, epss=epss, kev=kev, expected=label,
                             severity_only=severity, threat_aware=threat, context_aware=d['status'], risk=d['risk']))
            for _ in range(30):
                t = time.perf_counter(); evaluate(m); lat.append((time.perf_counter() - t) * 1000)
    metrics = {}
    for k in ('severity_only', 'threat_aware', 'context_aware'):
        metrics[k] = {'correct': sum(r[k] == r['expected'] for r in rows),
                      'unsafe_auto_allows': sum(r[k] == 'ALLOW' and r['expected'] != 'ALLOW' for r in rows),
                      'false_blocks': sum(r[k] == 'BLOCK' and r['expected'] != 'BLOCK' for r in rows)}
    result = {'dataset': '12 authored scenarios over real CVE identifiers/CVSS with frozen demo EPSS; not independent expert labels',
              'n': len(rows), 'metrics': metrics,
              'in_process_latency_ms': {'samples': len(lat), 'median': round(statistics.median(lat), 3), 'p95': round(sorted(lat)[int(.95 * len(lat)) - 1], 3)},
              'limitation': 'Excludes HTTP, database, scanning, live feeds; no generalization claim.'}
    Path('reports').mkdir(exist_ok=True); Path('reports/evaluation.json').write_text(json.dumps(result, indent=2) + '\n')
    with open('reports/scenarios.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
    print(json.dumps(result, indent=2))


if __name__ == '__main__': main()
