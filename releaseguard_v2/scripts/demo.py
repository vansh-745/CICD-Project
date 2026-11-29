"""Generate realistic demo manifests and a demo threat-intel snapshot; optionally submit them.

    python -m scripts.demo            # write examples/*.json and data/intelligence.json
    python -m scripts.demo --submit   # ...and POST each manifest to the running gate (needs RG_CI_KEY)

Reports use the real Trivy / Semgrep / Gitleaks JSON shapes and the snapshot is built from
FIRST EPSS / CISA KEV shaped responses. All of it is marked synthetic/demo and is refused by a
gate that is not running with RG_DEMO=1.
"""
import json, os, sys
from pathlib import Path
from releaseguard import demo
from releaseguard.cli import request
from releaseguard.intel import write

manifest = demo.manifest  # re-exported for tests, pipeline and evaluation


def seed(path):
    """Write a fresh demo EPSS/KEV snapshot to `path`."""
    return write(demo.snapshot(), path)


SCENARIOS = {
    'dev-allow': dict(environment='development', run_id='12873409112-1'),
    'prod-review': dict(environment='production', run_id='12873411873-1'),
    'prod-block': dict(environment='production', cve='CVE-2023-44487', run_id='12873415520-1'),
    'secret-block': dict(environment='development', secret=True, run_id='12873419034-1'),
    'missing-review': dict(environment='development', missing=True, run_id='12873422761-2'),
}


def main():
    seed(os.getenv('RG_INTEL', 'data/intelligence.json'))
    Path('examples').mkdir(exist_ok=True)
    for name, kwargs in SCENARIOS.items():
        m = manifest(**kwargs)
        Path('examples', name + '.json').write_text(json.dumps(m, indent=2) + '\n')
        if '--submit' in sys.argv:
            result = request('/api/v1/assessments', m)
            print(f"{name:15} {result['status']:7} risk={result['risk']:<6} {','.join(result['reasons'] + result['issues'])}")
    print('Demo manifests written to examples/. Never use demo intelligence for a real gate.')


if __name__ == '__main__': main()
