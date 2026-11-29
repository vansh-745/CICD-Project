"""Populate an empty demo gate with a realistic, internally consistent release history.

Every entry goes through the real assessment engine (`service.evaluate`) and the same
persistence path as POST /api/v1/assessments, so risk scores, reasons, alerts, approvals
and the audit hash chain are genuine outputs, just timestamped over the last few hours.
"""
import json, os
from datetime import datetime, timedelta
from . import demo
from .engine import Release, canonical, utcnow
from .intel import load, write
from .service import evaluate
from .store import audit, db, record

JUSTIFICATIONS = [
    'Exploit requires a non-default sshd configuration; WAF and egress policy reviewed by AppSec (ticket SEC-2207).',
    'Vulnerable code path unreachable from the public storefront; vendor fix scheduled in the next sprint (SEC-2231).',
]


def seed_demo(force=False):
    if os.getenv('RG_DEMO') != '1': raise RuntimeError('Demo seeding requires RG_DEMO=1')
    now = utcnow(); path = os.environ.get('RG_INTEL', 'data/intelligence.json')
    with db() as c:
        empty = c.execute('SELECT 1 FROM decisions LIMIT 1').fetchone() is None
        if not (empty or force):
            if load().get('mode') == 'missing': write(demo.snapshot(now), path)
            return 0
        if load().get('mode') != 'live':
            # Intelligence "refreshed" before the first historical assessment, like a scheduled 6-hourly sync.
            write(demo.snapshot(now - timedelta(minutes=380)), path)
        approvals = iter(JUSTIFICATIONS); count = 0
        for t, m, approve in demo.history(now):
            result = evaluate(Release.model_validate(m), now=t)
            record(c, result, 'ci', at=t); count += 1
            if approve and result['overridable']:
                at = t + timedelta(minutes=6)
                expiry = min(at + timedelta(minutes=15), datetime.fromisoformat(result['expires_at']))
                a = {'decision_id': result['id'], 'actor': 'reviewer', 'justification': next(approvals, JUSTIFICATIONS[0]), 'expires_at': expiry.isoformat()}
                c.execute('INSERT INTO approvals VALUES(?,?)', (result['id'], canonical(a)))
                audit(c, 'APPROVE', 'reviewer', a, at)
        # Pretend the notifier already delivered alerts older than an hour.
        for row in c.execute('SELECT id, payload FROM outbox WHERE delivered=0').fetchall():
            if datetime.fromisoformat(json.loads(row['payload'])['created_at']) < now - timedelta(hours=1):
                c.execute('UPDATE outbox SET delivered=1 WHERE id=?', (row['id'],))
    return count


if __name__ == '__main__':
    # Usage: RG_DEMO=1 python -m releaseguard.seed   (appends a fresh demo timeline)
    print('Seeded', seed_demo(force=True), 'demo assessments')
