import sqlite3, os, json
from contextlib import contextmanager
from .engine import canonical, fingerprint, utcnow


@contextmanager
def db():
    path = os.environ.get('RG_DB', 'data/releaseguard.db')
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    c = sqlite3.connect(path, timeout=10); c.row_factory = sqlite3.Row
    try:
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('CREATE TABLE IF NOT EXISTS decisions (id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS approvals (decision_id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL, hash TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, decision_id TEXT, payload TEXT, delivered INTEGER DEFAULT 0)')
        yield c; c.commit()
    except BaseException:
        c.rollback(); raise
    finally:
        c.close()


def audit(c, event, actor, data, at=None):
    prev = c.execute('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
    payload = {'event': event, 'actor': actor, 'data': data, 'at': (at or utcnow()).isoformat(), 'previous': prev['hash'] if prev else '0' * 64}
    c.execute('INSERT INTO audit(payload,hash) VALUES(?,?)', (canonical(payload), fingerprint(payload)))


def get(c, id):
    row = c.execute('SELECT payload FROM decisions WHERE id=?', (id,)).fetchone()
    return json.loads(row['payload']) if row else None


def record(c, result, role, at=None):
    """Persist a decision, its audit event and (for REVIEW/BLOCK) an alert in one transaction."""
    c.execute('INSERT INTO decisions VALUES(?,?)', (result['id'], canonical(result)))
    audit(c, 'ASSESS', role, {'id': result['id'], 'status': result['status'], 'hash': fingerprint(result)}, at)
    if result['status'] != 'ALLOW':
        rel = result['release']
        c.execute('INSERT INTO outbox(decision_id,payload) VALUES(?,?)', (result['id'], canonical({
            'decision_id': result['id'], 'service': rel['service'], 'environment': rel['environment'], 'status': result['status'],
            'risk': result['risk'], 'reasons': result['reasons'], 'owner': result['context']['owner'], 'created_at': result['created_at']})))
