"""Deliver pending REVIEW/BLOCK alerts from the outbox to a Slack incoming webhook. At-least-once.

    RG_SLACK_WEBHOOK=https://hooks.slack.com/services/T000/B000/XXXX python -m scripts.notify

In demo mode (RG_DEMO=1) the webhook may point at the gate's mock Slack endpoint, e.g.
http://127.0.0.1:8000/mock/slack/services/T0DEMO/B0DEMO/demo — then open /mock/slack/messages.
Retry by re-running; delivered rows are marked in the same database transaction.
"""
import json, os, sys, urllib.request
from urllib.parse import urlsplit
from releaseguard.store import db

ICON = {'BLOCK': ':no_entry:', 'REVIEW': ':warning:'}


def allowed(url):
    if url.startswith('https://hooks.slack.com/services/'): return True
    parts = urlsplit(url)
    return os.getenv('RG_DEMO') == '1' and parts.scheme == 'http' and parts.hostname in ('127.0.0.1', 'localhost') and '/mock/slack/services/' in parts.path


def message(a):
    head = f"{ICON.get(a['status'], '')} *{a['status']}* `{a['service']}` → *{a['environment']}* (risk {a['risk']:.1f}/100)"
    return {'text': head.replace('*', '').replace('`', ''),
            'blocks': [{'type': 'section', 'text': {'type': 'mrkdwn', 'text': head}},
                       {'type': 'context', 'elements': [{'type': 'mrkdwn', 'text': f"Reasons: {', '.join(a['reasons'])} · Owner: {a['owner']} · Decision `{a['decision_id']}`"}]}]}


def main():
    url = os.environ.get('RG_SLACK_WEBHOOK', '')
    if not allowed(url): print('Set RG_SLACK_WEBHOOK to a Slack incoming-webhook URL', file=sys.stderr); return 2
    sent = 0
    with db() as c:
        for row in c.execute('SELECT * FROM outbox WHERE delivered=0 ORDER BY id').fetchall():
            req = urllib.request.Request(url, data=json.dumps(message(json.loads(row['payload']))).encode(), headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=10) as r:
                if r.status == 200:
                    c.execute('UPDATE outbox SET delivered=1 WHERE id=?', (row['id'],)); c.commit(); sent += 1
    print(f'Delivered {sent} alert(s)'); return 0


if __name__ == '__main__': sys.exit(main())
