"""Local stand-ins for the external APIs ReleaseGuard integrates with.

Mounted under /mock and only answered when RG_DEMO=1. Paths mirror the real services so
that pointing RG_EPSS_URL / RG_KEV_URL / RG_SLACK_WEBHOOK at the gate exercises the
production client code end to end:

  GET  /mock/first/data/v1/epss?cve=CVE-...,CVE-...      -> api.first.org/data/v1/epss
  GET  /mock/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json
                                                         -> www.cisa.gov/.../known_exploited_vulnerabilities.json
  POST /mock/slack/services/{team}/{bot}/{token}         -> hooks.slack.com/services/...
  GET  /mock/slack/messages                               (demo inspection helper)
"""
import os, re
from collections import deque
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from . import demo

router = APIRouter(include_in_schema=False)
SLACK_INBOX = deque(maxlen=200)


def _demo_only():
    if os.getenv('RG_DEMO') != '1': raise HTTPException(404, 'Not Found')


@router.get('/first/data/v1/epss')
def epss(cve: str = Query(default=''), offset: int = Query(default=0, ge=0), limit: int = Query(default=100, ge=1, le=2000)):
    _demo_only()
    ids = [c.strip().upper() for c in cve.split(',') if c.strip()] or None
    if ids and not all(re.fullmatch(r'CVE-\d{4}-\d{4,}', c) for c in ids):
        return JSONResponse({'status': 'error', 'status-code': 400, 'message': 'invalid cve parameter'}, status_code=400)
    return demo.epss_response(ids, offset, limit)


@router.get('/cisa/sites/default/files/feeds/known_exploited_vulnerabilities.json')
def kev():
    _demo_only()
    return demo.kev_catalog()


@router.post('/slack/services/{team}/{bot}/{token}')
async def slack(team: str, bot: str, token: str, request: Request):
    _demo_only()
    try: body = await request.json()
    except ValueError: return PlainTextResponse('invalid_payload', status_code=400)
    if not isinstance(body, dict) or not (body.get('text') or body.get('blocks')):
        return PlainTextResponse('no_text', status_code=400)
    SLACK_INBOX.appendleft({'channel': f'{team}/{bot}', **body})
    return PlainTextResponse('ok')  # Slack incoming webhooks answer a bare "ok"


@router.get('/slack/messages')
def slack_messages():
    _demo_only()
    return list(SLACK_INBOX)
