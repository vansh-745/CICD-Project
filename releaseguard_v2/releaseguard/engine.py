"""Pure, deterministic assessment. No external network calls."""
from datetime import datetime, timezone, timedelta
from typing import Annotated, Literal
from pydantic import BaseModel, Field, ConfigDict
import hashlib, json, re

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', allow_inf_nan=False)
class Context(Strict):
    exposure: float = Field(ge=0, le=1)
    impact: float = Field(ge=0, le=1)
    control: float = Field(ge=0, le=1)
    owner: str
class Finding(Strict):
    id: str = Field(min_length=1, max_length=300)
    location: str = Field(max_length=500)
    severity: float = Field(ge=0, le=10)
    epss: float | None = Field(default=None, ge=0, le=1)
    kev: bool = False
    kind: Literal['vulnerability','code','secret'] = 'vulnerability'
    source: str = 'manual'
    fix: str = ''
    title: str = Field(default='', max_length=300)
    reference: str = Field(default='', max_length=500)
class Scan(Strict):
    tool: Literal['trivy','semgrep','gitleaks']
    digest: str = Field(pattern=r'^sha256:[a-f0-9]{64}$')
    scanned_at: datetime
    status: Literal['success','failed']
    report: dict | list
class Release(Strict):
    service: str = Field(min_length=1,max_length=100)
    environment: Literal['development','staging','production']
    run_id: str = Field(min_length=1,max_length=200)
    commit: str = Field(min_length=1,max_length=100)
    digest: str = Field(pattern=r'^sha256:[a-f0-9]{64}$')
    integrity: Literal['verified','invalid','unknown'] = 'unknown'
    evidence_mode: Literal['live','synthetic'] = 'live'
    # Free-form provenance shown in the dashboard (repository, ref, image, actor...). Not used for scoring.
    labels: dict[Annotated[str, Field(min_length=1, max_length=64)], Annotated[str, Field(max_length=300)]] = Field(default_factory=dict, max_length=20)
    scans: list[Scan] = Field(max_length=12)
class Policy(Strict):
    version: str
    review: float = Field(ge=0,le=100)
    block: float = Field(ge=0,le=100)
    max_scan_age_hours: int = Field(gt=0)
    max_feed_age_hours: int = Field(gt=0)
    required_tools: list[Literal['trivy','semgrep','gitleaks']]
    decision_ttl_minutes: int = Field(gt=0)

def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)
def fingerprint(v):
    return hashlib.sha256(canonical(v).encode()).hexdigest()
def utcnow(): return datetime.now(timezone.utc)
def fresh(ts, now, hours):
    if isinstance(ts,str): ts=datetime.fromisoformat(ts.replace('Z','+00:00'))
    return ts.tzinfo is not None and now-timedelta(hours=hours) <= ts <= now+timedelta(minutes=2)

def score(f,c):
    # unknown threat is conservatively scored as 0.5, but also triggers evidence review
    parts={'Severity':30*f.severity/10,'Threat':25*(f.epss if f.epss is not None else .5),'Exposure':20*c.exposure,'Business impact':25*c.impact,'Controls':-15*c.control}
    return round(max(0,min(100,sum(parts.values()))),4), {k:round(v,4) for k,v in parts.items()}

def decide(findings,context,environment,policy,issues=(),hard=()):
    reasons=list(hard); issues=list(issues); scored=[]
    for f in findings:
        r,parts=score(f,context)
        scored.append(dict(**f.model_dump(), risk=r, contributions=parts))
        if f.kind=='secret': reasons.append('CONFIRMED_SECRET')
        if f.kev and environment=='production' and context.exposure>0: reasons.append('KEV_EXPOSED_PRODUCTION')
        if f.kind=='vulnerability' and f.epss is None: issues.append('THREAT_UNKNOWN')
    scored.sort(key=lambda f:(-f['risk'],f['id'],f['location']))
    risk=max((f['risk'] for f in scored),default=0)
    if reasons: status='BLOCK'
    elif risk>=policy.block: status='BLOCK'; reasons=['RISK_BLOCK']
    elif issues: status='REVIEW'; reasons=['EVIDENCE_INCOMPLETE']
    elif risk>=policy.review: status='REVIEW'; reasons=['RISK_REVIEW']
    else: status='ALLOW'; reasons=['RISK_ACCEPTABLE']
    return dict(status=status,risk=risk,reasons=sorted(set(reasons)),issues=sorted(set(issues)),findings=scored,evidence_complete=not issues,overridable=(status=='REVIEW' and not issues))
