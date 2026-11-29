"""Supported scanner JSON formats. Never store source snippets or raw secrets."""
from .engine import Finding
SEVERITY={'UNKNOWN':5,'LOW':2,'MEDIUM':5,'MODERATE':5,'HIGH':8,'CRITICAL':9.5,'INFO':1,'WARNING':5,'ERROR':8}

def level(value): return SEVERITY.get(str(value).upper(),5)
def fix(v):
    if v.get('FixedVersion'): return 'Upgrade '+str(v.get('PkgName',''))+' to '+str(v['FixedVersion'])
    if v.get('Status') in ('will_not_fix','fix_deferred','end_of_life'): return 'No upstream fix ('+v['Status'].replace('_',' ')+'); mitigate or replace the package'
    return 'Check vendor advisory'
def parse(tool,report,live=False):
    out=[]
    if tool=='trivy':
        if not isinstance(report,dict) or not isinstance(report.get('Results'),list): raise ValueError('Expected Trivy Results array')
        if not report['Results']: raise ValueError('No Trivy scan targets')
        for result in report['Results']:
            if not isinstance(result,dict) or not result.get('Target'): raise ValueError('Invalid Trivy target')
            if live and not result.get('Class'): raise ValueError('Missing Trivy target class')
            if result.get('Vulnerabilities') is not None and not isinstance(result['Vulnerabilities'],list): raise ValueError('Invalid vulnerabilities array')
            for v in result.get('Vulnerabilities') or []:
                scores=[float(x[k]) for x in (v.get('CVSS') or {}).values() if isinstance(x,dict) for k in ('V3Score','V4Score') if x.get(k) is not None]
                out.append(Finding(id=v['VulnerabilityID'],location=f"{result.get('Target','')}:{v.get('PkgName','')}@{v.get('InstalledVersion','')}",severity=max(scores) if scores else level(v.get('Severity')),source=tool,fix=fix(v),title=str(v.get('Title') or '')[:300],reference=str(v.get('PrimaryURL') or '')[:500]))
    elif tool=='semgrep':
        if not isinstance(report,dict) or not isinstance(report.get('results'),list) or report.get('errors'): raise ValueError('Invalid or incomplete Semgrep report')
        if live and not (isinstance(report.get('paths'),dict) and isinstance(report['paths'].get('scanned'),list) and report['paths']['scanned']): raise ValueError('No Semgrep scan coverage')
        for v in report['results']:
            extra=v.get('extra') or {}; meta=extra.get('metadata') or {}
            out.append(Finding(id=v['check_id'],location=f"{v['path']}:{v['start']['line']}",severity=level(extra.get('severity')),kind='code',epss=.5,source=tool,fix='Review the rule guidance and remediate the flagged code',title=str(extra.get('message') or '')[:300],reference=str(meta.get('source') or meta.get('shortlink') or '')[:500]))
    elif tool=='gitleaks':
        if not isinstance(report,list): raise ValueError('Expected Gitleaks array')
        for v in report:
            out.append(Finding(id=v['RuleID'],location=f"{v['File']}:{v['StartLine']}",severity=10,kind='secret',epss=1,source=tool,fix='Revoke and rotate credential; remove exposure',title=str(v.get('Description') or '')[:300]))
    else: raise ValueError('Unsupported scanner')
    return out

def deduplicate(findings):
    unique={}
    for f in findings:
        key=(f.kind,f.id,f.location)
        if key not in unique or f.severity>unique[key].severity: unique[key]=f
    return list(unique.values())
