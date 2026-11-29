"""Build a live manifest from reports produced by a trusted, successful scan job.
This helper binds bytes, not signatures. Never use it with untrusted reports.
"""
import argparse,hashlib,json,os
from pathlib import Path
from releaseguard.engine import utcnow,Release
from releaseguard.adapters import parse

def labels():
    env={'repository':'GITHUB_REPOSITORY','ref':'GITHUB_REF','actor':'GITHUB_ACTOR','workflow':'GITHUB_WORKFLOW'}
    out={k:os.environ[v][:300] for k,v in env.items() if os.getenv(v)}
    if os.getenv('GITHUB_SERVER_URL') and os.getenv('GITHUB_RUN_ID'): out['pipeline']=f"{os.environ['GITHUB_SERVER_URL']}/{os.getenv('GITHUB_REPOSITORY','')}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    out['artifact']='releaseguard-checkout:ci (docker save)'
    return out

def main():
    p=argparse.ArgumentParser(); p.add_argument('--artifact',required=True); p.add_argument('--service',required=True); p.add_argument('--environment',required=True); p.add_argument('--run-id',required=True); p.add_argument('--commit',required=True); p.add_argument('--integrity',choices=['verified','invalid','unknown'],default='unknown',help='verified requires trusted runner chain-of-custody; not a signature'); p.add_argument('--trivy',required=True); p.add_argument('--semgrep',required=True); p.add_argument('--gitleaks',required=True); p.add_argument('--output',default='manifest.json'); a=p.parse_args()
    with open(a.artifact,'rb') as f: digest='sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
    now=utcnow().isoformat(); scans=[]
    for tool in ('trivy','semgrep','gitleaks'):
        path=Path(getattr(a,tool)); report=json.loads(path.read_text()); parse(tool,report,live=True)
        scans.append({'tool':tool,'digest':digest,'scanned_at':now,'status':'success','report':report})
    m=Release.model_validate({'service':a.service,'environment':a.environment,'run_id':a.run_id,'commit':a.commit,'digest':digest,'integrity':a.integrity,'evidence_mode':'live','labels':labels(),'scans':scans})
    Path(a.output).write_text(m.model_dump_json(indent=2))
if __name__=='__main__': main()
