"""Reproducible CI evaluation: build once, gate actual bytes, deploy and probe only when authorized."""
import argparse, hashlib, json, os, socket, subprocess, sys, time, urllib.request, urllib.error, zipapp
from pathlib import Path
from contextlib import contextmanager
from scripts.demo import manifest, seed
from releaseguard.cli import request

ROOT=Path(__file__).resolve().parents[1]

def digest(path):
    with open(path,'rb') as f: return 'sha256:'+hashlib.file_digest(f,'sha256').hexdigest()

def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]

def probe(url, process, attempts=60):
    for _ in range(attempts):
        if process.poll() is not None: raise RuntimeError('Process exited before health check')
        try:
            with urllib.request.urlopen(url,timeout=1) as r:
                data=json.load(r)
                if data.get('status')=='ok': return data
        except (OSError, urllib.error.URLError): pass
        time.sleep(.15)
    raise RuntimeError('Health check timed out')

@contextmanager
def process(cmd,log,env=None):
    with open(log,'w') as f:
        p=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT,env=env)
        try: yield p
        finally:
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired: p.kill(); p.wait()

def git_sha():
    try: return subprocess.run(['git','rev-parse','HEAD'],cwd=ROOT,capture_output=True,text=True,check=True).stdout.strip() or None
    except (OSError,subprocess.CalledProcessError): return None

def cli(*args):
    return subprocess.run([sys.executable,'-m','releaseguard.cli',*map(str,args)],check=False).returncode

def build(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    zipapp.create_archive(ROOT/'demo_service',path,filter=lambda p:p.name=='__main__.py')
    print('Built',path,digest(path))

def run(case,artifact,output):
    output.mkdir(parents=True,exist_ok=True)
    # Isolate each scenario; neither test data nor a prior decision is reusable.
    os.environ.update(RG_DB=str((output/'gate.sqlite').resolve()),RG_INTEL=str((output/'intel.json').resolve()),RG_DEMO='1',RG_CI_KEY='local-ci-evaluation',RG_REVIEWER_KEY='local-review-evaluation',RG_READER_KEY='local-reader-evaluation',RG_CONFIG=str(ROOT/'config'))
    for p in output.glob('gate.sqlite*'): p.unlink()
    seed(os.environ['RG_INTEL']); gateport=port(); os.environ['RG_URL']=f'http://127.0.0.1:{gateport}'
    kwargs={'run_id':f"{os.getenv('GITHUB_RUN_ID','local')}-{os.getenv('GITHUB_RUN_ATTEMPT','1')}-{case}"}
    if case in ('review','approved','block'): kwargs['environment']='production'
    if case=='block': kwargs['cve']='CVE-2023-44487'  # CISA KEV-listed HTTP/2 Rapid Reset
    if case=='missing': kwargs['missing']=True
    if case=='secret': kwargs['secret']=True
    m=manifest(**kwargs); m['digest']=digest(artifact); m['commit']=os.getenv('GITHUB_SHA') or git_sha() or m['commit']
    m['labels'].update(artifact=artifact.name,pipeline='github-actions' if os.getenv('GITHUB_ACTIONS') else 'local'); m['labels'].pop('image',None)
    for s in m['scans']: s['digest']=m['digest']
    mf=output/'manifest.json'; df=output/'decision.json'; mf.write_text(json.dumps(m,indent=2))
    report={'case':case,'artifact_sha256':m['digest'],'mode':'synthetic scanner evidence; real artifact, HTTP gate and local process deployment','deployed':False,'health':None}
    expected={'allow':(0,0,True),'review':(3,5,False),'approved':(3,0,True),'block':(4,5,False),'missing':(3,5,False),'secret':(4,5,False),'tampered':(0,5,False),'unavailable':(10,None,False)}[case]
    def assess_and_deploy():
        report['assess_exit']=cli('assess',mf,'--output',df)
        if not df.exists() or report['assess_exit'] not in (0,3,4):
            report['verify_exit']=None; return
        d=json.loads(df.read_text()); report['decision']=d['status']; report['risk']=d['risk']
        if case=='approved':
            req=urllib.request.Request(os.environ['RG_URL']+'/api/v1/assessments/'+d['id']+'/approve',data=json.dumps({'justification':'AppSec reviewed CVE-2024-6387: exploit needs exposed sshd, not present in this workload (SEC-2207).'}).encode(),headers={'Authorization':'Bearer '+os.environ['RG_REVIEWER_KEY'],'Content-Type':'application/json'})
            with urllib.request.urlopen(req,timeout=5) as r: report['approval']=json.load(r)
        target=artifact
        if case=='tampered':
            target=output/'tampered.pyz'; target.write_bytes(artifact.read_bytes()+b'altered')
        report['verify_exit']=cli('verify',df,mf,'--artifact',target)
        if report['verify_exit']!=0: return
        # This is the actual deployment boundary. No launch on nonzero verification.
        if report['assess_exit']!=0 and case!='approved': raise RuntimeError('Unexpected approval state')
        serviceport=port()
        with process([sys.executable,str(target),'--port',str(serviceport)],output/'workload.log') as workload:
            report['deployed']=True
            report['health']=probe(f'http://127.0.0.1:{serviceport}/health',workload)
    if df.exists(): df.unlink()
    if (output/'workload.log').exists(): (output/'workload.log').unlink()
    if case=='unavailable': assess_and_deploy()
    else:
        with process([sys.executable,'-m','uvicorn','releaseguard.api:app','--host','127.0.0.1','--port',str(gateport)],output/'gate.log') as gate:
            probe(os.environ['RG_URL']+'/api/v1/health',gate); assess_and_deploy()
            # Capture actual audit and alerts from gate, without storing raw secret reports.
            for endpoint in ('audit','alerts'):
                req=urllib.request.Request(os.environ['RG_URL']+'/api/v1/'+endpoint,headers={'Authorization':'Bearer '+os.environ['RG_READER_KEY']})
                with urllib.request.urlopen(req,timeout=5) as r: (output/(endpoint+'.json')).write_text(json.dumps(json.load(r),indent=2))
    actual=(report['assess_exit'],report['verify_exit'],report['deployed']); report['passed']=actual==expected and (not report['deployed'] or report['health']['status']=='ok') and (report['deployed'] or not (output/'workload.log').exists())
    (output/'result.json').write_text(json.dumps(report,indent=2)); print(json.dumps(report,indent=2))
    if not report['passed']: raise SystemExit(1)
    return report

CASES=('allow','review','approved','block','missing','secret','tampered','unavailable')
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True)
    b=sub.add_parser('build'); b.add_argument('--artifact',type=Path,default=Path('build/checkout.pyz'))
    r=sub.add_parser('run'); r.add_argument('--case',choices=(*CASES,'all'),default='all'); r.add_argument('--artifact',type=Path,default=Path('build/checkout.pyz')); r.add_argument('--output',type=Path,default=Path('.pipeline'))
    a=p.parse_args()
    if a.cmd=='build': build(a.artifact); return
    cases=CASES if a.case=='all' else (a.case,)
    results=[run(c,a.artifact,a.output/c) for c in cases]
    (a.output/'summary.json').write_text(json.dumps(results,indent=2))
    print(f'{sum(r["passed"] for r in results)}/{len(results)} end-to-end scenarios passed')
if __name__=='__main__': main()
