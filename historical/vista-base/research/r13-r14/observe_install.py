"""Compact synchronous observation of the owned Vista installation."""
from common import *
import subprocess

def main():
    old=json.loads((ROOT/'r13-progress.json').read_text()) if (ROOT/'r13-progress.json').exists() else {}
    for script in ('read_cpu_control.py','kernel_progress.py'):
        args=[sys.executable,str(ROOT/script)]+(['--kernel'] if script=='read_cpu_control.py' else [])
        p=subprocess.run(args,capture_output=True,text=True,timeout=40)
        if p.returncode:
            print(json.dumps({'stage':'transition_or_diagnostic_error','script':script,'detail':p.stderr[-600:]}));return
        if script=='read_cpu_control.py':
            control=json.loads((REPORTS/'runtime-cpu-control.json').read_text())
            if not control.get('kernel_base_hint'):
                print(json.dumps({'stage':'boot_transition','pc':control['pc'],'paging':control['paging_enabled']}));return
    d=json.loads((ROOT/'r13-progress.json').read_text())
    if old.get('pid')!=d['pid']:old={}
    prior={p['pid']:p for p in old.get('processes',[])}
    changes=[p['name'] for p in d['processes'] if p['pid'] not in prior]
    removed=[p['name'] for p in old.get('processes',[]) if p['pid'] not in {x['pid'] for x in d['processes']}]
    out={'utc':d['observed_utc'],'pid':d['pid'],'processes':[p['name'] for p in d['processes']], 'started':changes,'finished':removed,'bugcheck':d['bugcheck_data'],'free_pages':d['runtime_counters']['MmAvailablePages'],'ticks':d['runtime_counters']['KeTickCount'],'ci_enabled':d['ci_enabled']}
    report('install-latest.json',out);print(json.dumps(out),flush=True)

if __name__=='__main__':main()
