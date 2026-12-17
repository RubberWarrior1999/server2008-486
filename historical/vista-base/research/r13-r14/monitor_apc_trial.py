"""Bounded read-only observation of the diagnostic boot, with fault capture."""
from common import *
import subprocess,time,shutil

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['ISO_revision']=='r13-rc4-apc-trace'
start=time.monotonic();last=None;kernel_seen=False
def run(script):
    return subprocess.run([sys.executable,str(ROOT/script)],capture_output=True,text=True,timeout=45)
while time.monotonic()-start<1800:
    observation=run('observe_install.py')
    path=REPORTS/'install-latest.json'
    if observation.returncode==0 and path.exists():
        current=json.loads(path.read_text())
        if current.get('pid')==proof['pid'] and 'processes' in current:
            if not kernel_seen:
                kernel_seen=True;print(json.dumps({'event':'kernel_reached','pid':proof['pid']}),flush=True)
            trace=run('read_apc_trace.py')
            if trace.returncode==0:
                result=json.loads((REPORTS/'apc-trace-latest.json').read_text())
                summary=result['threads']
                material=json.dumps(summary)
                if material!=last:
                    print(json.dumps({'event':'APC_trace_changed','utc':now(),'threads':summary,'bugcheck':current['bugcheck']}),flush=True);last=material
            if any(current.get('bugcheck',[])):
                captured=run('watch_bugcheck.py');assert captured.returncode==0,captured.stderr
                cap=json.loads((REPORTS/'bugcheck-captured.json').read_text());assert cap['pid']==proof['pid']
                folder=Path(cap['folder']);shutil.copyfile(ROOT/'r13-progress.json',folder/'progress.json')
                for name in ['apc-trace-latest.json','apc-trace-kernel.json','runtime-cpu-control.json']:
                    if (REPORTS/name).exists():shutil.copyfile(REPORTS/name,folder/name)
                print(json.dumps({'event':'bugcheck_captured','folder':str(folder),'bugcheck':current['bugcheck'],'trace':str(folder/'apc-trace-latest.json')}),flush=True)
                break
    time.sleep(8)
else:print(json.dumps({'event':'observation_time_limit','seconds':1800}),flush=True)
