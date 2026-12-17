"""Observe mandatory OOBE tasks and WinSAT through the first interactive session."""
from common import *
import subprocess,time,shutil,argparse

parser=argparse.ArgumentParser()
parser.add_argument('--desktop',action='store_true',help='Continue past LogonUI until explorer starts')
args=parser.parse_args()

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['ISO_revision']=='r13-rc5'
trial=Path(proof['trial_dir']);folder=trial/f"logs-final-{proof['pid']}"
start=time.monotonic();last_names=None;last_milestone=None;last_logs=0
def run(script,args=None):return subprocess.run([sys.executable,str(ROOT/script),*(args or [])],capture_output=True,text=True,timeout=55)
def decode(path):
    data=path.read_bytes()
    return data.decode('utf-16') if data.startswith(b'\xff\xfe') else data.decode('utf-8',errors='replace')
while time.monotonic()-start<5400:
    observed=run('observe_install.py')
    if observed.returncode:print(json.dumps({'event':'observation_error','detail':observed.stderr[-300:]}),flush=True);break
    current=json.loads((REPORTS/'install-latest.json').read_text());assert current['pid']==proof['pid']
    names=current['processes'];selected=tuple(n for n in names if n in ['msoobe.exe','WinSAT.exe','WerFault.exe','LogonUI.exe','userinit.exe','explorer.exe'])
    if selected!=last_names:
        print(json.dumps({'utc':now(),'event':'OOBE_process_change','processes':selected,'bugcheck':current['bugcheck']}),flush=True);last_names=selected
    if time.monotonic()-last_logs>=60:
        log_command=['wsl','-u','root','--','python3','/mnt/c/Users/user/Downloads/vista-486-r13/read_final_oobe_wsl.py']
        logs=subprocess.run(log_command,capture_output=True,text=True,timeout=160)
        last_logs=time.monotonic()
        if logs.returncode:print(json.dumps({'event':'live_log_copy_deferred','detail':logs.stderr[-250:]}),flush=True)
        else:
            oobe=decode(folder/'p1-0-setupact.log')
            relevant=[line for line in oobe.splitlines() if any(t in line.lower() for t in ['mandatory tasks','exiting','winsat','oobe complete'])]
            milestone=relevant[-1] if relevant else ''
            if milestone!=last_milestone:print(json.dumps({'utc':now(),'event':'OOBE_milestone','message':milestone}),flush=True);last_milestone=milestone
    if any(current['bugcheck']):
        saved=run('watch_bugcheck.py');assert saved.returncode==0,saved.stderr
        cap=json.loads((REPORTS/'bugcheck-captured.json').read_text());dest=Path(cap['folder'])
        shutil.copyfile(ROOT/'r13-progress.json',dest/'progress.json')
        print(json.dumps({'event':'bugcheck_captured','bugcheck':current['bugcheck'],'folder':str(dest)}),flush=True);break
    report('final-oobe-status.json',{'utc':now(),'VM_pid':proof['pid'],'processes':selected,'bugcheck':current['bugcheck'],'latest_milestone':last_milestone,'active':True})
    # LogonUI can coexist with WinSAT during OOBE; it is not a final-session signal then.
    if not any(n in names for n in ['msoobe.exe','WinSAT.exe','oobeldr.exe','windeploy.exe']) and any(n in names for n in (['explorer.exe'] if args.desktop else ['LogonUI.exe','explorer.exe'])):
        report('final-oobe-status.json',{'utc':now(),'VM_pid':proof['pid'],'processes':selected,'bugcheck':current['bugcheck'],'latest_milestone':last_milestone,'active':False,'reason':'interactive_session_reached'})
        print(json.dumps({'event':'interactive_session_reached','utc':now(),'processes':selected}),flush=True);break
    time.sleep(20)
else:print(json.dumps({'event':'bounded_observation_limit','seconds':5400}),flush=True)
