"""Observe the resumed RC5 boot and capture failures without changing the VM."""
from common import *
import subprocess,time,shutil

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['ISO_revision']=='r13-rc5'
start=time.monotonic();scanned=False;milestones=set();last_apc=None
def run(script,args=None):return subprocess.run([sys.executable,str(ROOT/script),*(args or [])],capture_output=True,text=True,timeout=50)
while time.monotonic()-start<2400:
    cpu=run('read_cpu_control.py')
    if cpu.returncode:print(json.dumps({'event':'process_or_cpu_observation_ended','detail':cpu.stderr[-350:]}),flush=True);break
    control=json.loads((REPORTS/'runtime-cpu-control.json').read_text())
    if not scanned:
        scan=run('refresh_ram_scan.py')
        if scan.returncode==0:
            metadata=json.loads((REPORTS/'rc2-ram-scan.json').read_text())
            scanned=metadata['pid']==proof['pid']
    if scanned and control.get('kernel_base_hint'):
        result=run('observe_install.py')
        current=json.loads((REPORTS/'install-latest.json').read_text())
        if current.get('pid')==proof['pid'] and 'processes' in current:
            names=current['processes']
            for event,test in [('kernel',True),('services','services.exe' in names),('OOBE','msoobe.exe' in names),('licensing_service','SLsvc.exe' in names),('WinSAT','WinSAT.exe' in names),('logon_UI','LogonUI.exe' in names),('desktop_process','explorer.exe' in names),('error_reporting','WerFault.exe' in names)]:
                if test and event not in milestones:
                    milestones.add(event);print(json.dumps({'event':event,'utc':now(),'bugcheck':current['bugcheck']}),flush=True)
            if 'SLsvc.exe' in names:
                apc=run('read_process_work.py',['--name','SLsvc.exe'])
                if apc.returncode==0:
                    work=json.loads((REPORTS/'process-work.json').read_text())
                    fields=[{'tid':t['tid'],'state':t['state'],'kernel':t['kernel_APC_disable'],'special':t['special_APC_disable']} for p in work['processes'] for t in p.get('threads',[])]
                    if fields!=last_apc:print(json.dumps({'event':'SLsvc_APC_state','utc':now(),'threads':fields}),flush=True);last_apc=fields
                check=run('verify_runtime_ci_phase2.py')
                if check.returncode==0:
                    state=json.loads((REPORTS/'runtime-ci-phase2.json').read_text())
                    if state['native_callback_table_initialized'] and 'native_CI_initialized' not in milestones:
                        milestones.add('native_CI_initialized');print(json.dumps({'event':'native_CI_initialized','utc':now(),'globals':state['native_globals']}),flush=True)
            if any(current.get('bugcheck',[])):
                saved=run('watch_bugcheck.py');assert saved.returncode==0,saved.stderr
                cap=json.loads((REPORTS/'bugcheck-captured.json').read_text());assert cap['pid']==proof['pid'];folder=Path(cap['folder'])
                shutil.copyfile(ROOT/'r13-progress.json',folder/'progress.json')
                for name in ['runtime-ci-phase2.json','runtime-cpu-control.json','process-work.json']:
                    if (REPORTS/name).exists():shutil.copyfile(REPORTS/name,folder/name)
                print(json.dumps({'event':'bugcheck_captured','bugcheck':current['bugcheck'],'folder':str(folder)}),flush=True);break
            if 'LogonUI.exe' in names or 'explorer.exe' in names:
                print(json.dumps({'event':'interactive_logon_or_desktop_reached','utc':now()}),flush=True);break
    time.sleep(12)
else:print(json.dumps({'event':'bounded_observation_limit','seconds':2400}),flush=True)
