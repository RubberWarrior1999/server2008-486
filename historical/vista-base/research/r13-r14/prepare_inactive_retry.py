"""Repeat native specialization after correcting the auxiliary active flag."""
from prepare_media import *
from guest_hive import Hive
import ctypes as C
from ctypes import wintypes as W

def main():
    proof=json.loads((ROOT/'trial-process.json').read_text())
    api=C.WinDLL('kernel32',use_last_error=True)
    api.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];api.OpenProcess.restype=W.HANDLE
    api.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];api.CloseHandle.argtypes=[W.HANDLE]
    handle=api.OpenProcess(0x1000,False,proof['pid'])
    if handle:
        code=W.DWORD()
        try:assert api.GetExitCodeProcess(handle,C.byref(code)) and code.value!=259
        finally:api.CloseHandle(handle)
    source=ROOT/'retry/readback-inactive-helper/p1-0-SYSTEM'
    target=ROOT/'hives/retry-inactive-SYSTEM';assert not target.exists()
    assert digest(source)=='e14c185bfaf6b1ff857656547c2bc18deb738ba1db31b195c95d7d9afbaea112'
    with Hive(source) as h:
        key='Setup\\Status\\ChildCompletion';kind,data=h.get(key,'setup.exe')
        before=int.from_bytes(data,'little');assert kind==4 and before==1
        h.put(key,'setup.exe',4,(0).to_bytes(4,'little'))
        phase_key='Setup\\Status\\SysprepStatus'
        kind,data=h.get(phase_key,'GeneralizationState');assert kind==4 and int.from_bytes(data,'little')==6
        # The failed specialization records state 6. Restore its pre-attempt state 4 to rerun it.
        h.put(phase_key,'GeneralizationState',4,(4).to_bytes(4,'little'))
        for k,n,v in [('Setup','SystemSetupInProgress',1),('Setup','OOBEInProgress',1),('Setup','SetupPhase',4),('Setup','SetupType',2)]:
            kind,data=h.get(k,n);assert kind==4 and int.from_bytes(data,'little')==v
        for control in h.children(''):
            if control.startswith('ControlSet'):
                kind,data=h.get(control+'\\Control\\CrashControl','AutoReboot')
                assert kind==4 and int.from_bytes(data,'little')==0
        h.save(target)
    with Hive(target) as h:assert int.from_bytes(h.get(key,'setup.exe')[1],'little')==0
    result={'source_sha256':digest(source),'sha256':digest(target),'edits':[{'key':key,'value':'setup.exe','before':1,'after':0},{'key':phase_key,'value':'GeneralizationState','before':6,'after':4}], 'setup_completion_forced':False,'setup_phase_unchanged':True,'specialization_restored_to_pre_attempt_state':True,'accounts_and_credentials_unchanged':True,'prior_vm_stopped_pid':proof['pid']}
    report('retry-inactive-hive.json',result)
    (ROOT/'retry-inactive-plan.json').write_text(json.dumps({'writes':[{'guest_path':'/Windows/System32/config/SYSTEM','source':str(target),'sha256':digest(target),'expected_old_sha256':digest(source)}]},indent=2),encoding='utf-8')
    s=(ROOT/'apply_retry_wsl.py').read_text(encoding='utf-8')
    s=s.replace("output=ROOT/'reports/retry-applied.json'","output=ROOT/'reports/retry-inactive-applied.json'")
    s=s.replace("    assert digest(disk)==clone['destination_sha256']", "    stopped=json.loads((ROOT/'reports/retry-inactive-hive.json').read_text());assert stopped['prior_vm_stopped_pid']==json.loads((ROOT/'trial-process.json').read_text())['pid']\n    # This copy has run since cloning: admit the exact current hive below, not the obsolete whole-disk hash.")
    s=s.replace("ROOT/'retry-plan.json'","ROOT/'retry-inactive-plan.json'")
    s=s.replace("name+'.before-r13-retry'","name+'.before-r13-inactive'")
    (ROOT/'apply_inactive_retry_wsl.py').write_text(s,encoding='utf-8',newline='\n')
    meta=json.loads((REPORTS/'inactive-helper.json').read_text())
    meta.pop('Windows_system_partition_remains_the_active_OS_partition',None)
    meta['purpose']='Keep auxiliary FAT partition inactive so Windows can select the active OS partition; runtime confirmation pending.'
    report('inactive-helper.json',meta)
    print(json.dumps(result))

if __name__=='__main__':main()
