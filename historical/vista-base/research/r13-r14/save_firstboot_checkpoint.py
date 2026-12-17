"""Preserve the naturally completed first boot before starting OOBE."""
from prepare_media import *
from guest_hive import Hive
import shutil,ctypes as C,re
from ctypes import wintypes as W

def main():
    proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==11152
    k=C.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];k.CloseHandle.argtypes=[W.HANDLE]
    h=k.OpenProcess(0x1000,False,proof['pid'])
    if h:
        code=W.DWORD()
        try:assert k.GetExitCodeProcess(h,C.byref(code)) and code.value!=259,'Prior VM must be stopped'
        finally:k.CloseHandle(h)
    source_dir=ROOT/'retry/post-firstboot-rc3-11152'
    with Hive(source_dir/'p1-0-SYSTEM') as hive:
        for key,name,value in [('Setup\\Status\\ChildCompletion','setup.exe',3),('Setup\\Status\\SysprepStatus','GeneralizationState',7),('Setup','SystemSetupInProgress',0),('Setup','OOBEInProgress',1)]:
            kind,data=hive.get(key,name);assert kind==4 and int.from_bytes(data,'little')==value
    source=ROOT/'retry/disk.img';assert source.stat().st_size==21474754560
    target_dir=ROOT/'checkpoints/rc3-firstboot-complete';assert not target_dir.exists();target_dir.mkdir(parents=True)
    target=target_dir/'disk.img'
    print(json.dumps({'phase':'copying_closed_disk','bytes':source.stat().st_size}),flush=True);shutil.copyfile(source,target)
    assert target.stat().st_size==source.stat().st_size
    print(json.dumps({'phase':'verifying_source_sha256'}),flush=True);source_sha=digest(source)
    print(json.dumps({'phase':'verifying_checkpoint_sha256'}),flush=True);assert digest(target)==source_sha
    cfg=(ROOT/'retry/86box.cfg').read_text();release=json.loads((REPORTS/'iso-rc3.json').read_text())
    cfg,count=re.subn(r'(?m)^cdrom_01_image_path = .*$',lambda _: 'cdrom_01_image_path = '+release['path'].replace('\\','/'),cfg);assert count==1
    (target_dir/'86box.cfg').write_text(cfg)
    shutil.copyfile(ROOT/'retry/86box_global.cfg',target_dir/'86box_global.cfg');shutil.copytree(ROOT/'retry/nvr',target_dir/'nvr')
    result={'utc':now(),'source':str(source),'path':str(target),'sha256':source_sha,'bytes':target.stat().st_size,'source_and_checkpoint_bytes_verified':True,'source_disk_modified':False,'native_setup_child_completion':3,'native_generalization_state':7,'SystemSetupInProgress':0,'OOBEInProgress':1,'OOBE_reached':False,'full_installation_complete':False,'evidence_directory':str(source_dir)}
    report('rc3-firstboot-checkpoint.json',result)
    reset=REPORTS/'next-reset-1796098696'
    report('rc3-normal-reboot.json',{'utc':now(),'VM_pid':11152,'Setup_exit_status':0,'WinDeploy_exit_status':0,'reboot_requested_by_WinDeploy':True,'completion_flags_changed_by_Windows':True,'CPU_pc':'0x8142018f','reset_command_AL':'0xfe','reset_port_DX':'0x64','guest_RAM_path':str(reset/'guest-ram-before-reset.bin'),'guest_RAM_bytes':268435456,'guest_RAM_sha256':digest(reset/'guest-ram-before-reset.bin'),'CPU_sample_sha256':digest(reset/'cpu-before-reset.bin'),'emulator_closed_after_debugger_capture':True,'emulator_exit_cause_not_proven':True,'not_a_guest_BSOD_in_this_snapshot':True})
    state=json.loads((REPORTS/'continuation-state.json').read_text());state.update({'generated_utc':now(),'stage':'First boot completed naturally, checkpoint preserved, ready to restart same VM toward OOBE','firstboot_complete':True,'firstboot_checkpoint':'rc3-firstboot-checkpoint.json','normal_reboot_evidence':'rc3-normal-reboot.json','full_installation_complete':False})
    report('continuation-state.json',state);print(json.dumps(result),flush=True)

if __name__=='__main__':main()
