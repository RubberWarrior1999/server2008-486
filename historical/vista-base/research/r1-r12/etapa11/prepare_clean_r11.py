"""Preserve the stopped r10 disk and fully verify a fresh r11 target."""
from pathlib import Path
import hashlib,json,subprocess
from datetime import datetime,timezone

RUN=Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'

def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    root=RUN.resolve(strict=True);source=(RUN/'disk.img').resolve(strict=True)
    backup=RUN/'disk-r10-boot-servicing-failed.img';report_path=RUN/'r11-empty-disk.json'
    assert source.parent==root and source.name=='disk.img' and source.is_file() and not source.is_symlink()
    assert backup.parent.resolve()==root and not backup.exists() and not report_path.exists()
    emulator=RUN.parents[2]/'vista-overdrive-acpi/emulator-86box60-idefix/86Box.exe'
    guard=Path(__file__).with_name('Assert-TrialStopped.ps1')
    quote=lambda value:"'"+str(value).replace("'","''")+"'"
    command="$ErrorActionPreference='Stop'\n& "+quote(guard)+' -RunPath '+quote(RUN)+' -EmulatorPath '+quote(emulator)
    subprocess.run(['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-Command',command],check=True)
    size=21474754560;assert source.stat().st_size==size
    record_path=RUN/'ejecucion.json';r=json.loads(record_path.read_text(encoding='utf-8-sig'))
    assert r['active_revision']=='r10' and Path(r['disk']['path']).resolve()==source
    media=json.loads((RUN/'media-r11-integration.json').read_text())
    assert media['status']=='candidate_r11_integrated_and_verified'
    assert digest(Path(media['output_iso']))==media['output_sha256']
    old_hash=digest(source)
    with source.open('rb') as f:mbr=f.read(512)
    # Check the stopped condition again immediately before either file operation.
    subprocess.run(['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-Command',command],check=True)
    source.rename(backup)
    with source.open('xb') as f:f.truncate(size)
    zero=bytes(1024*1024);new_hash=hashlib.sha256();checked=0
    with source.open('rb') as f:
        while block:=f.read(len(zero)):
            assert block==zero[:len(block)],checked
            checked+=len(block);new_hash.update(block)
    assert checked==size and backup.stat().st_size==size
    report={'generated_utc':datetime.now(timezone.utc).isoformat(),'status':'empty_disk_fully_verified',
        'failed_r10_disk':str(backup),'failed_r10_disk_sha256':old_hash,'failed_r10_mbr_hex':mbr.hex(),
        'new_disk':str(source),'bytes':size,'all_zero_bytes_checked':checked,'new_disk_sha256':new_hash.hexdigest(),
        'previous_disk_preserved':True,'files_deleted':False,'geometry':'41610/16/63'}
    report_path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    archive=RUN/'ejecucion-r10-result.json';prior=json.loads(archive.read_text())
    assert prior['active_revision']=='r10'
    prior['disk']['path']=str(backup)
    prior['disk']['sha256_when_preserved']=old_hash
    prior['status']='setup_failed_stopped_by_user'
    for failure in prior['later_failures']:
        if failure.get('revision')=='r10':
            failure['vm_preserved_open']=False;failure['closed_by_user_after_evidence']=True
    archive.write_text(json.dumps(prior,indent=2),encoding='utf-8')
    r['status']='prepared';r['phase']='r11_empty_disk_prepared'
    r['disk']={**r['disk'],'signature':'00000000','empty_at_start_verified':True,
        'evidence':'r11-empty-disk.json: every byte checked zero before boot; r10 disk retained intact',
        'sha256_at_start':report['new_disk_sha256'],'prior_r10_backup':str(backup)}
    r['active_revision']='r11';r['current_trial_pid']=None;r['current_trial_started_utc']=None
    r['runtime_evidence_r11']={'disk_fully_zero_verified_before_boot':True,'clean_install_pass':False}
    r['notes']='Fresh fully zero-verified r11 target; failed r10 disk preserved. No VM started by this script.'
    record_path.write_text(json.dumps(r,indent=2),encoding='utf-8')
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
