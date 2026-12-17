"""Preserve failed r9 disk, then exclusively create and fully verify empty r10 disk."""
from pathlib import Path
import hashlib,json,struct,subprocess
from datetime import datetime,timezone

RUN=Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'

def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    root=RUN.resolve(strict=True);source=(RUN/'disk.img').resolve(strict=True)
    backup=RUN/'disk-r9-copying-files-failed.img';report_path=RUN/'r10-empty-disk.json'
    # Exact named workspace targets only. No recursive moves/deletes.
    assert source.parent==root and source.name=='disk.img' and source.is_file() and not source.is_symlink()
    assert backup.parent.resolve()==root and not backup.exists() and not report_path.exists()
    emulator=RUN.parents[2]/'vista-overdrive-acpi/emulator-86box60-idefix/86Box.exe'
    guard=Path(__file__).with_name('Assert-TrialStopped.ps1')
    quote=lambda value:"'"+str(value).replace("'","''")+"'"
    command="$ErrorActionPreference='Stop'\n& "+quote(guard)+' -RunPath '+quote(RUN)+' -EmulatorPath '+quote(emulator)
    subprocess.run(['powershell.exe','-NoProfile','-Command',command],check=True)
    size=21474754560;assert source.stat().st_size==size
    record_path=RUN/'ejecucion.json';r=json.loads(record_path.read_text(encoding='utf-8-sig'))
    assert Path(r['disk']['path']).resolve()==source
    with source.open('rb') as f:mbr=f.read(512)
    source.rename(backup)
    with source.open('xb') as f:f.truncate(size)
    zero=bytes(1024*1024);hash_new=hashlib.sha256();checked=0
    with source.open('rb') as f:
        while block:=f.read(len(zero)):
            assert block==zero[:len(block)],checked
            checked+=len(block);hash_new.update(block)
    assert checked==size
    report={'generated_utc':datetime.now(timezone.utc).isoformat(),'status':'empty_disk_fully_verified',
        'failed_r9_disk':str(backup),'failed_r9_disk_sha256':digest(backup),'failed_r9_mbr_hex':mbr.hex(),
        'new_disk':str(source),'bytes':size,'all_zero_bytes_checked':checked,'new_disk_sha256':hash_new.hexdigest(),
        'previous_disk_preserved':True,'files_deleted':False,'geometry':'41610/16/63'}
    report_path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    r['status']='prepared';r['phase']='r10_empty_disk_prepared_media_verification_pending'
    r['disk']={**r['disk'],'signature':'00000000','empty_at_start_verified':True,
        'evidence':'r10-empty-disk.json: every byte checked zero before boot; r9 disk renamed and retained intact',
        'sha256_at_start':report['new_disk_sha256'],'prior_r9_backup':str(backup)}
    r['notes']='New fully zero-verified target for r10, same path/geometry; failed r9 target preserved intact. No VM started by this script.'
    record_path.write_text(json.dumps(r,indent=2),encoding='utf-8')
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
