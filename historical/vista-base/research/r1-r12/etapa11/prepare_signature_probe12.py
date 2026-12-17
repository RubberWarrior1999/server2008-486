"""Copy the stopped failed installation into a separate diagnostic VM."""
from pathlib import Path
import json,hashlib,subprocess,shutil,os
from datetime import datetime,timezone
RUN=Path(__file__).resolve().parents[2]/'ejecuciones/20261128-I486-advanced-first'
PROBE=RUN.parent/'20261129-r12-signature-probe'

def stopped():
    emulator=RUN.parents[2]/'vista-overdrive-acpi/emulator-86box60-idefix/86Box.exe'
    quote=lambda v:"'"+str(v).replace("'","''")+"'"
    cmd="$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process -Filter \"Name='86Box.exe'\" | Where-Object {$_.ExecutablePath -eq "+quote(emulator)+"}); if($p.Count){throw '86Box is still running; no copy may be patched'}"
    subprocess.run(['powershell.exe','-NoProfile','-Command',cmd],check=True)

def main():
    stopped();assert not PROBE.exists()
    source=(RUN/'disk.img').resolve(strict=True);assert source.parent==RUN.resolve() and not source.is_symlink()
    stat=source.stat();assert stat.st_size==21474754560
    PROBE.mkdir();target=PROBE/'disk.img';h=hashlib.sha256();count=0
    with source.open('rb') as src,target.open('xb') as dst:
        while block:=src.read(4*1024*1024):
            dst.write(block);h.update(block);count+=len(block)
        dst.flush();os.fsync(dst.fileno())
    assert count==stat.st_size
    print(json.dumps({'stage':'disk_copied','bytes':count}),flush=True)
    with target.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==h.hexdigest()
    assert source.stat().st_mtime_ns==stat.st_mtime_ns and source.stat().st_size==stat.st_size
    stopped()
    config=(RUN/'86box.cfg').read_text(encoding='utf-8-sig')
    assert 'Windows-Vista-SP2-x86-486-ACPI-r11.iso' in config and 'hdd_01_fn = disk.img' in config
    (PROBE/'86box.cfg').write_text(config,encoding='utf-8')
    shutil.copyfile(RUN/'86box_global.cfg',PROBE/'86box_global.cfg')
    (PROBE/'nvr').mkdir()
    for name in ['hot433a_v451pg.bin','hot433a_v451pg.nvr']:shutil.copyfile(RUN/'nvr'/name,PROBE/'nvr'/name)
    report={'generated_utc':datetime.now(timezone.utc).isoformat(),'status':'diagnostic_clone_verified',
        'source':str(source),'source_mtime_ns':stat.st_mtime_ns,'source_sha256':h.hexdigest(),
        'destination':str(target),'bytes':count,'copy_sha256':h.hexdigest(),
        'original_modified':False,'clone_not_clean_install':True,'guest_memory_patched':False,
        'clean_install_validated':False}
    (PROBE/'clone-preparation.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
