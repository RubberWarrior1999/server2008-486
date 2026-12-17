"""Configure isolated Vista checkpoint with the CPU lacking CPUID."""
from prepare_media import *
import shutil,re

def main():
    original=PLAN/'ejecuciones/20261128-I486-advanced-first';trial=ROOT/'checkpoint'
    assert json.loads((REPORTS/'checkpoint-applied.json').read_text())['readback_verified']
    assert not (trial/'86box.cfg').exists()
    shutil.copytree(original/'nvr',trial/'nvr')
    for name in ('86box_global.cfg',):
        if (original/name).exists():shutil.copyfile(original/name,trial/name)
    text=(original/'86box.cfg').read_text()
    changes={'cpu_family':'i486sx2','cpu_multi':'2','cpu_speed':'66666666','fpu_type':'487sx',
        'cdrom_01_image_path':str(WORKSPACE/'Windows-Vista-SP2-x86-486-ACPI-r13.iso').replace('\\','/')}
    for key,value in changes.items():
        text,n=re.subn(r'(?m)^'+re.escape(key)+r' = .*$',key+' = '+value,text);assert n==1
    (trial/'86box.cfg').write_text(text)
    report('trial-config.json',{'path':str(trial/'86box.cfg'),'sha256':digest(trial/'86box.cfg'),'CPU':'486 SX2/487SX, 66.7 MHz, no CPUID','interpreter':True,'source_disk_modified':False,'boot_validated':False})

if __name__=='__main__':main()
