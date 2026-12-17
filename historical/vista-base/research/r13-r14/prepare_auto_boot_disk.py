"""Use the tested ACPI boot path as a small first IDE disk; OS disk unchanged."""
from prepare_media import *
import re,shutil
sys.path.insert(0,str(WORKSPACE/'windows7-overdrive-acpi'))
from fat_image import FatImage,expand_root_image

def main():
    trial=ROOT/'retry';cfg=trial/'86box.cfg';source=ROOT/'bin/ACPIBOOT-no-cr4.img'
    f=FatImage(source);roots={r['path']:f.read(r['path']) for r in f.list()}
    before=bytes(f.data[:1048576]);expand_root_image(f,128*1024*1024)
    target=trial/'boot-acpi.img';f.save_new(target)
    check=FatImage(target)
    for path,data in roots.items():assert check.read(path)==data
    assert check.data[:446]==before[:446] and check.data[512:1048576]==before[512:]
    backup=trial/'86box.before-auto-boot.cfg';assert not backup.exists();shutil.copyfile(cfg,backup)
    text=cfg.read_text()
    a=text.index('[Hard disks]');b=text.index('\n[',a+1)
    text=text[:a]+'''[Hard disks]
hdd_01_fn = boot-acpi.img
hdd_01_ide_channel = 0:0
hdd_01_parameters = 32, 16, 512, 0, ide
hdd_01_speed = ramdisk
hdd_02_fn = disk.img
hdd_02_ide_channel = 0:1
hdd_02_parameters = 63, 16, 41610, 0, ide
hdd_02_speed = ramdisk
'''+text[b:]
    cfg.write_text(text)
    report('automatic-ACPI-boot.json',{'path':str(target),'sha256':digest(target),'bytes':target.stat().st_size,'source':str(source),'source_sha256':digest(source),'boot_core_and_root_payloads_unchanged':True,'target_OS_disk_modified':False,'configuration_backup':str(backup),'purpose':'Automatic same ACPI boot path through first HDD; eliminates ATAPI keypress dependency during unattended VM restarts','physical_hardware_or_ISO_boot_policy_changed':False})
    print(json.dumps({'ACPI_boot_disk_bytes':target.stat().st_size,'OS_disk_modified':False}))

if __name__=='__main__':main()
