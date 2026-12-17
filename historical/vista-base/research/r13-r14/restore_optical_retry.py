"""Return to the optical path that previously passed SPBCD, without helpers."""
from prepare_media import *
import shutil

trial=ROOT/'retry';cfg=trial/'86box.cfg';backup=trial/'86box.before-optical-return.cfg';assert not backup.exists()
shutil.copyfile(cfg,backup)
original=(trial/'86box.before-auto-boot.cfg').read_text()
assert 'hdd_01_fn = disk.img' in original and 'hdd_02_fn' not in original
cfg.write_text(original)
(REPORTS/'arc-names-mapped-14452.json').write_bytes((REPORTS/'arc-names.json').read_bytes())
meta=json.loads((REPORTS/'mapped-helper.json').read_text())
meta.update({'boot_runtime_validated':True,'runtime_validated':False,'OS_as_BIOS_disk_0_validated':False,'result':'ArcName rdisk(0) remained Harddisk0; VPB identifies Fastfat serial 0x486 there, NTFS serial 0x900045e2 on Harddisk1. Operator stopped before specialization; returned to optical boot.'})
report('mapped-helper.json',meta)
state=json.loads((REPORTS/'continuation-state.json').read_text())
state.update({'generated_utc':now(),'stage':'Returning to validated optical ACPI boot with only Vista HDD; no helper connected','helper_correction':'Helper tests rejected for current installation path; inactive flag and GRUB map did not yield correct native disk identity','mapped_arc_names':'arc-names-mapped-14452.json','operator_stop':'operator-stop-14452.json','full_installation_complete':False})
report('continuation-state.json',state)
print(json.dumps({'optical_ACPI_path_restored':True,'helper_HDDs_connected':0,'guest_disk_modified':False}))
