from prepare_media import *
import shutil

trial=ROOT/'retry';source=trial/'boot-acpi.img';out=trial/'boot-acpi-inactive.img'
raw=source.read_bytes();assert raw[446]==128 and not out.exists()
data=bytearray(raw);data[446]=0;out.write_bytes(data)
assert sum(a!=b for a,b in zip(raw,data))==1
cfg=trial/'86box.cfg';backup=trial/'86box.before-inactive-helper.cfg';assert not backup.exists();shutil.copyfile(cfg,backup)
text=cfg.read_text();assert text.count('hdd_01_fn = boot-acpi.img')==1;text=text.replace('hdd_01_fn = boot-acpi.img','hdd_01_fn = boot-acpi-inactive.img');cfg.write_text(text)
report('inactive-helper.json',{'source_sha256':sha(raw),'path':str(out),'sha256':sha(data),'changed_offset':446,'before':128,'after':0,'only_one_byte_changed':True,'GRUB_MBR_code_and_core_and_FAT_payloads_unchanged':True,'Windows_system_partition_remains_the_active_OS_partition':True,'runtime_validated':False})
s=(ROOT/'read_retry_hive_wsl.py').read_text().replace("out=RUN/'readback'","out=RUN/'readback-inactive-helper'")
(ROOT/'read_inactive_retry_hive_wsl.py').write_text(s,encoding='utf-8',newline='\n')
