"""Select the prepared helper after the inactive-only trial was stopped."""
from prepare_media import *
import shutil

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==8772
report('inactive-trial-operator-stop.json',{'utc':now(),'pid':proof['pid'],'reason':'Correct BIOS disk identity confirmed by exact Vista code and ArcName links','spontaneous_reset':False,'stop_was_operator_initiated':True,'original_checkpoint_modified':False})
(REPORTS/'arc-names-inactive-8772.json').write_bytes((REPORTS/'arc-names.json').read_bytes())
cfg=ROOT/'retry/86box.cfg';backup=ROOT/'retry/86box.before-mapped-helper.cfg';assert not backup.exists()
shutil.copyfile(cfg,backup);text=cfg.read_text();needle='hdd_01_fn = boot-acpi-inactive.img';assert text.count(needle)==1
meta=json.loads((REPORTS/'mapped-helper.json').read_text());assert digest(meta['path'])==meta['sha256']
cfg.write_text(text.replace(needle,'hdd_01_fn = boot-acpi-mapped.img'))
s=(ROOT/'read_inactive_retry_hive_wsl.py').read_text().replace("out=RUN/'readback-inactive-helper'","out=RUN/'readback-mapped-helper'")
(ROOT/'read_mapped_retry_hive_wsl.py').write_text(s,encoding='utf-8',newline='\n')
print(json.dumps({'mapped_helper_selected':True,'guest_disk_not_modified_by_this_script':True}))
