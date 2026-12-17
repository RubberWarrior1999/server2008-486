from common import *
from kernel_progress import snapshot

folder=REPORTS/'unexpected-restart-paused';folder.mkdir(exist_ok=False)
first,proof=snapshot('r13');second,again=snapshot('r13');assert proof==again
assert len(first)==len(second)==256*1024*1024 and sha(first)==sha(second),'RAM changed despite UI pause'
target=folder/'guest-ram.bin';target.write_bytes(first)
progress=json.loads((ROOT/'r13-progress.json').read_text());(folder/'progress.json').write_text(json.dumps(progress,indent=2))
meta={'utc':now(),'pid':proof['pid'],'guest_RAM_only':True,'bytes':len(first),'sha256':sha(first),'two_reads_identical':True,'VM_paused_via_toolbar':True,'guest_or_host_memory_modified_by_capture':False,'source':'rc2-ram-scan.json host_ram_base, FACS verified','page_directory':progress['page_directory'],'kernel_base':progress['kernel_base']}
(folder/'capture.json').write_text(json.dumps(meta,indent=2));print(json.dumps(meta))
