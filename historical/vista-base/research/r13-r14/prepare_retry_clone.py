from common import *

dest=ROOT/'retry';dest.mkdir(exist_ok=False)
s=(ROOT/'clone_checkpoint.py').read_text().replace("source=PLAN/'ejecuciones/20261128-I486-advanced-first/disk.img';target=ROOT/'checkpoint/disk.img'","source=ROOT/'checkpoint/disk.img';target=ROOT/'retry/disk.img'")
s=s.replace("report('checkpoint-cloned.json'","report('retry-cloned.json'")
(ROOT/'clone_retry.py').write_text(s,encoding='utf-8')
s=(ROOT/'read_checkpoint_wsl.py').read_text().replace("vista-486-r13/checkpoint'","vista-486-r13/retry'")
a=s.index('paths=[');b=s.index('\nreport=',a);s=s[:a]+"paths=['/Windows/System32/config/SYSTEM']"+s[b:]
(ROOT/'read_retry_hive_wsl.py').write_text(s,encoding='utf-8',newline='\n')
