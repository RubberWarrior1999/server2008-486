"""Point read-only disk log readers at the explicitly recorded active trial."""
from common import *
import re

proof=json.loads((ROOT/'trial-process.json').read_text());trial=Path(proof['trial_dir']).resolve()
assert trial in [(ROOT/name).resolve() for name in ['retry','trial-rc4','trial-apc-trace','trial-rc5']]
text=(ROOT/'read_oobe_live_wsl.py').read_text(encoding='utf-8')
wsl='/mnt/c'+str(trial)[2:].replace('\\','/')
text,count=re.subn(r"(?m)^RUN=Path\(.+\)$",lambda _:f'RUN=Path({wsl!r})',text);assert count==1
text,count=re.subn(r"(?m)^out=RUN/.+;out.mkdir\(exist_ok=True\)$",lambda _:f"out=RUN/'logs-oobe-{proof['pid']}';out.mkdir(exist_ok=True)",text);assert count==1
(ROOT/'read_oobe_live_wsl.py').write_text(text,encoding='utf-8',newline='\n')
print(json.dumps({'active_pid':proof['pid'],'disk':str(trial/'disk.img'),'read_only':True}))
