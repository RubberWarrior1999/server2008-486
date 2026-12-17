"""Prepare a lightweight read-only log reader for the final OOBE observation."""
from common import *
import re
proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['ISO_revision']=='r13-rc5'
script=(ROOT/'read_oobe_live_wsl.py').read_text(encoding='utf-8')
line=next(line for line in script.splitlines() if line.startswith('paths='))
script=script.replace(line,"paths=['/Windows/Panther/UnattendGC/setupact.log','/Windows/Panther/UnattendGC/setuperr.log','/Windows/Performance/WinSAT/winsat.log']")
script,count=re.subn(r"(?m)^out=RUN/.+;out.mkdir\(exist_ok=True\)$",lambda _:f"out=RUN/'logs-final-{proof['pid']}';out.mkdir(exist_ok=True)",script);assert count==1
(ROOT/'read_final_oobe_wsl.py').write_text(script,encoding='utf-8',newline='\n')
print('Prepared the lightweight final OOBE reader')
