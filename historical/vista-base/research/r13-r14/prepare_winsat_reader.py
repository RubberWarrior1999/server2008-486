"""Create a private read-only WinSAT log reader from the checked loop reader."""
from common import *
import re
proof=json.loads((ROOT/'trial-process.json').read_text())
script = (ROOT/'read_oobe_live_wsl.py').read_text(encoding='utf-8')
script,count=re.subn(r"(?m)^out=RUN/.+;out.mkdir\(exist_ok=True\)$",lambda _:f"out=RUN/'logs-winsat-{proof['pid']}';out.mkdir(exist_ok=True)",script);assert count==1
line = next(line for line in script.splitlines() if line.startswith('paths='))
script = script.replace(line, "paths=['/Windows/Performance/WinSAT/winsat.log']")
insert = """        for path in ['/Windows/Performance/WinSAT', '/Windows/Performance/WinSAT/DataStore']:
            listing=subprocess.run([str(tools/'bin/ntfsls'),'-l','-p',path,loop],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
            row.setdefault('directories',[]).append({'path':path,'exit_code':listing.returncode,'listing':listing.stdout.decode(errors='replace'),'stderr':listing.stderr.decode(errors='replace')})
            print(json.dumps(row['directories'][-1]),flush=True)
"""
script = script.replace('        for n,path in enumerate(paths):', insert+'        for n,path in enumerate(paths):')
(ROOT/'read_winsat_live_wsl.py').write_text(script, encoding='utf-8', newline='\n')
print('Prepared read-only WinSAT reader')
