from common import *

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==3460
s=(ROOT/'read_hardware_failure_logs_wsl.py').read_text()
s=s.replace("out=RUN/'failure-hardware'","out=RUN/'logs-optical-3460'")
assert "out=RUN/'logs-optical-3460'" in s
(ROOT/'read_optical_live_wsl.py').write_text(s,encoding='utf-8',newline='\n')
print(json.dumps({'live_log_reader':'read_optical_live_wsl.py','snapshot_atomic':False,'read_only':True}))
