from common import *

paths=['/Windows/System32/config/SYSTEM','/Windows/System32/config/SOFTWARE','/Windows/Panther/setupact.log','/Windows/Panther/setuperr.log','/Windows/System32/winevt/Logs/System.evtx','/Windows/System32/winevt/Logs/Application.evtx','/Boot/BCD','/Windows/System32/ci.dll','/Windows/winsxs/x86_microsoft-windows-codeintegrity_31bf3856ad364e35_6.0.6002.18005_none_a2636a4a01e1af92/ci.dll']
s=(ROOT/'read_failure_logs_wsl.py').read_text()
s=s.replace("vista-486-r13/checkpoint'","vista-486-r13/retry'").replace("out=RUN/'failure-logs-20261130-2337'","out=RUN/'failure-CI-3460'")
line=next(line for line in s.splitlines() if line.startswith('paths='));s=s.replace(line,'paths='+repr(paths))
(ROOT/'read_ci_failure_wsl.py').write_text(s,encoding='utf-8',newline='\n')
print(json.dumps({'read_only_guest_failure_capture_ready':True,'paths':len(paths)}))
