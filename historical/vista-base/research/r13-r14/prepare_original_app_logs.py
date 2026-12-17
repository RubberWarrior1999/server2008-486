"""Read more evidence from the preserved first-failure disk, without mounting."""
from common import *

s=(ROOT/'read_failure_logs_wsl.py').read_text()
s=s.replace("out=RUN/'failure-logs-20261130-2337'","out=RUN/'failure-app-evidence'")
line=next(line for line in s.splitlines() if line.startswith('paths='))
s=s.replace(line,"paths=['/Windows/System32/winevt/Logs/Application.evtx','/Windows/INF/setupapi.dev.log','/Windows/debug/NetSetup.LOG']")
s=s.replace("for path in ['/Windows/Minidump','/Windows','/Windows/INF']:","for path in ['/ProgramData/Microsoft/Windows/WER/ReportQueue','/ProgramData/Microsoft/Windows/WER/ReportArchive','/Windows/ServiceProfiles/LocalService/AppData/Local/CrashDumps']:")
(ROOT/'read_original_app_logs_wsl.py').write_text(s,encoding='utf-8',newline='\n')
print(json.dumps({'read_only_original_failure_evidence_script_ready':True}))
