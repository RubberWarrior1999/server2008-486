from common import *
s=(ROOT/'read_live_logs_wsl.py').read_text()
s=s.replace("vista-486-r13/checkpoint'","vista-486-r13/retry'")
s=s.replace("out=RUN/'logs-live-20261130-2326'","out=RUN/'failure-hardware'")
a=s.index('paths=[');b=s.index('\nreport=',a)
paths=['/Windows/Panther/setupact.log','/Windows/Panther/setuperr.log','/Windows/Panther/UnattendGC/setupact.log','/Windows/Panther/UnattendGC/setuperr.log','/Windows/INF/setupapi.dev.log','/Windows/Panther/diagerr.xml']
s=s[:a]+'paths='+repr(paths)+s[b:]
(ROOT/'read_hardware_failure_logs_wsl.py').write_text(s,encoding='utf-8',newline='\n')
