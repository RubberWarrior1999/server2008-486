from common import *

s=(ROOT/'read_checkpoint_wsl.py').read_text();a=s.index('paths=[');b=s.index('\nreport=',a)
paths=['/Windows/Panther/setupact.log','/Windows/Panther/setuperr.log','/Windows/Panther/UnattendGC/setupact.log','/Windows/Panther/UnattendGC/setuperr.log','/Windows/inf/setupapi.dev.log']
s=s[:a]+'paths='+repr(paths)+s[b:]
s=s.replace("out=RUN/'readback'","out=RUN/'logs-live-20261130-2326'")
(ROOT/'read_live_logs_wsl.py').write_text(s,encoding='utf-8',newline='\n')
