from common import *
s=(ROOT/'read_live_logs_wsl.py').read_text();s=s.replace("out=RUN/'logs-live-20261130-2326'","out=RUN/'failure-logs-20261130-2337'")
a=s.index('paths=[');b=s.index('\nreport=',a)
paths=['/Windows/Panther/setupact.log','/Windows/Panther/setuperr.log','/Windows/Panther/UnattendGC/setupact.log','/Windows/Panther/UnattendGC/setuperr.log','/Windows/System32/config/SYSTEM','/Windows/System32/config/SOFTWARE','/Windows/System32/winevt/Logs/System.evtx','/Windows/System32/winevt/Logs/Setup.evtx']
s=s[:a]+'paths='+repr(paths)+s[b:]
needle='        for n,path in enumerate(paths):'
extra="""        for path in ['/Windows/Minidump','/Windows','/Windows/INF']:
            result=subprocess.run([str(tools/'bin/ntfsls'),'-l','-p',path,loop],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
            (out/('listing-'+path.rsplit('/',1)[-1]+'.txt')).write_bytes(result.stdout+result.stderr)
"""
s=s.replace(needle,extra+needle)
(ROOT/'read_failure_logs_wsl.py').write_text(s,encoding='utf-8',newline='\n')
