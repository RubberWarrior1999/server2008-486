from common import *
import ast

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==11152
s=(ROOT/'read_ci_failure_wsl.py').read_text().replace("out=RUN/'failure-CI-3460'","out=RUN/'post-firstboot-rc3-11152'")
line=next(line for line in s.splitlines() if line.startswith('paths='));paths=ast.literal_eval(line[6:]);paths.append('/Windows/Panther/UnattendGC/setupact.log')
s=s.replace(line,'paths='+repr(paths))
(ROOT/'read_post_firstboot_wsl.py').write_text(s,encoding='utf-8',newline='\n')
print(json.dumps({'post_firstboot_readback_ready':True,'read_only':True}))
