"""Include the component logger selected by Vista's own current Setup log."""
from common import *
import ast

path=ROOT/'read_rc3_live_wsl.py';s=path.read_text(encoding='utf-8')
line=next(line for line in s.splitlines() if line.startswith('paths='));paths=ast.literal_eval(line[len('paths='):])
for extra in ['/Windows/Logs/CBS/CBS.log','/Windows/winsxs/x86_microsoft-windows-servicingstack_31bf3856ad364e35_6.0.6002.18005_none_0b4ada54c46c45b0/csi_logs.txt']:
    if extra not in paths:paths.append(extra)
path.write_text(s.replace(line,'paths='+repr(paths)),encoding='utf-8',newline='\n')
print(json.dumps({'read_only_log_paths':len(paths),'CBS_component_logs_added':True}))
