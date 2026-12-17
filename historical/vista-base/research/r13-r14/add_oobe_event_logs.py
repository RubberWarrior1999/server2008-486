from common import *
import ast

path=ROOT/'read_oobe_live_wsl.py';s=path.read_text(encoding='utf-8');line=next(line for line in s.splitlines() if line.startswith('paths='));paths=ast.literal_eval(line[6:])
for p in ['/Windows/System32/winevt/Logs/System.evtx','/Windows/System32/winevt/Logs/Application.evtx']:
    if p not in paths:paths.append(p)
path.write_text(s.replace(line,'paths='+repr(paths)),encoding='utf-8',newline='\n')
print(json.dumps({'read_only_event_log_paths_ready':True}))
