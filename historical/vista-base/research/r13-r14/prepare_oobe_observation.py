"""Observe OOBE completion without changing accounts or setup flags."""
from common import *
import ast

proof=json.loads((ROOT/'trial-process.json').read_text());assert proof['pid']==21440 and proof['ISO_revision']=='r13-rc3'
s=(ROOT/'read_rc3_live_wsl.py').read_text(encoding='utf-8').replace("out=RUN/'logs-rc3-11152'","out=RUN/'logs-oobe-21440'")
line=next(line for line in s.splitlines() if line.startswith('paths='));paths=ast.literal_eval(line[6:])
paths.extend(['/Windows/System32/config/SYSTEM','/Windows/System32/config/SOFTWARE'])
s=s.replace(line,'paths='+repr(paths));(ROOT/'read_oobe_live_wsl.py').write_text(s,encoding='utf-8',newline='\n')
state=json.loads((REPORTS/'continuation-state.json').read_text());state.update({'generated_utc':now(),'VM_pid':proof['pid'],'stage':'User completed account/password and Thank you manually; observing final OOBE tasks','user_completed_OOBE_UI_manually':True,'password_was_set_by_user':True,'OOBE_reached':True,'full_installation_complete':False,'live_logs':'retry/logs-oobe-21440','reset_monitor':'Not attached for this boot; prior firstboot reset capture preserved in rc3-normal-reboot.json','bugcheck_watch_session':26949})
report('continuation-state.json',state);print(json.dumps({'OOBE_UI_completed_by_user':True,'final_OOBE_tasks_pending':True}))
