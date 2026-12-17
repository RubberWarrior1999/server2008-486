from common import *
import shutil

source=PLAN/'implementacion/etapa11/read_setup_wait9.py'
cache=PLAN/'ejecuciones/20261128-I486-advanced-first/vista-wait-types.json'
shutil.copyfile(cache,ROOT/'vista-wait-types.json')
s=source.read_text();s=s[:s.index("target=next((s for s in cpu")]
s=s.replace('from common import PLAN,utc_now','from common import *')
s=s.replace('from vista_wait_types import load',"def load():return json.loads((ROOT/'vista-wait-types.json').read_text())")
s=s.replace("snapshot('r9')","snapshot('r13')").replace("RUN/'r9-progress.json'","ROOT/'r13-progress.json'")
s=s.replace("r['name']=='setup.exe'","r['name']=='setupcl.exe'")
s=s.replace("RUN/f'r9-cpu-key-wait-{args.label}.json'","REPORTS/'setupcl-cpu-sample.json'")
s+="\n(REPORTS/'setupcl-thread-state.json').write_text(json.dumps(report,indent=2),encoding='utf-8')\nprint(json.dumps({'threads':threads,'CPU_modules':module_hist,'modules':modules}))\n"
(ROOT/'read_setupcl_state.py').write_text(s,encoding='utf-8')
