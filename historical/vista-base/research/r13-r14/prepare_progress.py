from common import *
import shutil

old=PLAN/'implementacion/etapa11/kernel_progress.py'
cache=PLAN/'ejecuciones/20261128-I486-advanced-first/vista-process-types.json'
assert cache.is_file();shutil.copyfile(cache,ROOT/'vista-process-types.json')
s=old.read_text();s=s.replace('from common import PLAN,sha256,utc_now','from common import *')
s=s.replace('import vista_symbols as vs','')
s=s.replace("RUN=PLAN/'ejecuciones/20261128-I486-advanced-first'","RUN=ROOT")
a=s.index('def types():');b=s.index('\ndef snapshot(',a)
s=s[:a]+"def types():\n    return json.loads((ROOT/'vista-process-types.json').read_text())\n\n"+s[b:]
s=s.replace("RUN/f'{revision}-process-identity.json'","ROOT/'trial-process.json'")
s=s.replace("RUN/f'{revision}-loaded-images.json'","REPORTS/'rc2-ram-scan.json'")
s=s.replace("proof['created_utc']","proof['generated_utc']")
s=s.replace("assert abs(created-datetime.fromisoformat(proof['generated_utc'].replace('Z','+00:00')).timestamp())<0.01","assert ((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime)==proof['created_filetime']")
s=s.replace("choices=['r6','r7','r8','r9','r10','r11'],default='r6'","choices=['r13'],default='r13'")
a=s.index("    hal=json.loads(");b=s.index('    roots=[]',a)
s=s[:a]+"    control=json.loads((REPORTS/'runtime-cpu-control.json').read_text());assert control['pid']==proof['pid']\n    base=int(control['kernel_base_hint'],16)\n    kernel=pefile.PE(str(ROOT/'bin/nt486krn.exe'))\n"+s[b:]
s=s.replace("'bugcheck_data':hal.get('kernel_bugcheck_data')","'bugcheck_data':list(struct.unpack('<5I',vr(base+symbols['KiBugCheckData']['rva'],20))), 'ci_enabled':vr(base+symbols['g_CiEnabled']['rva'],1)[0]")
(ROOT/'kernel_progress.py').write_text(s,encoding='utf-8')
