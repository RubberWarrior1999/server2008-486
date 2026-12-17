"""Prepare isolated P24T RC2 kernel/RAM observations, preserving DX2 metadata."""
from common import *
import subprocess

proof=json.loads((ROOT/'native/rc2/control-p24t/process.json').read_text())
gate=json.loads((REPORTS/'native-p24t-rc2-cpuid-gate.json').read_text());assert gate['pid']==proof['pid']
result=subprocess.run([sys.executable,str(WORKSPACE/'windows7-overdrive-acpi/observe_ram.py'),str(proof['pid']),'--scan'],capture_output=True,text=True,timeout=45)
assert result.returncode==0,result.stderr
scan=json.loads(result.stdout);assert len(scan['guest_ram_candidates'])==1
report('native-p24t-rc2-ram-scan.json',scan)
text=(ROOT/'kernel_progress.py').read_text()
replacements={"RUN=ROOT":"RUN=ROOT/'native/rc2/control-p24t'",
    "ROOT/'trial-process.json'":"ROOT/'native/rc2/control-p24t/process.json'",
    "REPORTS/'rc2-ram-scan.json'":"REPORTS/'native-p24t-rc2-ram-scan.json'",
    "REPORTS/'runtime-cpu-control.json'":"REPORTS/'native-p24t-rc2-cpu-control.json'",
    "kernel=pefile.PE(str(ROOT/'bin/nt486krn.exe'))":"kernel=pefile.PE(json.loads((REPORTS/'native-profile-audit.json').read_text())['native_sources']['kernel']['path'])",
    'if halmodule:':'if False and halmodule: # r13-only clock-state offsets do not apply to native HAL'}
for old,new in replacements.items():assert text.count(old)==1,old;text=text.replace(old,new)
(ROOT/'native_kernel_progress.py').write_text(text,encoding='utf-8',newline='\n')
print(json.dumps({'pid':proof['pid'],'RAM_base':scan['guest_ram_candidates'][0]['host_ram_base'],'isolated_progress_prepared':True}))
