from common import *
import subprocess

proof=json.loads((ROOT/'trial-process.json').read_text());gate=json.loads((REPORTS/'probe-native-cpuid-gate.json').read_text());assert proof['pid']==gate['pid']
p=subprocess.run([sys.executable,str(WORKSPACE/'windows7-overdrive-acpi/observe_ram.py'),str(proof['pid']),'--scan'],capture_output=True,text=True,timeout=45)
assert p.returncode==0,p.stderr
d=json.loads(p.stdout)
if len(d.get('guest_ram_candidates',[]))!=1:print(json.dumps({'pid':proof['pid'],'status':'ACPI_seed_not_observed_yet'}));sys.exit(0)
dest=REPORTS/'rc2-ram-scan.json'
if dest.exists():
    old=json.loads(dest.read_text())
    if old['pid']!=proof['pid']:
        archive=REPORTS/f"ram-scan-{old['pid']}.json"
        if not archive.exists():archive.write_bytes(dest.read_bytes())
dest.write_text(json.dumps(d,indent=2))
print(json.dumps({'pid':proof['pid'],'ACPI_seed_present':True,'RAM_base':d['guest_ram_candidates'][0]['host_ram_base'],'images':d['guest_ram_candidates'][0].get('physical_pe_headers',[])[:6]}))
