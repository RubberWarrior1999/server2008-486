"""Reuse tested classifier/device logic, with independently identified Vista RVAs."""
from common import *
import subprocess

old=WORKSPACE/'windows7-486'
folder=ROOT/'native';folder.mkdir(exist_ok=True)
copied=[]
for name in ['cpu_route.py','inspect_grub_selector.py','grub_cpu_selector.py']:
    source=old/name;target=ROOT/name
    data=source.read_bytes()
    if target.exists():assert target.read_bytes()==data
    else:target.write_bytes(data)
    copied.append({'name':name,'source':str(source),'sha256':sha(data)})
text=(old/'native_pm_hal.py').read_text()
needle="original = pinned('halacpi.dll'); raw = ensure_slots(original, 1)"
assert text.count(needle)==1
text=text.replace(needle,"original = Path(json.loads((REPORTS/'native-profile-audit.json').read_text())['native_sources']['hal']['path']).read_bytes(); assert sha(original)=='84ea2181d16c1d971d7c719603bab2f003ad611305ba9029eddd6bbd1aea275d'; raw = ensure_slots(original, 1)")
needle='(0x961a, 0x96c5, 0x96e0, 0x97ef, 0xb740)';assert text.count(needle)==1
text=text.replace(needle,'(0xabba, 0xac65, 0xac80, 0xaddb, 0xbe24)')
text=text.replace("folder = ROOT / 'r5'","folder = ROOT / 'native'")
text=text.replace('Native-instruction HAL with a PIT-calibrated TSC PM-port shim for HOT-433A.',
                  'Vista native HAL with a P24T-only PIT-calibrated TSC PM-port adapter.')
(ROOT/'native_pm_hal.py').write_text(text,encoding='utf-8',newline='\n')
text=(old/'test_cpu_route_native_hal.py').read_text()
assert text.count("ROOT/'r5/selector-native-tests.json'")==1
text=text.replace("ROOT/'r5/selector-native-tests.json'","ROOT/'native/selector-native-tests.json'")
(ROOT/'test_cpu_route_native_hal.py').write_text(text,encoding='utf-8',newline='\n')
report('cpu-selector-provenance.json',{'utc':now(),'reused_logic':copied,
    'Vista_HAL_source_sha256':'84ea2181d16c1d971d7c719603bab2f003ad611305ba9029eddd6bbd1aea275d',
    'Vista_PM_calls':['0xabba','0xac65','0xac80','0xaddb','0xbe24'],
    'independent_Vista_call_audit':'native-profile-audit.json','Windows7_RVAs_used':False,
    'P24T_identification_source':'https://www.ardent-tool.com/CPU/docs/Intel/Pentium/spec_update/242480-024.pdf',
    'CPU_rule':'no CPUID, leaf1 unavailable, or effective family <=4: patched; family >=5: native; Intel family5/model3: P24T platform adapter'})
print('Prepared Vista classifier, exact GRUB builtin and Vista-only HAL call sites')
