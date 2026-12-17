"""Separate read-only probes; never replace the user's current VM proof/reports."""
from common import *
import argparse

parser=argparse.ArgumentParser();parser.add_argument('--rc2',action='store_true');args=parser.parse_args()

for source,target,proof_pattern,report_pattern,replacement in [
    ('read_cpuid_gate.py','read_native_cpuid_gate.py',"R2/'trial-process.json'","'probe-native-cpuid-gate.json'","'native-p24t-cpuid-gate.json'"),
    ('read_cpu_control.py','read_native_cpu_control.py',"R2/'trial-process.json'","'runtime-cpu-control.json'","'native-p24t-cpu-control.json'")]:
    text=(ROOT/source).read_text();assert text.count(proof_pattern)==1
    text=text.replace(proof_pattern,"R2/'native/control-p24t/process.json'")
    assert text.count(report_pattern)==1;text=text.replace(report_pattern,replacement)
    if args.rc2:
        text=text.replace("R2/'native/control-p24t/process.json'","R2/'native/rc2/control-p24t/process.json'")
        text=text.replace('native-p24t-cpuid-gate.json','native-p24t-rc2-cpuid-gate.json').replace('native-p24t-cpu-control.json','native-p24t-rc2-cpu-control.json')
        target=target.replace('.py','_rc2.py')
    if source=='read_cpuid_gate.py':
        needle="config=configparser.ConfigParser(interpolation=None);config.read(Path(proof.get('trial_dir',str(ROOT/'checkpoint')))/'86box.cfg',encoding='utf-8-sig')"
        assert text.count(needle)==1
        text=text.replace(needle,"config=configparser.ConfigParser(interpolation=None); config_text=(Path(proof['trial_dir'])/'86box.cfg').read_text(encoding='utf-8-sig'); config.read_string(config_text if config_text.lstrip().startswith('[') else '[EmulatorRoot]\\n'+config_text)")
    (ROOT/target).write_text(text,encoding='utf-8',newline='\n')
print('Prepared isolated native-control readers')
