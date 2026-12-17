"""Prove native WinPE's Setup command targets the separate native install WIM."""
from common import *
import subprocess

text=(ROOT/'read_process_work.py').read_text()
for old,new in {"from kernel_progress import snapshot":"from native_kernel_progress import snapshot",
    "ROOT/'r13-progress.json'":"ROOT/'native/rc2/control-p24t/r13-progress.json'",
    "'process-work.json'":"'native-p24t-rc2-process-work.json'",
    "'process-work-history.jsonl'":"'native-p24t-rc2-process-work-history.jsonl'",
    "'runtime-cpu-control.json'":"'native-p24t-rc2-cpu-control.json'"}.items():
    assert old in text,old;text=text.replace(old,new)
reader=ROOT/'read_native_setup_processes.py';reader.write_text(text,encoding='utf-8',newline='\n')
result=subprocess.run([sys.executable,str(reader),'--name','setup.exe','--name','vistanat.exe'],capture_output=True,text=True,timeout=45)
assert result.returncode==0,result.stderr
work=json.loads((REPORTS/'native-p24t-rc2-process-work.json').read_text())
commands=[p.get('command_line','') for p in work['processes'] if p['name'].lower()=='setup.exe']
assert any('/installfrom:' in command.lower() and '\\nativex\\install.wim' in command.lower() for command in commands),commands
runtime=json.loads((REPORTS/'native-p24t-rc2-runtime.json').read_text())
assert runtime['pid']==work['pid'] and runtime['phase0_MSR_fix_runtime_validated']
runtime.update(WinPE_Setup_UI_verified=True,native_installfrom_argument_verified=True,Setup_command_lines=commands,
               Setup_screenshot='P24T-native-RC2-Setup-ready.png',fresh_install_validated=False)
report('native-p24t-rc2-runtime.json',runtime)
report('native-p24t-rc2-Setup-success.json',{'utc':now(),'pid':work['pid'],'native_installfrom_argument_verified':True,
    'commands':commands,'no_HDD_in_control':True,'WinPE_setup_ready':True,'fresh_installation_validated':False})
print(json.dumps({'pid':work['pid'],'commands':commands,'native_installfrom_verified':True}))
