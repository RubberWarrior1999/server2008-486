"""Check the critical-region imports and saved syscall arguments in guest RAM."""
from common import *
import runpy,contextlib,io,pefile
with contextlib.redirect_stdout(io.StringIO()):ctx=runpy.run_path(str(ROOT/'analyze_apc_mismatch.py'))
read=ctx['read'];progress=ctx['progress'];symbol=ctx['symbol'];thread=ctx['thread'];eth=ctx['eth']
module=next(m for m in progress['modules'] if m['name'].lower()=='spsys.sys')
audit=json.loads((REPORTS/'spsys-apc-audit.json').read_text());rows=[]
for imp in audit['imports']:
    if imp['name'] not in ['KeEnterCriticalRegion','KeLeaveCriticalRegion','ExAcquireResourceExclusiveLite','ExReleaseResourceLite']:continue
    pointer=struct.unpack('<I',read(module['base']+imp['iat_rva'],4))[0]
    rows.append({'import':imp['name'],'IAT_value':hex(pointer),'resolved_symbol':symbol(pointer),'code':read(pointer,40).hex()})
trap=thread['TrapFrame'];layout=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())['types']['_KTRAP_FRAME']['members']
trapfields={name:hex(struct.unpack('<I',read(trap+layout[name]['offset'],4))[0]) for name in ['Eax','Ecx','Edx','Eip','Ebp','HardwareEsp','EFlags']}
# Saved service arguments are caller data, not credentials: device handle, IOCTL and buffer sizes.
useresp=int(trapfields['HardwareEsp'],16)
proc=next(p for p in progress['processes'] if p['name']=='SLsvc.exe')
# Read saved kernel arguments directly, beside the NtDeviceIoControlFile return slot.
stack_args=[hex(v) for v in struct.unpack('<12I',read(0x87585d08,48))]
result={'utc':now(),'read_only':True,'spsys_base':hex(module['base']),'critical_imports':rows,'saved_trap':trapfields,'kernel_service_arguments':stack_args,'APC_disable':ctx['apc']}
report('rc4-apc-dependencies.json',result);print(json.dumps(result,indent=2))
