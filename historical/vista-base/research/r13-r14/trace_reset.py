"""One-shot hardware breakpoint on the pinned emulator's reset entry.

Only debugger registers are used. No guest instruction or disk is patched.
The debugger detaches after collecting CPU state and the native call stack.
"""
from prepare_media import *
import subprocess
import pefile

def main():
    proof=json.loads((ROOT/'trial-process.json').read_text());exe=Path(proof['executable'])
    assert digest(exe)==proof['executable_sha256']=='c0c07afc0a175bf6b192113b46d22e978c65362ececd9d3563ee83fe1d173af8'
    pe=pefile.PE(str(exe),fast_load=True)
    # Exact reset function in this executable: both native branches assign
    # cpu_state.pc = FFF0 at RVA 9188/9463. Original source reset_common(int).
    assert pe.get_data(0x9188,7)==bytes.fromhex('c74544f0ff0000')
    assert pe.get_data(0x9463,7)==bytes.fromhex('c74544f0ff0000')
    cdb=Path('C:/Program Files (x86)/Windows Kits/10/Debuggers/x64/cdb.exe');assert cdb.is_file()
    gate=json.loads((REPORTS/'probe-native-cpuid-gate.json').read_text());assert gate['pid']==proof['pid']
    base=int(gate['host_module_base'],16);state=base+0x45070c0;reset=base+0x8fa0
    folder=REPORTS/f"reset-trace-{proof['pid']}";folder.mkdir(exist_ok=True)
    output=folder/'native-reset.log';assert not output.exists()
    cpu=(folder/'cpu-before-reset.bin').as_posix()
    ram=json.loads((REPORTS/'early-boot-ram.json').read_text());assert ram['pid']==proof['pid']
    regions={r['region'] for r in ram['candidates'] if r['code'].startswith('20072007')}
    assert len(regions)==1
    guest=int(next(iter(regions)),16)
    onbreak=f'.echo VISTA_RESET_ENTRY; r rcx; dd {state:#x} L20; dd {state+252:#x} L8; dd {state+396:#x} L4; db {guest+0x8070:#x} L50; kb 12; .writemem {cpu} {state:#x} L200; qd'
    commands='ba e 1 '+hex(reset)+' "'+onbreak+'"; g'
    (folder/'commands.txt').write_text(commands)
    proc=subprocess.Popen([str(cdb),'-server',f"npipe:pipe=VistaR13Reset{proof['pid']}",'-p',str(proof['pid']),'-logo',str(output),'-c',commands],stdout=(folder/'console.log').open('wb'),stderr=subprocess.STDOUT)
    report('reset-trace-start.json',{'pid':proof['pid'],'debugger_pid':proc.pid,'hardware_execute_breakpoint_rva':'0x8fa0','guest_or_emulator_code_patched':False,'created_utc':now()})
    print(json.dumps({'debugger_pid':proc.pid,'target_pid':proof['pid'],'log':str(output)}),flush=True)

if __name__=='__main__':main()
