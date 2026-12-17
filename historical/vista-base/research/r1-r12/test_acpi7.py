"""Native recovered ACPI FADT admission and AML Timer with real kernel wrapper."""
import struct,itertools,bisect
from common import *
import fixture_stage5 as f
from recover_acpi7 import DEST,SOURCE_SHA
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import UC_HOOK_CODE,UC_HOOK_INSN
from unicorn.x86_const import *

SOURCE=DEST/'acpi-6.0.6002.18005-x86.sys'
RAW=SOURCE.read_bytes();assert sha256(RAW)==SOURCE_SHA
SYMBOLS=json.loads((PLAN/'evidencias/etapa7-simbolos-acpi.json').read_text())['symbols']
KBASE=0x804d7000

def machine(base):
    u=f.machine('kernel',KBASE);p=pefile.PE(data=RAW);p.relocate_image(base);image=p.get_memory_mapped_image()
    u.mem_map(base,(len(image)+4095)&~4095);u.mem_write(base,image)
    def badio(*args):raise AssertionError('Unexpected ACPI I/O')
    u.hook_add(UC_HOOK_INSN,badio,None,1,0,UC_X86_INS_IN)
    u.hook_add(UC_HOOK_INSN,badio,None,1,0,UC_X86_INS_OUT)
    return u

def fadt(base,facs_length):
    u=machine(base);table=f.DATA+0x1000;facs=f.DATA+0x2000;state=f.DATA+0x8000;iface=f.DATA+0x5000
    original=(VISTA/'tables/FADT').read_bytes();u.mem_write(table,original)
    facsdata=bytearray((VISTA/'tables/FACS').read_bytes());struct.pack_into('<I',facsdata,4,facs_length)
    u.mem_write(facs,bytes(facsdata));u.mem_write(state+4,struct.pack('<I',table))
    u.mem_write(base+0x28fc0,struct.pack('<I',state));u.mem_write(base+0x29df0,struct.pack('<I',iface))
    u.mem_write(iface+0x3c,struct.pack('<I',f.STUB));calls=[]
    def boundary(m,addr,size,_):
        if addr==f.STUB:calls.append('HAL FACS query');f.finish_api(m,facs,0)
        elif addr==base+0x2ec54:calls.append('DSDT processing modeled');f.finish_api(m,0,0)
    u.hook_add(UC_HOOK_CODE,boundary);f.prepare(u,[])
    u.emu_start(base+0x2ecea,f.STOP,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP
    status=u.reg_read(UC_X86_REG_EAX);assert status==(0 if facs_length==64 else 0xc0140019),hex(status)
    if facs_length==64:
        assert struct.unpack('<I',u.mem_read(state+0x44,4))[0]==0 # No PM timer registered.
        assert struct.unpack('<I',u.mem_read(state+0x38,4))[0]==0xe00
        assert struct.unpack('<I',u.mem_read(state+8,4))[0]==facs
        assert calls==['HAL FACS query','DSDT processing modeled']
    else:assert calls==['HAL FACS query']
    assert bytes(u.mem_read(table,len(original)))==original
    return {'base':hex(base),'facs_length':facs_length,'native_status':hex(status),
        'absent_pm_timer_accepted_by_fadt_processor':facs_length==64,'boundaries':calls}

def aml_timer(base,ticks):
    u=machine(base);kernel=pefile.PE(data=Path(f.META['kernel']['path']).read_bytes())
    export=next(s.address for s in kernel.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'KeQueryInterruptTime')
    u.mem_map(0xffdf0000,4096);u.mem_write(0xffdf0008,struct.pack('<III',ticks&0xffffffff,ticks>>32,ticks>>32))
    u.mem_write(base+0x2527c,struct.pack('<I',KBASE+export))
    node=f.DATA;output=f.DATA+0x100;u.mem_write(node+0x30,struct.pack('<I',output))
    f.prepare(u,[0,node]);u.emu_start(base+0x1f274,f.STOP,count=1000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8004
    assert u.reg_read(UC_X86_REG_EAX)==0
    assert struct.unpack('<H',u.mem_read(output+2,2))[0]==1
    assert struct.unpack('<Q',u.mem_read(output+8,8))[0]==ticks
    return {'base':hex(base),'interrupt_time_100ns':ticks,'real_kernel_query_interrupt_time_executed':True,
        'qpc_or_pm_timer_read':False}

def audit():
    p=pefile.PE(data=RAW);decoder=Cs(CS_ARCH_X86,CS_MODE_32);decoder.skipdata=True
    rows=sorted((v['rva'],n) for n,v in SYMBOLS.items());rv=[r for r,n in rows]
    hazards=[];qpc=[];imports={i.address:i.name.decode() for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    for section in p.sections:
        if not section.Characteristics&0x20000000:continue
        for i in decoder.disasm(section.get_data()[:section.Misc_VirtualSize],section.VirtualAddress):
            if i.mnemonic in ['cpuid','rdtsc','rdmsr','wrmsr','cmpxchg8b','fcomi','fucomi','sysenter','sysexit'] or 'cr4' in i.op_str or i.mnemonic.startswith('cmov') or 'xmm' in i.op_str:
                hazards.append({'rva':hex(i.address),'asm':i.mnemonic+' '+i.op_str})
            if i.mnemonic=='call' and any(hex(a) in i.op_str for a,n in imports.items() if n=='KeQueryPerformanceCounter'):
                qpc.append({'rva':hex(i.address),'nearest_public_symbol':rows[bisect.bisect_right(rv,i.address)-1][1]})
    assert not hazards
    return {'unsupported_isa_candidates':hazards,'qpc_call_sites':qpc,
        'linear_disassembly_is_not_complete_indirect_reachability_proof':True}

def main():
    fadt_cases=[fadt(*v) for v in itertools.product([0x81000000,0x91000000],[0,63,64,65])]
    timer_cases=[aml_timer(*v) for v in itertools.product([0x81000000,0x91000000],
        [0,1,10000000,0xffffffff,0x100000001,0x123456789abcdef0])]
    report={'generated_utc':utc_now(),'status':'pass','source_sha256':SOURCE_SHA,
        'native_fadt_cases':len(fadt_cases),'native_aml_timer_cases':len(timer_cases),
        'fadt_results':fadt_cases,'aml_timer_results':timer_cases,'audit':audit(),
        'acpi_binary_patch_needed_for_tested_paths':False,'full_driver_initialization_validated':False,
        'limitations':['HAL FACS query and DSDT processing are fixtures; AML parser/namespace initialization do not execute.',
            'Shared interrupt-time values are fixtures; the real kernel query wrapper and ACPI Timer body execute.',
            'No hardware I/O is allowed; EC and processor-set QPC consumers are inventoried, not executed.']}
    write_json('etapa7-pruebas-acpi.json',report)
    print(json.dumps({'status':'pass','native_fadt_cases':len(fadt_cases),'native_aml_timer_cases':len(timer_cases),
        'unsupported_isa_candidates':len(report['audit']['unsupported_isa_candidates'])}))

if __name__=='__main__':main()
