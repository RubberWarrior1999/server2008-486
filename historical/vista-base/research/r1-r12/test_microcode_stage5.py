"""Reproduce Intel-486 CPUID -> MSR 8B admission, then test profile exclusion."""
import struct,itertools
from functools import lru_cache
from common import *
import fixture_stage5 as f
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

SOURCE=next(p for p in source_paths() if p.name=='mcupdate_GenuineIntel.dll')


@lru_cache(maxsize=2)
def original_image(base):
    p=pefile.PE(data=SOURCE.read_bytes());p.relocate_image(base);return p.get_memory_mapped_image()


def case(base,cpuid,vendor,candidate):
    u=f.machine('mcupdate',base)
    if not candidate:u.mem_write(base,original_image(base))
    cpu=f.Cpu(cpuid,vendor);msr=[]
    def trace(m,address,size,user):
        opcode=bytes(m.mem_read(address,2))
        if opcode in [b'\x0f\x30',b'\x0f\x32']:
            msr.append({'instruction':opcode.hex(),'ecx':hex(m.reg_read(UC_X86_REG_ECX)),
                'rva':hex(address-base)});m.emu_stop();return
        cpu.trace(m,address,size,user)
    u.hook_add(UC_HOOK_CODE,trace);f.prepare(u,[0]);u.emu_start(base+0x4338,f.STOP,count=4000)
    expected_msr=not candidate and cpuid and vendor=='GenuineIntel'
    assert bool(msr)==expected_msr,(base,cpuid,vendor,candidate,msr)
    if expected_msr:assert msr[0]['instruction']=='0f30' and msr[0]['ecx']=='0x8b'
    else:
        assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_EAX)==0
        assert u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8008
    return {'base':hex(base),'cpuid':cpuid,'vendor':vendor,'candidate':candidate,
        'msr':msr,'expected_original_failure_reproduced':expected_msr}


def interface(base):
    u=f.machine('mcupdate',base);u.mem_write(base+0x202c,struct.pack('<I',f.DATA+0x8000))
    u.mem_write(f.DATA+0x8000,struct.pack('<Q',12345));f.prepare(u,[f.DATA,0])
    cpu=f.Cpu(False);u.hook_add(UC_HOOK_CODE,cpu.trace)
    u.emu_start(base+0x6d005,f.STOP,count=1000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_EAX)==0
    table=struct.unpack('<4I',u.mem_read(f.DATA,16));assert tuple(x-base for x in table)==(0x4338,0x5246,0x421e,0x51f0)
    return {'base':hex(base),'interface_table_preserved':True,'msr_executed':False}


def main():
    rows=[case(*args) for args in itertools.product([0x22200000,0x50000000],[False,True],
        ['GenuineIntel','AuthenticAMD'],[False,True])]
    interfaces=[interface(base) for base in [0x22200000,0x50000000]]
    write_json('etapa5-pruebas-microcodigo.json',{'generated_utc':utc_now(),'status':'pass',
        'microcode_admission_cases':len(rows),'native_interface_cases':len(interfaces),
        'original_msr_fault_paths_reproduced':sum(r['expected_original_failure_reproduced'] for r in rows),
        'results':rows,'interfaces':interfaces,'actual_microcode_update_executed':False,
        'limitations':['CPUID/EFLAGS mutability are fixtures; no physical MSR instruction is executed.',
            'The candidate is specialized for 486 and must not be used as a general modern-CPU microcode driver.']})
    print(json.dumps({'status':'pass','admission_cases':len(rows),'interface_cases':len(interfaces)}))


if __name__=='__main__':main()
