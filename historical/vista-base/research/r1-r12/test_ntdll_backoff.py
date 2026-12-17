"""Replays an original Vista ntdll backoff path with modeled TEB/PEB fields.

Shows why a static RDTSC count is not an unconditional dependency count.
Stops BEFORE RDTSC or an unaudited continuation; no invented TSC value.
"""
import json
import struct
from common import *
import pefile
import lfh_candidate
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *

ENTRY, RDTSC, OTHER = 0x35da3, 0x35dc6, 0x8240a
TEB, PEB, DATA, STACK, GDT, STOP = 0x200000, 0x201000, 0x202000, 0x300000, 0x400000, 0x500000


def descriptor(base, access):
    return struct.pack('<HHBBBB', 0xffff, base & 65535, (base >> 16) & 255,
                       access, 0xcf, (base >> 24) & 255)


def run(source, base, peb_field_64, initial_backoff):
    pe = pefile.PE(data=source)
    assert pe.get_data(ENTRY, 8) == bytes.fromhex('8b ff 55 8b ec 8b 45 08')
    pe.relocate_image(base)
    image = pe.get_memory_mapped_image()
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base, (len(image)+4095) & ~4095)
    u.mem_write(base, image)
    for address, size in [(TEB, 0x3000), (STACK, 0x2000), (GDT, 0x1000), (STOP, 0x1000)]:
        u.mem_map(address, size)
    for offset, value in [(8, descriptor(0, 0x9a)), (16, descriptor(0, 0x92)), (48, descriptor(TEB, 0x92))]:
        u.mem_write(GDT+offset, value)
    u.reg_write(UC_X86_REG_GDTR, (0, GDT, 4095, 0))
    for reg, value in [(UC_X86_REG_CS,8),(UC_X86_REG_SS,16),(UC_X86_REG_DS,16),
                       (UC_X86_REG_ES,16),(UC_X86_REG_FS,48)]: u.reg_write(reg,value)
    u.mem_write(TEB+0x18, struct.pack('<I',TEB))
    u.mem_write(TEB+0x30, struct.pack('<I',PEB))
    u.mem_write(PEB+0x64, struct.pack('<I',peb_field_64))
    u.mem_write(DATA, struct.pack('<I',initial_backoff))
    u.mem_write(STACK+0x1000, struct.pack('<II',STOP,DATA))
    u.reg_write(UC_X86_REG_ESP,STACK+0x1000)
    u.reg_write(UC_X86_REG_EBP,0x12345678)
    u.reg_write(UC_X86_REG_EFLAGS,0x202)
    trace = []
    def hook(machine,address,size,_):
        trace.append(address-base)
        if address in [base+RDTSC,base+OTHER]: machine.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(base+ENTRY,STOP,count=200)
    eip=u.reg_read(UC_X86_REG_EIP)
    if eip==STOP:
        assert u.reg_read(UC_X86_REG_ESP)==STACK+0x1008
        assert u.reg_read(UC_X86_REG_EBP)==0x12345678
        outcome='returned_without_rdtsc'
    elif eip==base+RDTSC: outcome='would_execute_rdtsc_not_emulated'
    elif eip==base+OTHER: outcome='other_continuation_not_tested'
    else: raise AssertionError('Unexpected stop')
    return {'base':hex(base),'modeled_peb_field_64':peb_field_64,'initial_backoff':initial_backoff,
            'outcome':outcome,'resulting_backoff':struct.unpack('<I',u.mem_read(DATA,4))[0]}


def main():
    source=lfh_candidate.original_paths()[0].read_bytes()
    assert sha256(source)==lfh_candidate.SOURCE_SHA256
    results=[]
    for base in [0x10000000,0x50000000]:
        for field in [1,2]:
            for initial in [0,0x40,0x2000]:
                result=run(source,base,field,initial)
                expected=('returned_without_rdtsc' if initial==0 and field==1 else
                          'other_continuation_not_tested' if initial==0x40 else
                          'would_execute_rdtsc_not_emulated')
                assert result['outcome']==expected,(result,expected)
                results.append(result)
    report={'generated_utc':utc_now(),'status':'pass','path_cases':len(results),'results':results,
        'source_sha256':lfh_candidate.SOURCE_SHA256,'entry_rva':hex(ENTRY),
        'rdtsc_rva':hex(RDTSC),'windows_process_executed':False,
        'limitations':['Original routine entry/control flow executes against modeled TEB/PEB structures.',
            'Only zero initial backoff with the field at PEB+0x64 equal to 1 is shown to return here without TSC.',
            'Nonzero cached states may follow other paths, including RDTSC; no global UP safety conclusion.',
            'No test establishes reachability of the other four static ntdll RDTSC sites.']}
    write_json('pruebas-ruta-ntdll-rdtsc.json',report)
    print(json.dumps({'status':'pass','original_ntdll_path_cases':len(results)}))


if __name__=='__main__': main()
