"""Native CPU feature functions and complete winload entry to OslpMain.

Library/BCD/device boundaries are explicit fixtures, not full boot acceptance.
"""
import struct,itertools
from common import *
import fixture_stage5 as f
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *


def features(name,base,cpuid,vendor):
    u=f.machine(name,base);cpu=f.Cpu(cpuid,vendor);u.hook_add(UC_HOOK_CODE,cpu.trace)
    prcb=f.DATA+0x8000;u.mem_write(prcb+0x18,bytes([4,int(cpuid),3,0]))
    f.prepare(u,[]);u.emu_start(base+(0x2bf9fd if name=='kernel' else 0xbb9a),f.STOP,count=15000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP
    expected=0x200 if name=='kernel' else 2 if not cpuid or vendor=='GenuineIntel' else 0
    value=u.reg_read(UC_X86_REG_EAX);assert value==expected,(name,hex(base),cpuid,vendor,hex(value),cpu.cpuid_calls)
    assert not cpu.msr_calls
    return {'component':name,'base':hex(base),'cpuid':cpuid,'vendor':vendor,
        'feature_bits':hex(value),'cpuid_calls':cpu.cpuid_calls,'msr_executed':False}


def loader_entry(base,cpuid,vendor,nx,pae):
    u=f.machine('winload',base);cpu=f.Cpu(cpuid,vendor);u.hook_add(UC_HOOK_CODE,cpu.trace)
    block=f.DATA;header=f.DATA+0x100;output=f.DATA+0x200;params=f.DATA+0x300
    pe=bytes(u.mem_read(base+0x556e4,8));u.mem_write(header,pe)
    u.mem_write(block+0x28,struct.pack('<I',0x100));u.mem_write(block+0x34,struct.pack('<I',0x200))
    u.mem_write(params,bytes(28));observed=[];reached=False;hotadd=False
    def api(m,addr,size,_):
        nonlocal reached,hotadd
        rva=addr-base;sp=m.reg_read(UC_X86_REG_ESP)
        if rva==0x1eb49:
            option=struct.unpack('<I',m.mem_read(sp+8,4))[0];value=nx if option==0x25000020 else pae
            m.mem_write(m.reg_read(UC_X86_REG_EDX),struct.pack('<Q',value));f.finish_api(m,0,8)
        elif rva==0x1e9a9:f.finish_api(m,params,0)
        elif rva==0x1e9d0:
            pointer=m.reg_read(UC_X86_REG_EAX);selected=struct.unpack('<7I',m.mem_read(pointer,28))[1]
            observed.append(selected);m.mem_write(base+0x5a364,struct.pack('<I',selected));f.finish_api(m,0,4)
        elif rva==0x1ea19:f.finish_api(m,0,0)
        elif rva==0x11cc:hotadd=True;f.finish_api(m,1,0)
        elif rva==0x1233:reached=True;m.emu_stop()
    u.hook_add(UC_HOOK_CODE,api);f.prepare(u,[block]);u.emu_start(base+0x1000,f.STOP,count=18000)
    assert reached and observed==[1] and not hotadd,(observed,reached,hotadd)
    assert not cpu.msr_calls
    return {'base':hex(base),'cpuid':cpuid,'vendor':vendor,'nx_fixture':nx,'pae_fixture':pae,
        'library_translation_types':observed,'oslp_main_reached':True,'msr_executed':False}


def translation(base,kind):
    u=f.machine('winload',base);calls=[]
    def api(m,addr,size,_):
        rva=addr-base
        if rva==0x2ac39:f.finish_api(m,0,4)
        elif rva==0x1eb7b:f.finish_api(m,0xc0000034,8)
        elif rva in [0x2ad1d,0x2b4ab]:calls.append(rva);f.finish_api(m,0,8)
    u.hook_add(UC_HOOK_CODE,api);u.reg_write(UC_X86_REG_EAX,0)
    f.prepare(u,[1,0,kind]);u.emu_start(base+0x2a609,f.STOP,count=2000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_EAX)==0
    enable,disable=struct.unpack('<II',u.mem_read(base+0x7e4b4,8))
    assert (enable-base,disable-base)==((0x2b6a1,0x2b6c4) if kind==1 else (0x2b019,0x2b04b))
    assert calls==[0x2b4ab if kind==1 else 0x2ad1d]
    return {'base':hex(base),'type':kind,'initializer':hex(calls[0]),'enable_rva':hex(enable-base),
        'disable_rva':hex(disable-base),'physical_page_tables_modeled':True}


def kernel_name(base,kind,acpi):
    u=f.machine('winload',base);u.mem_write(base+0x5a364,struct.pack('<I',kind));names=[]
    def api(m,addr,size,_):
        sp=m.reg_read(UC_X86_REG_ESP);rva=addr-base
        if rva==0x20821:
            ptr=struct.unpack('<I',m.mem_read(sp+4,4))[0]
            raw=bytes(m.mem_read(ptr,160));name=raw.decode('utf-16le').split('\0')[0];names.append(name)
            f.finish_api(m,1,4)
        elif rva==0x1f18c:f.finish_api(m,0 if acpi else 0xc0000034,8)
    u.hook_add(UC_HOOK_CODE,api);f.prepare(u,[f.DATA]);u.emu_start(base+0x6d45,f.STOP,count=500)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP
    assert names[0].lower()==('ntoskrnl.exe' if kind==1 else 'ntkrnlpa.exe'),names
    return {'base':hex(base),'translation_type':kind,'acpi_present':acpi,'names':names}


def main():
    feature_cases=[];entry=[];selectors=[];names=[]
    for name in ['kernel','hal']:
        bases=[0x400000,0x804d7000] if name=='kernel' else [0x80010000,0x90010000]
        for base,cpuid,vendor in itertools.product(bases,[False,True],['GenuineIntel','AuthenticAMD']):
            feature_cases.append(features(name,base,cpuid,vendor))
    print(json.dumps({'native_feature_functions':len(feature_cases)}),flush=True)
    for base,cpuid,vendor,nx,pae in itertools.product([0x400000,0x804d7000],[False,True],
            ['GenuineIntel','AuthenticAMD'],range(4),range(3)):
        entry.append(loader_entry(base,cpuid,vendor,nx,pae))
    for base,kind in itertools.product([0x400000,0x804d7000],[1,2]):selectors.append(translation(base,kind))
    for base,kind,acpi in itertools.product([0x400000,0x804d7000],[1,2],[False,True]):names.append(kernel_name(base,kind,acpi))
    write_json('etapa5-pruebas-rutas-tempranas.json',{'generated_utc':utc_now(),'status':'pass',
        'native_feature_function_cases':len(feature_cases),'winload_entry_to_oslp_main_cases':len(entry),
        'native_translation_selector_cases':len(selectors),'native_kernel_name_selector_cases':len(names),
        'feature_results':feature_cases,'entry_results':entry,'translation_results':selectors,'name_results':names,
        'full_windows_boot_validated':False,'limitations':['CPU family and hardware CPUID/EFLAGS responses are fixtures.',
            'BCD/library allocation/ACPI lookup boundaries are modeled; no bootmgr or firmware execution.',
            'Native selector execution does not validate actual page tables or the untested MSR/power paths.']})
    print(json.dumps({'status':'pass','feature_cases':len(feature_cases),'entry_cases':len(entry),
        'translation_cases':len(selectors),'name_cases':len(names)}))


if __name__=='__main__':main()
