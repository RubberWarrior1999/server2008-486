"""Differential instruction-window tests on serialized PE candidates.

Reference CPUID/CR4/RDTSC values are modeled. Not a complete early boot.
"""
import struct,itertools
from functools import lru_cache
from common import *
import build_stage4 as build
import vista_symbols as vs
import hal_486_tlb_candidate as hal
import package_vista_kernel as previous
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_ERR_INSN_INVALID,UcError
from unicorn.x86_const import *

STACK,DATA,STUB,STOP,GDT,PCR=0x30000000,0x31000000,0x32000000,0x33000000,0x34000000,0xffdff000
REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]
META=json.loads((REPORTS/'etapa4-candidatos.json').read_text())['components']
SOURCES={'kernel':previous.build()[0],'hal':hal.SOURCE.read_bytes(),'winload':build.WINLOAD.read_bytes()}
TSC=(0x11223344,1)


@lru_cache(maxsize=6)
def image(name,patched,base):
    raw=Path(META[name]['path']).read_bytes() if patched else SOURCES[name]
    p=pefile.PE(data=raw);p.relocate_image(base);return p.get_memory_mapped_image()


@lru_cache(maxsize=3)
def source_pe(name):return pefile.PE(data=SOURCES[name],fast_load=True)


def descriptor(base,access):return struct.pack('<HHBBBB',0xffff,base&65535,base>>16&255,access,0xcf,base>>24&255)


def machine(name,patched,base):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    data=image(name,patched,base);u.mem_map(base,(len(data)+4095)&~4095);u.mem_write(base,data)
    for addr,size in [(STACK,0x10000),(DATA,0x20000),(STUB,4096),(STOP,4096),(GDT,4096),(PCR,0x3000)]:u.mem_map(addr,size)
    for reg in REGS:u.reg_write(reg,DATA+0x8000)
    u.reg_write(UC_X86_REG_ESP,STACK+0x8000);u.mem_write(STACK+0x8000,struct.pack('<I',STOP))
    u.mem_write(GDT+8,descriptor(0,0x9a));u.mem_write(GDT+16,descriptor(0,0x92));u.mem_write(GDT+24,descriptor(PCR,0x92))
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,4095,0));u.reg_write(UC_X86_REG_CS,8)
    for reg in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS]:u.reg_write(reg,16)
    u.reg_write(UC_X86_REG_FS,24);u.mem_write(PCR+0x20,struct.pack('<I',DATA+0x8000))
    stub=b'\xb8'+struct.pack('<I',TSC[0])+b'\xba'+struct.pack('<I',TSC[1])+b'\xc2\x04\x00'
    u.mem_write(STUB,stub)
    if name=='kernel':u.mem_write(base+0x1128,struct.pack('<I',STUB))
    elif patched:u.mem_write(base+int(META[name]['clock_labels']['qpc'],16),stub)
    return u


def execute(name,patch,base,patched,flags=0x202,has_cpuid=False,write_nonzero=False,branch_nonzero=False,leaf=1):
    u=machine(name,patched,base);label=patch['label'];site=int(patch['site'],16)
    start=int(patch.get('hook_site',patch['site']),16);length=patch['length']
    if label=='rdtsc_existing_qpc_path':start=0x6f246;length=0xf
    if label=='rdtsc_whole_function':start=0x7a9f;length=0x22
    source=source_pe(name);instruction=source.get_data(site,3)
    if label=='cpuid':u.reg_write(UC_X86_REG_EAX,leaf)
    if label=='no_cr4_write_guard':
        reg=instruction[2]&7;register=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,
            UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI][reg]
        u.reg_write(register,1 if write_nonzero else 0)
        if patch.get('backward'):
            u.mem_write(DATA,bytes([1 if write_nonzero else 0])*0x20000)
    if label=='rdtsc_existing_qpc_path':
        u.reg_write(UC_X86_REG_EDX,0);u.reg_write(UC_X86_REG_EAX,int(branch_nonzero))
    u.reg_write(UC_X86_REG_EFLAGS,flags);cpuid_calls=0;guard_fault=False;left=False
    section=int(META[name]['section_rva'],16)
    def hook(m,address,size,_):
        nonlocal cpuid_calls,guard_fault,left
        rva=address-base
        if patched and not has_cpuid and m.reg_read(UC_X86_REG_EFLAGS)&0x200000:
            m.reg_write(UC_X86_REG_EFLAGS,m.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        allowed=start<=rva<start+length
        if patched:allowed=allowed or section<=rva<section+0xf000 or ('near_cave' in patch and int(patch['near_cave'],16)<=rva<int(patch['near_cave'],16)+5)
        if address==STUB or STUB<=address<STUB+13:allowed=True
        if name!='kernel' and patched and int(META[name]['clock_labels']['qpc'],16)<=rva<int(META[name]['clock_labels']['qpc'],16)+13:allowed=True
        if not allowed:left=True;m.emu_stop();return
        raw=bytes(m.mem_read(address,min(size,15)))
        if raw[:2]==b'\x0f\x0b':guard_fault=True;m.emu_stop();return
        if raw==b'\x0f\x31':
            if patched:raise AssertionError('Unreplaced RDTSC reached')
            m.reg_write(UC_X86_REG_EAX,TSC[0]);m.reg_write(UC_X86_REG_EDX,TSC[1]);m.reg_write(UC_X86_REG_EIP,address+2)
        elif raw==b'\x0f\xa2':
            if patched:assert has_cpuid,'CPUID executed when ID is fixed'
            cpuid_calls+=1
            hardware=[4,0x756e6547,0x6c65746e,0x49656e69] if leaf==0 else [0x483,0x11223344,0x55667788,0xfffffffF]
            policy=[1,*hardware[1:]] if leaf==0 else [0x483,0,0,1] if leaf==1 else [0,0,0,0]
            values=hardware if patched else policy if has_cpuid else [0,0,0,0]
            for reg,value in zip([UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX],values):m.reg_write(reg,value)
            m.reg_write(UC_X86_REG_EIP,address+2)
        elif not patched and raw[:2] in [b'\x0f\x20',b'\x0f\x22'] and (raw[2]>>3)&7==4:
            reg=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,
                 UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI][raw[2]&7]
            if raw[1]==0x20:m.reg_write(reg,0)
            m.reg_write(UC_X86_REG_EIP,address+3)
    u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(base+start,STOP,count=3000)
    assert left or u.reg_read(UC_X86_REG_EIP)==STOP or guard_fault
    sp=u.reg_read(UC_X86_REG_ESP)
    return {'regs':[u.reg_read(r) for r in REGS]+[sp], 'flags':u.reg_read(UC_X86_REG_EFLAGS),
        'end':u.reg_read(UC_X86_REG_EIP),'data':bytes(u.mem_read(DATA,0x20000)),
        'stack':bytes(u.mem_read(min(sp,STACK+0x8000),0x9000-min(sp-STACK,0x8000))),
        'guard_fault':guard_fault,'cpuid_calls':cpuid_calls}


def main():
    results=[];guards=0
    for name,meta in META.items():
        assert not meta['deferred_sites'],meta['deferred_sites']
        bases=[0x400000,0x804d7000] if name!='hal' else [0x80010000,0x90010000]
        for patch in meta['patches']:
            if patch['label']=='irq0_checkpoint':continue
            for base,flags in itertools.product(bases,[0x202,0x646]):
                for cpuid,leaf in itertools.product(([False,True] if patch['label']=='cpuid' else [False]),
                    ([0,1,0x80000000,0x80000001] if patch['label']=='cpuid' else [1])):
                    if patch['label']=='rdtsc_whole_function':continue
                    if patch['label']=='rdtsc_existing_qpc_path':
                        # Reference RDTSC and replacement QPC expose the same fixture value.
                        expected=execute(name,patch,base,False,flags,branch_nonzero=True)
                        actual=execute(name,patch,base,True,flags,branch_nonzero=True)
                    else:
                        expected=execute(name,patch,base,False,flags,cpuid,leaf=leaf)
                        actual=execute(name,patch,base,True,flags,cpuid,leaf=leaf)
                    for key in ['regs','flags','end','data','stack']:
                        assert actual[key]==expected[key],(name,patch,key,str(actual[key])[:80],str(expected[key])[:80])
                    assert not actual['guard_fault']
                    if patch['label']=='cpuid':assert actual['cpuid_calls']==int(cpuid)
                    results.append({'component':name,'site':patch['site'],'label':patch['label'],
                        'base':hex(base),'flags':hex(flags),'cpuid':cpuid,'cpuid_leaf':hex(leaf),'passed':True})
                    if patch['label']=='no_cr4_write_guard':
                        negative=execute(name,patch,base,True,flags,write_nonzero=True)
                        assert negative['guard_fault'];guards+=1
        print(json.dumps({'component_completed':name,'window_cases_so_far':len(results),'guard_cases':guards}),flush=True)
    # Exact original minimum feature gate, without running unrelated initialization.
    minimum=[]
    for patched,base,bits in itertools.product([False,True],[0x400000,0x804d7000],[0,2,0x80,0x82,0x200,0x282]):
        u=machine('kernel',patched,base);u.reg_write(UC_X86_REG_EAX,bits)
        def stop(m,addr,size,_):
            if addr in [base+0x2be8de,base+0x2be96c]:m.emu_stop()
        u.hook_add(UC_HOOK_CODE,stop);u.emu_start(base+0x2be8ce,base+0x2be96d,count=30)
        accepted=u.reg_read(UC_X86_REG_EIP)==base+0x2be8de
        assert accepted==(patched or bits&0x82==0x82)
        assert u.reg_read(UC_X86_REG_EAX)==bits
        minimum.append({'patched':patched,'base':hex(base),'feature_bits':hex(bits),'accepted':accepted})
    write_json('etapa4-pruebas-isa.json',{'generated_utc':utc_now(),'status':'pass',
        'differential_window_cases':len(results),'nonzero_cr4_write_guard_cases':guards,
        'minimum_gate_cases':len(minimum),'minimum_results':minimum,'results':results,
        'hardware_cpu_responses_modeled':True,'full_early_boot_executed':False,
        'limitations':['Instruction windows and known direct edges tested; indirect cave reachability not proved.',
            'CPUID feature responses, absent CR4 reference semantics and QPC return values are fixtures.',
            'This does not prove PAE-disabled loader selection, MSR reachability or full accounting-unit compatibility.']})
    print(json.dumps({'status':'pass','differential_window_cases':len(results),'cr4_guard_cases':guards,'minimum_gate_cases':len(minimum)}))


if __name__=='__main__':main()
