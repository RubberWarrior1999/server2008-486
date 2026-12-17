"""Execute emitted Vista r13 driver code: CPU selection, CAS semantics and admission."""
from stage2lib import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *

REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]

def case(row,base,exists=True,signature=0x430,cx8=False,maximum=1,success=True,flags=0x297,offset=4,reject=None):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['sha256']
    p=pefile.PE(data=raw);p.relocate_image(base);mapped=p.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM)
    u.mem_map(base,align(len(mapped),4096));u.mem_write(base,mapped)
    u.mem_map(0x70000000,0x10000);u.mem_map(0x71000000,4096)
    u.mem_map(0x90000000,0x4000);u.mem_map(0x91000000,4096)
    u.mem_map(0xc0000000,0x400000)
    state=base+row['state_rva'];u.mem_write(base+row['state_iat_rva'],struct.pack('<I',0x91000000))
    u.mem_write(0x91000000,b'\x02' if reject=='SMP' else b'\x01')
    operand=0x90001000+offset
    pde=0xc0300000+((operand>>20)&0xffc);pte=0xc0000000+((operand>>10)&0x3ffffc)
    u.mem_write(pde,struct.pack('<I',0 if reject=='PDE_not_present' else 0x83 if reject=='large_page' else 3))
    u.mem_write(pte,struct.pack('<I',0x1b if reject=='uncached' else 1 if reject=='readonly' else 7 if reject=='user_page' else 3))
    old=0x1122334455667788;replacement=0x8877665544332211
    u.mem_write(operand,struct.pack('<Q',old))
    values=[old&0xffffffff,replacement&0xffffffff,replacement>>32,old>>32,0x12345678,operand,0x10203040]
    if not success:values[0]^=1
    for reg,value in zip(REGS,values):u.reg_write(reg,value)
    initial=dict(zip(REGS,values));u.reg_write(UC_X86_REG_ESP,0x70008000)
    u.mem_write(0x70008000,struct.pack('<I',0x71000000));u.reg_write(UC_X86_REG_EFLAGS,flags)
    m={'popfd':False,'queries':[],'native':False,'fallback':False,'writes':[]}
    def trace(u,address,size,_):
        if m['popfd'] and not exists:u.reg_write(UC_X86_REG_EFLAGS,u.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        opcode=bytes(u.mem_read(address,size));m['popfd']=opcode==b'\x9d'
        if opcode==b'\x0f\xa2':
            if not exists:raise AssertionError('CPUID executed without CPUID')
            leaf=u.reg_read(UC_X86_REG_EAX);m['queries'].append(leaf)
            vals=[maximum,0,0,0] if leaf==0 else [signature,0,0,0x100 if cx8 else 0]
            for reg,v in zip(REGS[:4],vals):u.reg_write(reg,v)
            u.reg_write(UC_X86_REG_EIP,address+size)
        if address==base+row['labels']['native_opcode']:m['native']=True
        if address==base+row['labels']['fallback_opcode']:
            m['fallback']=True;u.emu_stop()
    def write(u,kind,address,size,value,_):
        if operand<=address<operand+8:m['writes'].append({'address':address,'size':size,'if':bool(u.reg_read(UC_X86_REG_EFLAGS)&0x200)})
    u.hook_add(UC_HOOK_CODE,trace);u.hook_add(UC_HOOK_MEM_WRITE,write)
    u.emu_start(base+row['labels']['dispatch'],0x71000000,count=3000)
    family=(signature>>8)&15
    if family==15:family+=(signature>>20)&255
    native=exists and maximum>=1 and family>=5 and cx8
    rejected=reject is not None or offset%4!=0 or (operand&4095)>4088
    if m['fallback']!=bool(rejected and not native):raise AssertionError('Wrong memory admission')
    if m['native']!=native:raise AssertionError('Wrong CPU path')
    if m['fallback']:
        assert not m['writes'] and all(u.reg_read(r)==v for r,v in initial.items())
        assert u.reg_read(UC_X86_REG_EFLAGS)==flags
        return {'fallback':True,'reject':reject,'offset':offset}
    assert u.reg_read(UC_X86_REG_ESP)==0x70008004
    expected_flags=(flags|0x40) if success else (flags&~0x40)
    assert u.reg_read(UC_X86_REG_EFLAGS)==expected_flags,(hex(u.reg_read(UC_X86_REG_EFLAGS)),hex(expected_flags))
    for reg,value in initial.items():
        expected=(old&0xffffffff if reg==UC_X86_REG_EAX else old>>32) if not success and reg in [UC_X86_REG_EAX,UC_X86_REG_EDX] else value
        assert u.reg_read(reg)==expected
    assert struct.unpack('<Q',u.mem_read(operand,8))[0]==(replacement if success else old)
    if not native:assert m['writes'] and all(not r['if'] for r in m['writes'])
    # Cache must avoid a second CPUID sequence in the same loaded image.
    queries=len(m['queries']);u.reg_write(UC_X86_REG_ESP,0x70008000)
    u.mem_write(0x70008000,struct.pack('<I',0x71000000))
    u.emu_start(base+row['labels']['dispatch'],0x71000000,count=1000)
    assert len(m['queries'])==queries
    return {'native':native,'cpuid_queries':m['queries'],'success':success,'signature':hex(signature),'flags':hex(flags),'base':hex(base),'offset':offset}

def main():
    assert REVISION=='r13'
    state=json.loads((R2/'direct-driver-components.json').read_text());assert state['status']=='built'
    components=[r for r in state['components'] if r['changes']]
    if not components:raise AssertionError('No direct driver patches')
    # Whole-image paging overrides section flags. These drivers must never
    # receive a dispatcher that runs CLI before touching its private state.
    paged_drivers=[]
    for row in state['components']:
        original=pefile.PE(row['source'])
        if any(i.name==b'MmPageEntireDriver' for d in getattr(original,'DIRECTORY_ENTRY_IMPORT',[]) for i in d.imports):
            assert not row['changes'] and row['path'] is None
            paged_drivers.append(row['name'])
    results=[]
    for row in components:
        samples=[]
        for base in (0x82000000,0xa4000000):
            for success in (True,False):
                for exists,sig,cx8 in [(False,0x400,False),(True,0x480,True),(True,0x1532,True),(True,0x510,True),(True,0x650,False),(True,0x10f00,True)]:
                    samples.append(case(row,base,exists,sig,cx8,success=success))
        for reject in ('SMP','PDE_not_present','large_page','uncached','readonly','user_page'):
            samples.append(case(row,0x82000000,reject=reject))
        for off in (1,2,4092):samples.append(case(row,0x82000000,offset=off))
        for flags in (0x46,0x246,0x40246):samples.append(case(row,0x82000000,flags=flags))
        samples.append(case(row,0x82000000,maximum=0,cx8=True,signature=0x530))
        results.append({'name':row['name'],'sha256':row['sha256'],'cases':samples,'direct_sites':len(row['changes'])})
    record('direct-driver-tests.json',{'status':'pass','generated_utc':now(),'component_manifest_sha256':sha((R2/'direct-driver-components.json').read_bytes()),
        'driver_count':len(components),'direct_sites':sum(len(r['changes']) for r in components),'cases':sum(len(r['cases']) for r in results),
        'explicit_cpuid_model':True,'actual_CAS_machine_code_executed':True,'interrupt_state_and_registers_checked':True,
        'PTE_map_is_explicit_model_not_a_real_guest_kernel':True,'whole_image_pageable_drivers_retained':paged_drivers,
        'hardware_performance_measured':False,'results':results})
    print(json.dumps({'status':'pass','drivers':len(components),'cases':sum(len(r['cases']) for r in results)}))

if __name__=='__main__':main()
