"""Reproduce the missing-initialization fault and execute the CI repair on x86."""
from stage2lib import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import itertools

meta=json.loads((REPORTS/'ci-phase2-component.json').read_text())
public=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text())['symbols']
def rva(name):return public[name]['rva']
STACK=0x30008000;FRAME=0x30009000;STOP=0x31000000
REGS=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
def machine(raw,base):
    p=pefile.PE(data=raw);p.relocate_image(base);image=p.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,align(len(image),4096));u.mem_write(base,image)
    u.mem_map(0x30000000,0x10000);u.mem_map(STOP,4096)
    return u,p
def word(u,a):return struct.unpack('<I',u.mem_read(a,4))[0]
def put(u,a,value):u.mem_write(a,struct.pack('<I',value))
def return_from(u,status,nbytes):
    sp=u.reg_read(UC_X86_REG_ESP);ret=word(u,sp)
    u.reg_write(UC_X86_REG_EAX,status);u.reg_write(UC_X86_REG_ECX,0xabababab);u.reg_write(UC_X86_REG_EDX,0xcdcdcdcd)
    u.reg_write(UC_X86_REG_ESP,sp+4+nbytes);u.reg_write(UC_X86_REG_EIP,ret)

def wrapper_case(base,options,ready,init_status,sets_callbacks,flags):
    raw=Path(meta['path']).read_bytes();assert sha(raw)==meta['sha256']
    u,_=machine(raw,base);calls=[];initial=[0x11223344,0x22334455,0x33445566,0x44556677,STACK,FRAME,0,0x66778899]
    for reg,value in zip(REGS,initial):u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_EFLAGS,flags)
    put(u,base+rva('g_CiOptions'),options);put(u,base+rva('g_MincrypkCallbacks'),base+rva('MinCrypKCallbacks') if ready else 0)
    put(u,base+rva('g_PEAuthStateVariables'),1)
    init_needed=not options&6 and not ready
    failure=init_needed and (init_status&0x80000000 or not sets_callbacks)
    def boundary(cpu,at,size,_):
        if at==base+rva('CiInitializePhase2'):
            calls.append('phase2')
            if not init_status&0x80000000 and sets_callbacks:put(cpu,base+rva('g_MincrypkCallbacks'),base+rva('MinCrypKCallbacks'))
            return_from(cpu,init_status,0)
        elif at==base+rva('I_PELoadGRL'):
            calls.append('load-GRL');assert not failure
            assert [cpu.reg_read(reg) for reg in REGS]==[v-4 if reg==UC_X86_REG_ESP else v for reg,v in zip(REGS,initial)]
            assert cpu.reg_read(UC_X86_REG_EFLAGS)==flags
            if not options&6:assert word(cpu,base+rva('g_MincrypkCallbacks'))!=0
            return_from(cpu,0,0)
        elif at==base+rva('PEAuthStoreParameter'):
            sp=cpu.reg_read(UC_X86_REG_ESP);assert [word(cpu,sp+4),word(cpu,sp+8)]==[1,0]
            calls.append('mark-untrusted');return_from(cpu,0,8)
        elif at==base+meta['native_continuation_rva']:
            assert not failure and cpu.reg_read(UC_X86_REG_ESP)==STACK;cpu.emu_stop()
        elif at==base+meta['native_failure_epilog_rva']:
            assert failure and cpu.reg_read(UC_X86_REG_EAX)==0 and cpu.reg_read(UC_X86_REG_ESP)==STACK
            assert word(cpu,base+rva('g_PEAuthStateVariables'))==0;cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary);u.emu_start(base+meta['hook_rva'],STOP,count=1000)
    assert calls==(['phase2','mark-untrusted'] if failure else ['phase2','load-GRL'] if init_needed else ['load-GRL'])
    return {'base':hex(base),'options':options,'already_ready':ready,'initializer_status':hex(init_status),'initializer_sets_callbacks':sets_callbacks,'calls':calls,'native_failure_not_forged_as_success':bool(failure),'flags':hex(flags)}

def original_reproduction(base):
    u,_=machine(Path(meta['source']).read_bytes(),base)
    u.reg_write(UC_X86_REG_ESP,STACK);u.reg_write(UC_X86_REG_EBP,FRAME);u.reg_write(UC_X86_REG_ESI,0)
    put(u,base+rva('g_MincrypkCallbacks'),0);events=[]
    def boundary(cpu,at,size,_):
        if at==base+rva('CiInitializePhase2'):events.append('phase2')
        if at==base+rva('I_PELoadGRL'):events.append('GRL-before-init');cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary);u.emu_start(base+meta['hook_rva'],STOP,count=20)
    assert events==['GRL-before-init']
    # Execute the actual captured faulting instruction with its saved zero registers.
    u.reg_write(UC_X86_REG_EAX,0);u.reg_write(UC_X86_REG_ESI,0)
    try:u.emu_start(base+0xcd6f0,STOP,count=1)
    except Exception as error:
        assert 'READ_UNMAPPED' in str(error)
        return {'base':hex(base),'original_catalog_null_read_reproduced':True,'phase2_not_called_before_GRL':True}
    raise AssertionError('Original null read did not reproduce')

def native_phase2(base,config_status,revocation_status):
    """Execute actual CiInitializePhase2 and MinCrypK_Initialize, model OS I/O."""
    u,p=machine(Path(meta['path']).read_bytes(),base);calls=[];entered=set()
    put(u,STACK,STOP);u.reg_write(UC_X86_REG_ESP,STACK)
    head=base+rva('g_BootDriverList');put(u,head,head);put(u,head+4,head)
    imports={i.name.decode():i.address for d in p.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    put(u,imports['InitSafeBootMode'],0x30001000);put(u,0x30001000,1)
    modeled={rva('CipCheckConfigOptions'):('config',16,config_status),rva('ExInitializeResourceLite'):('resource',4,0),rva('I_LoadRevocationList'):('revocation-I/O',8,revocation_status),rva('PESetInitialState'):('PE-state',0,0),rva('MinCrypK_Cleanup'):('cleanup',0,0)}
    for name,count in [('EtwRegister',16),('EtwUnregister',8)]:
        stub=STOP+0x100+(0x20 if name=='EtwUnregister' else 0);put(u,imports[name],stub);modeled[stub-base]=(name,count,0)
    def boundary(cpu,at,size,_):
        if at in (base+rva('CiInitializePhase2'),base+rva('MinCrypK_Initialize')):entered.add(at-base)
        row=modeled.get(at-base)
        if row:
            name,count,status=row;calls.append(name)
            if name=='EtwRegister':
                sp=cpu.reg_read(UC_X86_REG_ESP);dest=word(cpu,sp+16);cpu.mem_write(dest,struct.pack('<Q',0x123456789))
            if name=='cleanup':put(cpu,base+rva('g_MincrypkCallbacks'),0)
            return_from(cpu,status,count)
    u.hook_add(UC_HOOK_CODE,boundary);u.emu_start(base+rva('CiInitializePhase2'),STOP,count=5000)
    expected=config_status if config_status&0x80000000 else revocation_status
    assert u.reg_read(UC_X86_REG_EAX)==expected and u.reg_read(UC_X86_REG_ESP)==STACK+4
    ready=not expected&0x80000000
    assert word(u,base+rva('g_MincrypkCallbacks'))==(base+rva('MinCrypKCallbacks') if ready else 0)
    assert rva('CiInitializePhase2') in entered
    if not config_status&0x80000000:assert rva('MinCrypK_Initialize') in entered
    return {'base':hex(base),'config_status':hex(config_status),'revocation_status':hex(revocation_status),'actual_native_phase2_executed':True,'actual_native_MinCrypK_initializer_executed':rva('MinCrypK_Initialize') in entered,'returned_status':hex(expected),'callbacks_ready':ready,'modeled_OS_boundaries':calls}

def main():
    cases=[wrapper_case(*v) for v in itertools.product((0x400000,0x81c68000),(0,4,6,8),(False,True),(0,0xc0000017,0xc000000d),(False,True),(0x202,0x246))]
    reproduced=[original_reproduction(base) for base in (0x400000,0x81c68000)]
    native=[native_phase2(*v) for v in itertools.product((0x400000,0x81c68000),(0,0xc0000034),(0,0xc0000017))]
    report('ci-phase2-tests.json',{'status':'pass','candidate_sha256':meta['sha256'],'wrapper_cases':cases,'original_regressions':reproduced,'native_phase2_cases':native,'CPU_model':'486','OS_dependencies_modeled_not_full_Windows':True,'runtime_installation_validated':False})
    print(json.dumps({'status':'pass','wrapper_cases':len(cases),'original_null_read_regressions':len(reproduced),'native_phase2_cases':len(native)}))

if __name__=='__main__':main()
