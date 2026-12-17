"""Exercise catalog initialization, real cleanup code and the original APC leak."""
from stage2lib import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
import itertools
import test_ci_phase2 as phase2

meta=json.loads((REPORTS/'ci-catalog-init-component.json').read_text());raw=Path(meta['path']).read_bytes();assert sha(raw)==meta['sha256']
public=json.loads((REPORTS/'symbols-v13-Vista-CI.dll.json').read_text())['symbols']
def rva(name):return public[name]['rva']
SP=0x30008000;FRAME=0x30009000;STOP=0x31000000
REGS=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
initial=[0x11223344,0x22334455,0x33445566,0x44556677,SP,FRAME+0x100,0x55667788,0x66778899]
def machine(data,base):
    u,p=phase2.machine(data,base)
    for reg,value in zip(REGS,initial):u.reg_write(reg,value)
    u.mem_write(SP,struct.pack('<9I',STOP,*([0]*8)))
    return u,p
def word(u,at):return struct.unpack('<I',u.mem_read(at,4))[0]
def put(u,at,value):u.mem_write(at,struct.pack('<I',value&0xffffffff))
def ret(u,status,n=0):phase2.return_from(u,status,n)
def wrapper_case(base,options,ready,status,sets_callbacks,flags):
    u,p=machine(raw,base);u.reg_write(UC_X86_REG_EFLAGS,flags);calls=[];ending=[]
    put(u,base+rva('g_CiOptions'),options);put(u,base+rva('g_MincrypkCallbacks'),base+rva('MinCrypKCallbacks') if ready else 0)
    needed=not options&6 and not ready;failed=needed and (status&0x80000000 or not sets_callbacks)
    def boundary(cpu,at,size,_):
        if at==base+rva('CiInitializePhase2'):
            calls.append('native_phase2')
            if not status&0x80000000 and sets_callbacks:put(cpu,base+rva('g_MincrypkCallbacks'),base+rva('MinCrypKCallbacks'))
            ret(cpu,status)
        elif at==base+meta['native_continuation_rva']:
            assert not failed;ending.append('native')
            assert cpu.reg_read(UC_X86_REG_ESP)==SP-8
            assert word(cpu,SP-8)==base+(0x28b8fe98-pefile.PE(data=raw).OPTIONAL_HEADER.ImageBase)
            assert word(cpu,SP-4)==32
            assert [cpu.reg_read(reg) for reg in REGS if reg!=UC_X86_REG_ESP]==[value for reg,value in zip(REGS,initial) if reg!=UC_X86_REG_ESP]
            cpu.emu_stop()
        elif at==STOP:
            assert failed;ending.append('failure')
            assert cpu.reg_read(UC_X86_REG_EAX)==(status if status&0x80000000 else 0xc0000001)
            assert cpu.reg_read(UC_X86_REG_ESP)==SP+36
            assert [cpu.reg_read(reg) for reg in REGS if reg not in [UC_X86_REG_EAX,UC_X86_REG_ESP]]==[v for reg,v in zip(REGS,initial) if reg not in [UC_X86_REG_EAX,UC_X86_REG_ESP]]
            cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary);u.emu_start(base+meta['hook_rva'],STOP+1,count=1000)
    assert ending==['failure' if failed else 'native'] and calls==(['native_phase2'] if needed else [])
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    return {'base':hex(base),'options':options,'ready':ready,'init_status':hex(status),'initializer_sets_callbacks':sets_callbacks,'route':ending[0]}

def catalog_cleanup_case(base,corrected):
    u,p=machine(raw if corrected else Path(meta['source']).read_bytes(),base);calls=[];counter=0;locks=0
    put(u,base+rva('g_CiOptions'),0);put(u,base+rva('g_MincrypkCallbacks'),0)
    def boundary(cpu,at,size,_):
        nonlocal counter,locks
        if at==base+rva('CiInitializePhase2'):
            calls.append('phase2');put(cpu,base+rva('g_MincrypkCallbacks'),base+rva('MinCrypKCallbacks'));ret(cpu,0)
        elif at==base+0x2b5c:
            sp=cpu.reg_read(UC_X86_REG_ESP);resume=word(cpu,sp)
            for n in range(8):put(cpu,FRAME+8+n*4,word(cpu,SP+4+n*4))
            put(cpu,FRAME,initial[5]);put(cpu,FRAME+4,STOP)
            cpu.reg_write(UC_X86_REG_EBP,FRAME);cpu.reg_write(UC_X86_REG_ESP,FRAME-0x60);cpu.reg_write(UC_X86_REG_EIP,resume)
        elif at==base+rva('KeEnterCriticalRegion'):
            counter-=1;calls.append('enter');ret(cpu,0)
        elif at==base+rva('ExAcquireResourceExclusiveLite'):
            locks+=1;calls.append('acquire');ret(cpu,1,8)
        elif at==base+rva('I_LoadCatalogCache'):
            calls.append('load_catalog')
            if not word(cpu,base+rva('g_MincrypkCallbacks')):
                cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_ESI,0);cpu.reg_write(UC_X86_REG_EIP,base+0xcd6f0)
            else:ret(cpu,0xc0000034)
        elif at==base+0x2d32:ret(cpu,0,8)
        elif at==base+rva('I_MapCatalog'):ret(cpu,0xc0000034,8)
        elif at==base+rva('ExReleaseResourceLite'):
            locks-=1;calls.append('release');ret(cpu,0)
        elif at==base+rva('KeLeaveCriticalRegion'):
            counter+=1;calls.append('leave');ret(cpu,0)
        elif at==base+0x2ba1:
            resume=word(cpu,cpu.reg_read(UC_X86_REG_ESP))
            for reg in [UC_X86_REG_EBX,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]:cpu.reg_write(reg,initial[REGS.index(reg)])
            cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EIP,resume)
    u.hook_add(UC_HOOK_CODE,boundary)
    try:u.emu_start(base+meta['hook_rva'],STOP,count=20000)
    except Exception as error:
        assert not corrected and 'READ_UNMAPPED' in str(error) and counter==-1 and locks==1
        return {'base':hex(base),'original_null_callback_fault_reproduced':True,'APC_delta':counter,'resource_held':locks,'calls':calls}
    assert corrected and counter==0 and locks==0
    assert u.reg_read(UC_X86_REG_EAX)==0xc0000034 and u.reg_read(UC_X86_REG_ESP)==SP+36
    assert calls==['phase2','enter','acquire','load_catalog','release','leave']
    return {'base':hex(base),'APC_delta':counter,'resource_held':locks,'returned_real_catalog_error':True,'calls':calls}

cases=[wrapper_case(*values) for values in itertools.product([0x400000,0x8206f000],[0,4,6,8],[False,True],[0,0xc0000017],[False,True],[0x202,0x247])]
cleanup=[catalog_cleanup_case(base,corrected) for base,corrected in itertools.product([0x400000,0x8206f000],[False,True])]
phase2.meta={**phase2.meta,'path':meta['path']}
native=[phase2.native_phase2(*values) for values in itertools.product([0x400000,0x8206f000],[0,0xc0000034],[0,0xc0000017])]
report('ci-catalog-init-tests.json',{'utc':now(),'status':'pass','candidate_sha256':meta['sha256'],'wrapper_cases':cases,
    'catalog_lock_and_APC_regressions':cleanup,'native_phase2_cases':native,'OS_dependencies_modeled_not_full_Windows':True,'runtime_installation_validated':False})
print(json.dumps({'status':'pass','wrapper_cases':len(cases),'catalog_lock_and_APC_regressions':len(cleanup),'native_phase2_cases':len(native)}))
