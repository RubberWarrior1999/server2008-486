"""Native guest policy parsing and bootmgr self-check decision.

Explicit lab profile only; does not modify host BCD, trust or any guest store.
"""
import struct,itertools
from common import *
import fixture_stage5 as f
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *


def options(name,base,disable,testing,application_flag):
    u=f.machine(name,base);entry=f.DATA;out=f.DATA+0x100
    u.mem_write(entry,struct.pack('<I',application_flag));u.mem_write(entry+0x14,struct.pack('<I',f.DATA+0x200))
    query=0x2018b if name=='bootmgr' else 0x215e8
    getter=0x1e0ac if name=='bootmgr' else 0x1eb07
    requests=[]
    def boundary(m,addr,size,_):
        if addr!=base+getter:return
        sp=m.reg_read(UC_X86_REG_ESP);_,kind,ptr=struct.unpack('<III',m.mem_read(sp+4,12));requests.append(hex(kind))
        if kind not in [0x16000048,0x16000049]:f.finish_api(m,0xc0000034,12);return
        m.mem_write(ptr,bytes([int(disable if kind==0x16000048 else testing)]));f.finish_api(m,0,12)
    u.hook_add(UC_HOOK_CODE,boundary);f.prepare(u,[out,out+1]);u.reg_write(UC_X86_REG_EAX,entry)
    u.emu_start(base+query,f.STOP,count=2000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP
    actual=tuple(u.mem_read(out,2));assert actual==(int(disable),int(testing))
    return {'component':name,'base':hex(base),'nointegritychecks':disable,'testsigning':testing,
        'application_flag':application_flag,'native_results':actual,'requests':requests}


def selfcheck_failure_and_skip(disable):
    base=0x400000;u=f.machine('bootmgr',base);called=False
    def image_query(m,addr,size,_):
        if addr==base+0x1df01:
            m.mem_write(m.reg_read(UC_X86_REG_ECX),struct.pack('<I',f.META['bootmgr']['bytes']))
            m.mem_write(m.reg_read(UC_X86_REG_EDX),struct.pack('<I',base));f.finish_api(m,0,0)
    u.hook_add(UC_HOOK_CODE,image_query);f.prepare(u,[]);u.emu_start(base+0x3b65,f.STOP,count=3000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_EAX)==0xc0000098
    # Exercise the original decision following policy parsing in BmMain.
    u=f.machine('bootmgr',base);u.mem_write(f.STACK+0x8010,bytes([int(disable)]));u.reg_write(UC_X86_REG_ESP,f.STACK+0x8000)
    def decision(m,addr,size,_):
        nonlocal called
        if addr==base+0x3b65:called=True;f.finish_api(m,0xc0000098,0)
        elif addr in [base+0x11f8,base+0x13c2]:m.emu_stop()
    u.hook_add(UC_HOOK_CODE,decision);u.emu_start(base+0x11e2,f.STOP,count=100)
    assert called==(not disable)
    assert u.reg_read(UC_X86_REG_EIP)==base+(0x11f8 if disable else 0x13c2)
    return {'nointegritychecks':disable,'unsigned_selfcheck_status':'0xc0000098',
        'native_policy_branch_skips_selfcheck':disable,'integrity_verifier_binary_patched':False}


def main():
    results=[]
    for name in ['bootmgr','winload']:
        bases=[0x400000] if name=='bootmgr' else [0x400000,0x804d7000]
        for args in itertools.product(bases,[False,True],[False,True],[0,4]):results.append(options(name,*args))
    decisions=[selfcheck_failure_and_skip(value) for value in [False,True]]
    write_json('etapa5-pruebas-politica-cargador.json',{'generated_utc':utc_now(),'status':'pass',
        'native_policy_parse_cases':len(results),'native_selfcheck_decision_cases':len(decisions),
        'results':results,'decisions':decisions,'diagnostic_guest_profile_only':True,
        'host_bcd_or_trust_modified':False,'unsigned_core_component_acceptance_validated':False,
        'limitations':['BCD getter/image-query services are fixtures; native policy/parser/decision code executes.',
            'This does not prove full loader, kernel CI, protected-process or servicing acceptance of unsigned components.',
            'Future guest media must explicitly carry the diagnostic policy; no BCD store was created/edited here.']})
    print(json.dumps({'status':'pass','policy_cases':len(results),'decision_cases':len(decisions)}))


if __name__=='__main__':main()
