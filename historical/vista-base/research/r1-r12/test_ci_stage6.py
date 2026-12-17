"""Native winload CI initialization -> image-validation flags; services modeled.

This does not load or authenticate a PE and never changes host trust/BCD.
"""
import struct,itertools
from common import *
import fixture_stage5 as f
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

def execute(base,disable,testing,failure):
    u=f.machine('winload',base);allocated=[];freed=[];catalogs=[];reported=[];requests=[]
    entry=base+0x7fc20;u.mem_write(entry,bytes(0x20));u.mem_write(entry+0x14,struct.pack('<I',f.DATA+0x800))
    status=0xc0000034
    def boundary(m,address,size,_):
        rva=address-base;sp=m.reg_read(UC_X86_REG_ESP)
        if rva==0x1eb07:
            _,kind,ptr=struct.unpack('<III',m.mem_read(sp+4,12));requests.append(hex(kind))
            assert kind in [0x16000048,0x16000049]
            m.mem_write(ptr,bytes([int(disable if kind==0x16000048 else testing)]));f.finish_api(m,0,12)
        elif rva==0x4830:
            _,out=struct.unpack('<II',m.mem_read(sp+4,8));index=len(allocated)+1
            if failure==index:f.finish_api(m,status,8)
            else:
                ptr=f.DATA+0x1000+index*0x100;allocated.append(ptr)
                m.mem_write(out,struct.pack('<I',ptr));f.finish_api(m,0,8)
        elif rva==0x21699:
            catalogs.append(struct.unpack('<IIII',m.mem_read(sp+4,16)))
            f.finish_api(m,status if failure==3 else 0,16)
        elif rva==0x27e6f:
            freed.append(struct.unpack('<I',m.mem_read(sp+4,4))[0]);f.finish_api(m,0,4)
        elif rva==0x4a71:reported.append(True);f.finish_api(m,0,0)
    u.hook_add(UC_HOOK_CODE,boundary);f.prepare(u,[f.DATA+0x900])
    u.emu_start(base+0x3ba2,f.STOP,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==f.STOP and u.reg_read(UC_X86_REG_ESP)==f.STACK+0x8008
    actual=u.reg_read(UC_X86_REG_EAX);expected=0 if disable or failure==0 else status
    assert actual==expected and len(reported)==int(not disable and failure!=0)
    assert allocated==freed
    state=struct.unpack('<I',u.mem_read(base+0x7b69c,4))[0]
    assert state==(0 if failure else 1 if disable else 2)
    flags={}
    for name in ['ntoskrnl.exe','hal.dll','ntdll.dll','disk.sys','unknown.sys']:
        ptr=f.DATA+0x2000;u.mem_write(ptr,(name+'\0').encode('utf-16-le'));f.prepare(u,[ptr])
        u.emu_start(base+0x491f,f.STOP,count=10000)
        assert u.reg_read(UC_X86_REG_EIP)==f.STOP
        value=u.reg_read(UC_X86_REG_EAX);flags[name]=hex(value)
        assert value==(0 if failure else 0x10 if disable else 0x270 if name in ['ntoskrnl.exe','hal.dll'] else 0x210),(name,value)
    return {'base':hex(base),'nointegritychecks':disable,'testsigning':testing,'modeled_failure_step':failure,
        'status':hex(actual),'native_ci_state':state,'native_image_flags':flags,
        'allocated_strings_freed':len(freed),'native_policy_requests':requests}

def main():
    results=[execute(*args) for args in itertools.product([0x400000,0x804d7000],[False,True],[False,True],[0,1,2,3])]
    write_json('etapa6-pruebas-politica-ci.json',{'generated_utc':utc_now(),'status':'pass',
        'native_ci_initialization_cases':len(results),'native_image_flag_cases':len(results)*5,'results':results,
        'host_bcd_or_trust_modified':False,'image_authentication_or_unsigned_core_acceptance_validated':False,
        'limitations':['BCD getters, string allocation, catalog registration, free and error reporting are fixtures.',
            'Native option parsing, CI state decisions and image-flag selection execute.',
            'Actual certificate/hash verification, loader acceptance, kernel CI and servicing are not exercised.']})
    print(json.dumps({'status':'pass','native_ci_initializations':len(results),'native_image_flags':len(results)*5}))

if __name__=='__main__':main()
