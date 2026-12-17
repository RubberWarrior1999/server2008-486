"""Compare complete stolen blocks with original CX8 and retained W2K CAS64."""
from pathlib import Path
import itertools
import json
import random
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from common import PLAN, sha256, utc_now
import pefile
import capstone
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import *
import test_direct_kernel_cx8 as test
import cx8_primitive_v2 as primitive

RUN=test.RUN
original=pefile.PE(str(RUN/'nt486krn.kernel-alignment-r5.exe'))


def machine(base,change,match,restore=False):
    previous=test.test.t.UC_CPU_X86_486
    try:
        test.test.t.UC_CPU_X86_486=UC_CPU_X86_PENTIUM
        u=test.test.t.machine(base)
    finally:test.test.t.UC_CPU_X86_486=previous
    pointer=0x9000012c
    u.mem_map(pointer&~4095,8192)
    u.mem_map(0x98765000,4096)
    u.mem_map(0xc0000000,0x400000)
    u.mem_write(0xc0300000+((pointer>>20)&0xffc),struct.pack('<I',3))
    u.mem_write(0xc0000000+((pointer>>10)&0x3ffffc),struct.pack('<I',3))
    u.mem_write(pointer,struct.pack('<Q',0x1111222233334444))
    values=[0x33334444^int(not match),0xccccdddd,0xaaaabbbb,0x11112222,0x98765430,0x98765440,0x98765450]
    values[{'esi':4,'edi':5,'ebp':6}[change['operand']]]=pointer
    for reg,value in zip(test.test.t.REGS,values):u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_ESP,test.test.t.STACK+0xe000)
    u.reg_write(UC_X86_REG_EFLAGS,0x646)
    u.mem_write(base+test.LABELS['mode'],b'\x02')
    site=int(change['site'],16)
    if restore:u.mem_write(base+site,original.get_data(site,change['length']))
    return u,pointer


def state(u,pointer):
    return {'registers':[u.reg_read(r) for r in test.test.t.REGS],
        'esp':u.reg_read(UC_X86_REG_ESP),'eip':u.reg_read(UC_X86_REG_EIP),'flags':u.reg_read(UC_X86_REG_EFLAGS),
        'pair':bytes(u.mem_read(pointer,8)).hex(),
        'stack':bytes(u.mem_read(test.test.t.STACK+0xe000,256)).hex()}


def main():
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    results=[]
    for base,change,match in itertools.product([0x400000,0x8a00a000],test.META['changes'],[False,True]):
        site=int(change['site'],16)
        rows=list(decoder.disasm(original.get_data(site,change['length']),site))
        assert sum(r.size for r in rows)==change['length']
        native,pointer=machine(base,change,match,True)
        native.emu_start(base+site,0,count=len(rows))
        expected=state(native,pointer)
        software,pointer=machine(base,change,match)
        software.emu_start(base+site,expected['eip'],count=20000)
        actual=state(software,pointer)
        assert expected==actual,(change,expected,actual)
        results.append({'base':hex(base),'site':change['site'],'match':match,
            'original_instructions':len(rows),'continuation':hex(actual['eip']),'equivalent':True})
    w2k_path=PLAN.parent/'win2000-386-plan/expanded/ntoskrnl.exe'
    w2k=w2k_path.read_bytes()
    assert sha256(w2k)=='84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152'
    native_code=pefile.PE(data=w2k).get_data(0x64278,0x32)
    core=primitive.build()[0]
    engines=[]
    for code in [native_code,core]:
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
        for page in [0x100000,0x200000,0x300000]:u.mem_map(page,4096)
        u.mem_write(0x100000,code);engines.append(u)
    rng=random.Random(2000486)
    for number in range(256):
        old=rng.getrandbits(64);new=rng.getrandbits(64)
        expected=old if number%4==0 else old^(1 if number%4==1 else 1<<32 if number%4==2 else 1|(1<<32))
        outcomes=[]
        for index,u in enumerate(engines):
            for at,value in [(0x200000,old),(0x200010,new),(0x200020,expected)]:u.mem_write(at,struct.pack('<Q',value))
            if index==0:
                u.mem_write(0x300800,struct.pack('<III',0x100f00,0x200020,0x200030))
                for reg,value in [(UC_X86_REG_ECX,0x200000),(UC_X86_REG_EDX,0x200010)]:u.reg_write(reg,value)
            else:
                u.mem_write(0x300800,struct.pack('<I',0x100f00))
                for reg,value in [(UC_X86_REG_EDI,0x200000),(UC_X86_REG_EAX,expected&0xffffffff),
                    (UC_X86_REG_EDX,expected>>32),(UC_X86_REG_EBX,new&0xffffffff),(UC_X86_REG_ECX,new>>32)]:u.reg_write(reg,value)
            u.reg_write(UC_X86_REG_ESP,0x300800);u.reg_write(UC_X86_REG_EFLAGS,0x202)
            u.emu_start(0x100000,0x100f00,count=100)
            outcomes.append((bytes(u.mem_read(0x200000,8)).hex(),u.reg_read(UC_X86_REG_EAX),u.reg_read(UC_X86_REG_EDX)))
        assert outcomes[0]==outcomes[1],(number,outcomes)
    report={'generated_utc':utc_now(),'status':'direct_replay_and_w2k_pass',
        'kernel_sha256':test.META['sha256'],'native_replay_cases':results,
        'w2k_source':str(w2k_path),'w2k_sha256':sha256(w2k),'w2k_rva':'0x64278','w2k_differential_cases':256,
        'scope':'Actual x86 routine instructions; modeled UP resident RAM, PTEs and CPU; not live hardware validation'}
    (RUN/'direct-cx8-r6-replay-tests.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps({'status':report['status'],'replay_cases':len(results),'w2k_cases':256}))


if __name__=='__main__':main()
