"""Explicit CPU and PE fixture, not a running Windows system."""
import struct
from functools import lru_cache
from common import *
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

STACK,DATA,STUB,STOP,GDT,PCR=0x30000000,0x31000000,0x32000000,0x33000000,0x34000000,0xffdff000
META=json.loads((REPORTS/'etapa5-candidatos.json').read_text())['components']


def desc(base,access):return struct.pack('<HHBBBB',65535,base&65535,base>>16&255,access,0xcf,base>>24&255)


@lru_cache(maxsize=6)
def image(name,base):
    p=pefile.PE(data=Path(META[name]['path']).read_bytes());p.relocate_image(base);return p.get_memory_mapped_image()


def machine(name,base):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    raw=image(name,base);u.mem_map(base,(len(raw)+4095)&~4095);u.mem_write(base,raw)
    for addr,size in [(STACK,65536),(DATA,0x20000),(STUB,4096),(STOP,4096),(GDT,4096),(PCR,0x3000)]:u.mem_map(addr,size)
    for offset,base_addr,access in [(8,0,0x9a),(16,0,0x92),(24,PCR,0x92)]:u.mem_write(GDT+offset,desc(base_addr,access))
    u.reg_write(UC_X86_REG_GDTR,(0,GDT,4095,0));u.reg_write(UC_X86_REG_CS,8)
    for reg in [UC_X86_REG_DS,UC_X86_REG_ES,UC_X86_REG_SS]:u.reg_write(reg,16)
    u.reg_write(UC_X86_REG_FS,24);u.mem_write(PCR+0x20,struct.pack('<I',DATA+0x8000))
    u.reg_write(UC_X86_REG_ESP,STACK+0x8000);u.reg_write(UC_X86_REG_EFLAGS,0x202)
    return u


class Cpu:
    def __init__(self,has_cpuid,vendor='GenuineIntel',signature=0x483):
        self.has_cpuid=has_cpuid;self.vendor=vendor;self.signature=signature;self.cpuid_calls=[];self.msr_calls=[]
    def trace(self,u,address,size,_):
        if not self.has_cpuid and u.reg_read(UC_X86_REG_EFLAGS)&0x200000:
            u.reg_write(UC_X86_REG_EFLAGS,u.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        raw=bytes(u.mem_read(address,min(size,15)))
        if raw[:2] in [b'\x0f\x32',b'\x0f\x30']:
            self.msr_calls.append(hex(address));raise AssertionError('Unexpected MSR path')
        if raw[:2]==b'\x0f\x31':raise AssertionError('Unexpected unmodified RDTSC path')
        if raw[:2]==b'\x0f\xa2':
            assert self.has_cpuid,'CPUID executed with ID fixed'
            leaf=u.reg_read(UC_X86_REG_EAX);self.cpuid_calls.append(hex(leaf))
            if leaf==0:
                ebx,edx,ecx=struct.unpack('<III',self.vendor.encode());values=[4,ebx,ecx,edx]
            elif leaf==1:values=[self.signature,0xffffffff,0xffffffff,0xffffffff]
            else:values=[0x80000008,0xffffffff,0xffffffff,0xffffffff]
            for reg,value in zip([UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX],values):u.reg_write(reg,value)
            u.reg_write(UC_X86_REG_EIP,address+2)


def prepare(u,args):
    u.mem_write(STACK+0x8000,struct.pack('<'+'I'*(len(args)+1),STOP,*args));u.reg_write(UC_X86_REG_ESP,STACK+0x8000)


def finish_api(u,value,pop):
    sp=u.reg_read(UC_X86_REG_ESP);ret=struct.unpack('<I',u.mem_read(sp,4))[0]
    u.reg_write(UC_X86_REG_EAX,value&0xffffffff);u.reg_write(UC_X86_REG_ESP,sp+4+pop);u.reg_write(UC_X86_REG_EIP,ret)
