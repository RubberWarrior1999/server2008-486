"""Bounded RAM-only bootstrap exploration; BIOS replies are explicit fixtures."""
import struct
from collections import deque,Counter
from common import *
import build_bootmgr5 as b
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_16,UC_HOOK_CODE,UC_HOOK_INTR,UC_HOOK_INSN,UcError
from unicorn.x86_const import *

def run(raw,expected,ram_mb=64,load_base=0x20000,busy=0,fast=True):
    u=Uc(UC_ARCH_X86,UC_MODE_16);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(0,ram_mb*1024*1024);u.mem_write(load_base,raw)
    u.reg_write(UC_X86_REG_CS,load_base>>4);u.reg_write(UC_X86_REG_IP,0x1d8)
    u.reg_write(UC_X86_REG_EDX,0x80);u.reg_write(UC_X86_REG_EFLAGS,2)
    u.mem_write(0x413,struct.pack('<H',640));u.mem_write(0x40e,struct.pack('<H',0x9fc0))
    trace=deque(maxlen=32);ints=[];io=Counter();controls=[];calls=Counter();textout=[];reached=False
    def cf(m,value):m.reg_write(UC_X86_REG_EFLAGS,(m.reg_read(UC_X86_REG_EFLAGS)&~1)|int(value))
    def intr(m,num,_):
        ax=m.reg_read(UC_X86_REG_EAX);ints.append((num,hex(ax)))
        if num==0x15 and ax==0xe820:
            index=m.reg_read(UC_X86_REG_EBX);regions=[(0,0x9fc00,1),(0x100000,(ram_mb-1)*1024*1024,1)]
            assert index<len(regions);ptr=m.reg_read(UC_X86_REG_ES)*16+m.reg_read(UC_X86_REG_EDI)
            m.mem_write(ptr,struct.pack('<QQI',*regions[index]));m.reg_write(UC_X86_REG_EAX,0x534d4150)
            m.reg_write(UC_X86_REG_ECX,20);m.reg_write(UC_X86_REG_EBX,index+1 if index+1<len(regions) else 0);cf(m,False)
        elif num==0x15 and ax&65535==0xe801:
            for reg,v in [(UC_X86_REG_EAX,15360),(UC_X86_REG_EBX,(ram_mb-16)*16),(UC_X86_REG_ECX,15360),(UC_X86_REG_EDX,(ram_mb-16)*16)]:m.reg_write(reg,v)
            cf(m,False)
        elif num==0x15 and ax>>8&255==0x88:m.reg_write(UC_X86_REG_EAX,min(65535,(ram_mb-1)*1024));cf(m,False)
        elif num==0x12:m.reg_write(UC_X86_REG_EAX,640)
        elif num==0x10:textout.append(chr(ax&255));cf(m,False)
        elif num in [0x13,0x15]:cf(m,True)
        else:raise RuntimeError(('Unhandled interrupt',num,hex(ax)))
    def inp(m,port,size,_):
        io[('in',port,size)]+=1
        if port==0x64:return 2 if io[('in',port,size)]<=busy else 0
        if port==0x92:return 0
        raise RuntimeError(('Unknown input',hex(port),size))
    def out(m,port,size,value,_):
        io[('out',port,size,value)]+=1
        if port not in [0x60,0x64,0x92,0x70]:raise RuntimeError(('Unknown output',hex(port),value))
    def code(m,addr,size,_):
        nonlocal reached
        trace.append((hex(addr),bytes(m.mem_read(addr,size)).hex()))
        data=bytes(m.mem_read(addr,size));plain=data.lstrip(b'\x66\x67\x2e\x36\x3e\x26\x64\x65')
        if plain[:2] in [b'\x0f\x30',b'\x0f\x31',b'\x0f\x32',b'\x0f\xa2']:
            raise RuntimeError(('Unadmitted ISA',hex(addr),data.hex()))
        if plain[:2] in [b'\x0f\x20',b'\x0f\x22']:
            controls.append((hex(addr),data.hex()))
            if plain[2]>>3&7==4:raise RuntimeError(('Unadmitted CR4',hex(addr)))
        if plain[:1]==b'\xe8':calls[hex(addr)]+=1
        if addr>=0x400000:
            reached=True;m.emu_stop()
    u.hook_add(UC_HOOK_INTR,intr)
    if fast:
        # ISA oracle only at byte candidates in the immutable bootstrap prefix;
        # no Python hook on the millions of byte-copy loop instructions.
        for offset in range(0x3d80-2):
            if raw[offset:offset+2] in [b'\x0f\x30',b'\x0f\x31',b'\x0f\x32',b'\x0f\xa2',b'\x0f\x20',b'\x0f\x22']:
                u.hook_add(UC_HOOK_CODE,code,None,load_base+offset,load_base+offset)
        u.hook_add(UC_HOOK_CODE,code,None,0x400000,ram_mb*1024*1024-1)
    else:u.hook_add(UC_HOOK_CODE,code)
    u.hook_add(UC_HOOK_INSN,inp,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,out,None,1,0,UC_X86_INS_OUT)
    error=None
    try:u.emu_start(load_base+0x1d8,0,count=75000000 if fast else 3000000)
    except (UcError,RuntimeError,AssertionError) as exc:error=str(exc)
    p=pefile.PE(data=expected);base=p.OPTIONAL_HEADER.ImageBase;headers=p.OPTIONAL_HEADER.SizeOfHeaders
    loaded_headers=bytes(u.mem_read(base,headers))==expected[:headers]
    sections=[]
    for section in p.sections:
        initialized=min(section.SizeOfRawData,section.Misc_VirtualSize)
        loaded=bytes(u.mem_read(base+section.VirtualAddress,initialized))==section.get_data()[:initialized]
        zero=max(0,section.Misc_VirtualSize-section.SizeOfRawData)
        zero_ok=not any(u.mem_read(base+section.VirtualAddress+section.SizeOfRawData,zero)) if zero else True
        sections.append({'name':section.Name.rstrip(b'\0').decode(),'initialized_bytes':initialized,
            'initialized_bytes_match':loaded,'zero_fill_bytes':zero,'zero_fill_correct':zero_ok})
    report={'error':error,'eip':hex(u.reg_read(UC_X86_REG_EIP)),'cs':hex(u.reg_read(UC_X86_REG_CS)),
        'ss':hex(u.reg_read(UC_X86_REG_SS)),'ds':hex(u.reg_read(UC_X86_REG_DS)),'esp':hex(u.reg_read(UC_X86_REG_ESP)),
        'reached_high_code':reached,'native_output_mz_at_400000':bytes(u.mem_read(0x400000,2))==b'MZ',
        'interrupts':ints[-40:],'io':[(str(k),v) for k,v in io.items()],
        'controls':controls,'tail':list(trace),'top_calls':calls.most_common(12),'text':''.join(textout)[-500:],
        'ram_mb':ram_mb,'load_base':hex(load_base),'8042_initial_busy_polls':busy,
        'pe_headers_match':loaded_headers,'sections':sections,
        'native_output_matches_expected_pe':loaded_headers and all(s['initialized_bytes_match'] and s['zero_fill_correct'] for s in sections)}
    u.mem_unmap(0,ram_mb*1024*1024)
    return report

def main():
    raw=b.SOURCE.read_bytes();assert sha256(raw)==b.SOURCE_SHA
    report=run(raw,b.APP.read_bytes(),fast='--fast' in sys.argv)
    write_json('etapa7-exploracion-bootstrap.json',report);print(json.dumps(report))

if __name__=='__main__':main()
