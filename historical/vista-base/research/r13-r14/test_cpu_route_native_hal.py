"""Execute both new paths with explicit CPUID/PIT/TSC device models."""
from common import *
from cpu_route import build_router, classify
from native_pm_hal import build_native_hal
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_INSN
from unicorn.x86_const import *
import pefile

REGS = [UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]

def route_case(exists, maximum, signature, flags, vendor='GenuineIntel'):
    raw, _ = build_router(); base=0x100000; stop=0x300000
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(base,4096);u.mem_write(base,raw);u.mem_map(0x200000,0x10000);u.mem_map(stop,4096)
    u.reg_write(UC_X86_REG_ESP,0x208000);u.mem_write(0x208000,struct.pack('<I',stop));u.reg_write(UC_X86_REG_EFLAGS,flags)
    preserved={r:0x11220000+i for i,r in enumerate(REGS[1:])}
    for r,v in preserved.items():u.reg_write(r,v)
    model={'popfd':False,'queries':[]}
    def trace(u,address,size,_):
        if model['popfd'] and not exists:u.reg_write(UC_X86_REG_EFLAGS,u.reg_read(UC_X86_REG_EFLAGS)&~0x200000)
        opcode=bytes(u.mem_read(address,size));model['popfd']=opcode==b'\x9d'
        if opcode==b'\x0f\xa2':
            if not exists:raise AssertionError('CPUID on a CPU without CPUID')
            leaf=u.reg_read(UC_X86_REG_EAX);model['queries'].append(leaf)
            chunks=struct.unpack('<III',vendor.encode('ascii'))
            values=[maximum,chunks[0],chunks[2],chunks[1]] if leaf==0 else [signature,0,0,0]
            for r,v in zip(REGS[:4],values):u.reg_write(r,v)
            u.reg_write(UC_X86_REG_EIP,address+2)
    u.hook_add(UC_HOOK_CODE,trace);u.emu_start(base,stop,count=300)
    expected=classify(exists,maximum,signature,vendor)['route']
    if u.reg_read(UC_X86_REG_EAX)!=expected:raise AssertionError('Wrong CPU route')
    # EBX is ABI-preserved; ECX/EDX are caller-saved by the GRUB4DOS interface.
    for r in [UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP]:
        if u.reg_read(r)!=preserved[r]:raise AssertionError('Router ABI violation')
    if u.reg_read(UC_X86_REG_ESP)!=0x208004:raise AssertionError('Router stack mismatch')
    return {'cpuid':exists,'max_leaf':maximum,'signature':hex(signature),'classification':classify(exists,maximum,signature,vendor),'queries':model['queries']}

def hal_case(cpu_hz,base,initial_ticks,timeout=False,signature=0x1532,vendor='GenuineIntel'):
    raw, meta=build_native_hal();pe=pefile.PE(data=raw);pe.relocate_image(base);mapped=pe.get_memory_mapped_image()
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM)
    u.mem_map(base,(len(mapped)+4095)&~4095);u.mem_write(base,mapped);u.mem_map(0x30000000,0x10000);u.mem_map(0x31000000,4096)
    m={'ticks':initial_ticks,'epoch':initial_ticks,'gate':False,'latch':65535,'byte':0,'writes':[], 'speaker':0x22}
    def output(u,port,size,value,_):
        m['writes'].append((port,value))
        if port==0x61:
            if value&1 and not m['gate']:m['epoch']=m['ticks']
            m['gate']=bool(value&1);m['speaker']=value
        if port==0x43 and value==0x80:
            m['ticks']+=221
            m['latch']=65535 if timeout else max(0,65535-(m['ticks']-m['epoch']))
            m['byte']=0
    def input(u,port,size,_):
        if port==0xe00 and size==4:return 0x123456
        if port==0x61:return m['speaker']
        if port!=0x42:raise AssertionError('Unexpected input port')
        value=(m['latch']>>(8*m['byte']))&255;m['byte']^=1;return value
    def trace(u,address,size,_):
        opcode=bytes(u.mem_read(address,2))
        if opcode==b'\x0f\xa2':
            leaf=u.reg_read(UC_X86_REG_EAX)
            chunks=struct.unpack('<III',vendor.encode('ascii'))
            values=[1,chunks[0],chunks[2],chunks[1]] if leaf==0 else [signature,0,0,0x1bf]
            for r,v in zip(REGS[:4],values):u.reg_write(r,v)
            u.reg_write(UC_X86_REG_EIP,address+2)
        if opcode==b'\x0f\x31':
            value=m['ticks']*cpu_hz//1193182
            u.reg_write(UC_X86_REG_EAX,value&0xffffffff);u.reg_write(UC_X86_REG_EDX,(value>>32)&0xffffffff)
            u.reg_write(UC_X86_REG_EIP,address+2)
        if opcode==b'\x0f\x0b':raise ValueError('Bounded calibration failed as intended')
    u.hook_add(UC_HOOK_CODE,trace);u.hook_add(UC_HOOK_INSN,input,None,1,0,UC_X86_INS_IN);u.hook_add(UC_HOOK_INSN,output,None,1,0,UC_X86_INS_OUT)
    results=[]
    for gap in (0,1,65536,1193182,100000000,0xffffffff):
        m['ticks']+=gap;u.reg_write(UC_X86_REG_ESP,0x30008000);u.mem_write(0x30008000,struct.pack('<II',0x31000000,0xe00))
        flags=0x246;u.reg_write(UC_X86_REG_EFLAGS,flags)
        saved={r:0x12340000+i for i,r in enumerate(REGS[1:])}
        for r,v in saved.items():u.reg_write(r,v)
        try:u.emu_start(base+meta['labels']['pm_read'],0x31000000,count=15000000)
        except ValueError:
            if timeout:return {'cpu_hz':cpu_hz,'timeout_rejected':True}
            raise
        if timeout:raise AssertionError('Unresponsive PIT accepted')
        if u.reg_read(UC_X86_REG_ESP)!=0x30008008:raise AssertionError('HAL stack mismatch')
        for r in (UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP):
            if u.reg_read(r)!=saved[r]:raise AssertionError('HAL register mismatch')
        if u.reg_read(UC_X86_REG_EFLAGS)!=flags:raise AssertionError('HAL flags mismatch')
        factor=struct.unpack('<I',u.mem_read(base+meta['labels']['factor'],4))[0]
        if vendor!='GenuineIntel' or (signature&0xff0)!=0x530:
            if factor!=0 or m['writes'] or u.reg_read(UC_X86_REG_EAX)!=0x123456:
                raise AssertionError('Non-P24T CPU did not use native port read')
            results.append(u.reg_read(UC_X86_REG_EAX));continue
        tsc=m['ticks']*cpu_hz//1193182
        expected=((tsc*factor)>>32)&0xffffff
        if u.reg_read(UC_X86_REG_EAX)!=expected:raise AssertionError('HAL arithmetic mismatch')
        ideal=3579545*2**32/cpu_hz
        if abs(factor-ideal)/ideal>0.00002:raise AssertionError('Frequency calibration inaccurate')
        if m['speaker']!=0x22:raise AssertionError('Speaker state not restored')
        results.append(u.reg_read(UC_X86_REG_EAX))
    return {'cpu_hz':cpu_hz,'base':hex(base),'initial_ticks':initial_ticks,'signature':hex(signature),'vendor':vendor,'factor':factor,'samples':results}

def main():
    cases=[]
    for exists in (False,True):
        for maximum,signature in [(0,0),(1,0x300),(1,0x400),(1,0x421),(1,0x520),(1,0x531),(1,0x600),(1,0xf00),(1,0x20f00)]:
            for flags in (0x202,0x246):cases.append(route_case(exists,maximum,signature,flags))
    for vendor in ('GenuineIntel','AuthenticAMD','CyrixInstead'):
        for stepping in range(16):
            cases.append(route_case(True,1,0x1530|stepping,0x246,vendor))
    for signature in (0x513,0x517,0x524,0x526,0x52c,0x543):
        cases.append(route_case(True,1,signature,0x246))
    timing=[]
    for hz in (62500000,83333333,100000000,233000000,3000000000):
        for base in (0x400000,0x82000000):
            for initial in (0,0x100000123):timing.append(hal_case(hz,base,initial))
    for signature,vendor in [(0x513,'GenuineIntel'),(0x526,'GenuineIntel'),(0x1531,'GenuineIntel'),(0x153f,'GenuineIntel'),(0x530,'AuthenticAMD')]:
        timing.append(hal_case(100000000,0x400000,0,signature=signature,vendor=vendor))
    # A million hardware polls is the real limit; keep the failed-device test
    # on the actual bounded loop rather than replacing its control flow.
    timing.append(hal_case(83333333,0x400000,0,timeout=True))
    binary,meta=build_native_hal()
    report={'status':'pass','router_cases':cases,'hal_cases':timing,'native_hal_sha256':sha(binary),'router_sha256':sha(build_router()[0]),'native_boot_validated':False,
        'device_models_explicit':True,'native_pe_control_flow_arithmetic_and_ABI_executed':True}
    (ROOT/'native/selector-native-tests.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'status':'pass','router_cases':len(cases),'hal_cases':len(timing)}))

if __name__=='__main__':main()
