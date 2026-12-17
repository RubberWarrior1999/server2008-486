"""Executes real IN/OUT instructions against a scripted PIT latch device model.

No host I/O is performed. The model is not 86Box, an electrical PIT, a clock
source or a proof of Windows ownership of channel 0. Negative controls verify
the fixture detects torn reads and pending latch ownership problems.
"""
import json
import random
import struct
from common import *
import pit_reader
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_INSN
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

CODE, STACK, STOP = 0x100000, 0x200000, 0x100f00
PRESERVED = [UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
             UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP]


def run(raw_count, flags, advance_per_read, *, omit_latch=False, pending_latch=None,
        code_override=None, preserves_ecx=True):
    code = bytearray(pit_reader.build() if code_override is None else code_override)
    if omit_latch:
        assert code[4:6] == bytes.fromhex('e6 43')
        code[4:6] = b'\x90\x90'
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(CODE,4096);u.mem_map(STACK,4096)
    u.mem_write(CODE,bytes(code));u.mem_write(STACK+0x800,struct.pack('<I',STOP))
    u.reg_write(UC_X86_REG_ESP,STACK+0x800);u.reg_write(UC_X86_REG_EFLAGS,flags)
    original = {reg: 0xaabbcc00+i for i,reg in enumerate(PRESERVED)}
    for reg,value in original.items(): u.reg_write(reg,value)
    live = raw_count
    latched = pending_latch
    byte_index = 0
    events = []
    def out_port(machine,port,size,value,_):
        nonlocal latched
        assert (port,size,value)==(0x43,1,0)
        assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x200
        # Real PIT ignores a new counter latch while an earlier count latch
        # has not been consumed. We model that ownership limitation explicitly.
        if latched is None: latched=live
        events.append(['out',port,size,value])
    def in_port(machine,port,size,_):
        nonlocal live,latched,byte_index
        assert (port,size)==(0x40,1)
        assert not machine.reg_read(UC_X86_REG_EFLAGS)&0x200
        value = ((latched if latched is not None else live)>>(8*byte_index))&255
        events.append(['in',port,size,value])
        live=(live-advance_per_read)&65535
        byte_index+=1
        if byte_index==2: latched=None
        return value
    u.hook_add(UC_HOOK_INSN,in_port,None,1,0,UC_X86_INS_IN)
    u.hook_add(UC_HOOK_INSN,out_port,None,1,0,UC_X86_INS_OUT)
    u.emu_start(CODE,STOP,count=50)
    assert u.reg_read(UC_X86_REG_EIP)==STOP
    assert u.reg_read(UC_X86_REG_ESP)==STACK+0x804
    assert u.reg_read(UC_X86_REG_EFLAGS)==flags
    for reg,value in original.items():
        if reg==UC_X86_REG_ECX and not preserves_ecx: continue
        assert u.reg_read(reg)==value
    assert [e[0] for e in events]==(['in','in'] if omit_latch else ['out','in','in'])
    return u.reg_read(UC_X86_REG_EAX),events


def main():
    import pefile
    import hal_486_tlb_candidate as hal
    source=hal.SOURCE.read_bytes()
    assert sha256(source)==hal.SOURCE_SHA
    original_reader=pefile.PE(data=source).get_data(0x12728,0x17)
    assert original_reader==bytes.fromhex('9c fa b000 e643 eb00 e440 eb00 0fb6c8 e440 8ae8 8bc1 9d c3')
    rng=random.Random(0x825427)
    counts=[0,1,0xff,0x100,0x1200,0xff00,0xffff]+[rng.randrange(65536) for _ in range(128)]
    executions=original_executions=0
    for count in counts:
        for flags in [2,0x202,0x402,0xed7]:
            for advance in [0,1,257]:
                value,events=run(count,flags,advance)
                assert value==count, (count,flags,advance,value)
                executions+=1
                original_value,original_events=run(count,flags,advance,
                    code_override=original_reader,preserves_ecx=False)
                assert original_value==value and original_events==events
                original_executions+=1
    latched,_=run(0x1200,0x202,1)
    torn,_=run(0x1200,0x202,1,omit_latch=True)
    assert latched==0x1200 and torn==0x1100
    stale,_=run(0x1200,0x202,1,pending_latch=0x5678)
    assert stale==0x5678, 'Device ownership negative control not exposed'
    normalizations=0
    for reload in [2,17,1000,65536]:
        for raw in ([1,reload] if reload!=65536 else [0,1,65535]):
            phase=pit_reader.normalize_mode2(raw,reload=reload)
            assert phase==raw%reload
            normalizations+=1
    invalid=[dict(reload=0),dict(reload=1),dict(reload=65537),dict(reload=65536,mode=3),
             dict(reload=65536,rw_format=1),dict(reload=65536,binary=False),
             dict(reload=65536,exclusive_access=False),dict(reload=65536,stable_configuration=False),
             dict(reload=65536,no_pending_latch_or_status=False)]
    for kwargs in invalid:
        try: pit_reader.normalize_mode2(1,**kwargs)
        except ValueError: pass
        else: raise AssertionError('Unsupported normalization contract admitted')
    for raw,reload in [(0,1000),(1001,1000),(-1,65536),(65536,65536)]:
        try: pit_reader.normalize_mode2(raw,reload=reload)
        except ValueError: pass
        else: raise AssertionError('Invalid raw count admitted')
    code=pit_reader.build()
    disassembly=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,0))
    allowed={'pushfd','cli','xor','out','in','mov','xchg','movzx','popfd','ret'}
    assert sum(i.size for i in disassembly)==len(code)
    assert all(i.mnemonic in allowed for i in disassembly)
    CANDIDATES.mkdir(exist_ok=True)
    (CANDIDATES/'pit-channel0-latch-reader.experimental.bin').write_bytes(code)
    report={'generated_utc':utc_now(),'status':'pass','kind':'486_code_with_scripted_port_device',
        'reader_execution_cases':executions,'normalization_cases':normalizations,
        'original_hal_reader_cases':original_executions,'original_hal_reader_rva':'0x12728',
        'original_hal_reader_bytes':original_reader.hex(),'original_hal_source_sha256':hal.SOURCE_SHA,
        'normalization_rejections':len(invalid)+4,'negative_controls':{
            'latched_read':hex(latched),'without_latch_torn_read':hex(torn),
            'pending_latch_returns_old_count':hex(stale)},'code_bytes':len(code),'code_sha256':sha256(code),
        'disassembly':[{'offset':hex(i.address),'asm':i.mnemonic+' '+i.op_str} for i in disassembly],
        'host_ports_accessed':False,'hal_integrated':False,
        'limitations':['Port device callbacks are a bounded scripted model, not 86Box or physical hardware.',
            'Exclusive channel access, active read format, mode and pending latch state are caller preconditions.',
            'No counter reprogramming, IRQ integration, elapsed bound provider or long IF=0 solution.',
            'Python normalization checks are not a guest runtime enforcement backend.']}
    write_json('etapa2-pruebas-pit-lector.json',report)
    print(json.dumps({k:report[k] for k in ['status','reader_execution_cases','normalization_cases','normalization_rejections','code_bytes']}))


if __name__=='__main__': main()
