"""Extend the immutable Vista EH3/MDL builder with CPU decode and driver CX8.

The emitter adapter retains the tested native frame/cleanup/atomic code. Unique
interception counts and discarded literal bytes are asserted, never guessed.
"""
import struct
from common import *
import vista_cx8_bridge as legacy

ORIGINAL_BUILD=legacy.build
ORIGINAL_CODE=legacy.Code

def build(rva,cycle_rva):
    frozen=json.loads((REPORTS/'etapa6-resumen.json').read_text())['test_source_sha256']['vista_cx8_bridge.py']
    assert sha256(Path(legacy.__file__).read_bytes())==frozen
    _,original=ORIGINAL_BUILD()
    public=json.loads((PLAN/'evidencias/etapa5-simbolos.json').read_text())['components']['kernel']
    assert public['source_sha256']==legacy.vs.KERNEL_SHA
    valid=public['symbols']['MmIsAddressValid']['rva']
    probe=original['symbols']['ProbeForRead']

    class Emitter(ORIGINAL_CODE):
        def __init__(self,address):
            super().__init__(address);self.skip=False;self.hits={'user_probe':0,'kernel_decode':0,'kernel_end':0};self.extras=False
        def emit(self,raw):
            if self.skip:return
            if ''.join(raw.split()).lower()=='fb8b7e686a016a0457':
                self.hits['user_probe']+=1
                super().emit('fb 8b7e68 6a01 6a02 57');self.branch('e8',probe)
                self.cpu_test();self.emit('66813f0fc7');self.branch('0f84','user_nolock')
                super().emit('6a01 6a04 57');return
            super().emit(raw)
        def branch(self,op,target):
            if not self.skip:super().branch(op,target)
        def address(self,target):
            if not self.skip:super().address(target)
        def label(self,name):
            if name=='kernel':
                self.hits['kernel_decode']+=1;super().label(name);self.kernel_decode()
                self.skip_start=len(self.data);self.skip=True;return
            if self.skip:
                if name!='kernel_pointer':return
                # The old builder appends 55 literal site RVAs directly, outside
                # emit(). Remove only those ignored-list literals.
                assert len(self.data)-self.skip_start==4*len(original['kernel_sites'])
                del self.data[self.skip_start:];self.skip=False;self.hits['kernel_end']+=1
            super().label(name)
        def cpu_test(self):
            self.emit('66813f0fa2');self.branch('0f84','cpu_cpuid')
            self.emit('66813f0f31');self.branch('0f84','cpu_rdtsc')
        def code_present(self,offset):
            self.emit('57' if offset==0 else f'8d47{offset:02x}50')
            self.branch('e8',valid);self.emit('84c0');self.branch('0f84','cleanup')
        def kernel_decode(self):
            self.emit('fa 8b7e68 83fffb');self.branch('0f87','cleanup')
            self.code_present(0);self.code_present(1);self.cpu_test()
            self.emit('66813f0fc7');self.branch('0f84','kernel_nolock')
            self.code_present(3)
            self.emit('813ff00fc70e');self.branch('0f84','kernel_esi')
            self.emit('813ff00fc70f');self.branch('0f84','kernel_edi')
            self.emit('813ff00fc74d');self.branch('0f85','cleanup')
            self.code_present(4);self.emit('807f0400');self.branch('0f85','cleanup')
            for name,offset,length in [('ebp',0x60,5),('esi',0x58,4),('edi',0x54,4)]:
                self.label('kernel_'+name);self.emit(f'c745d0{length:02x}000000 8b7e{offset:02x}')
                self.branch('e9','kernel_pointer')
        def finish(self):
            if not self.extras:
                self.extras=True
                assert self.hits=={'user_probe':1,'kernel_decode':1,'kernel_end':1}
                self.label('cpu_cpuid');self.emit('fa 8b4644 31db31c931d2 85c0')
                self.branch('0f84','cpu_leaf0');self.emit('83f801');self.branch('0f84','cpu_leaf1')
                self.emit('31c0');self.branch('e9','cpu_store')
                self.label('cpu_leaf0');self.emit('b801000000');self.branch('e9','cpu_store')
                self.label('cpu_leaf1');self.emit('b800040000 ba01000000')
                self.label('cpu_store');self.emit('894644 895e5c 894e40 89563c')
                self.branch('e9','cpu_done')
                self.label('cpu_rdtsc');self.emit('fa6a00');self.branch('e8',cycle_rva)
                self.emit('894644 89563c')
                self.label('cpu_done');self.emit('83466802 c745d401000000');self.branch('e9','cleanup')
                self.label('user_nolock');self.emit('6a01 6a03 57');self.branch('e8',probe)
                self.emit('807f020e');self.branch('0f84','nolock_esi')
                self.emit('807f020f');self.branch('0f84','nolock_edi')
                self.emit('807f024d');self.branch('0f85','cleanup')
                self.emit('6a01 6a04 57');self.branch('e8',probe)
                self.emit('807f0300');self.branch('0f85','cleanup')
                self.emit('c745d004000000 8b7e60');self.branch('e9','admit')
                self.label('nolock_esi');self.emit('c745d003000000 8b7e58');self.branch('e9','admit')
                self.label('nolock_edi');self.emit('c745d003000000 8b7e54');self.branch('e9','admit')
                self.label('kernel_nolock');self.code_present(2)
                self.emit('807f020e');self.branch('0f84','kernel_nolock_esi')
                self.emit('807f020f');self.branch('0f84','kernel_nolock_edi')
                self.emit('807f024d');self.branch('0f85','cleanup')
                self.code_present(3);self.emit('807f0300');self.branch('0f85','cleanup')
                self.emit('c745d004000000 8b7e60');self.branch('e9','kernel_pointer')
                self.label('kernel_nolock_esi');self.emit('c745d003000000 8b7e58');self.branch('e9','kernel_pointer')
                self.label('kernel_nolock_edi');self.emit('c745d003000000 8b7e54');self.branch('e9','kernel_pointer')
            return super().finish()

    previous=(legacy.Code,legacy.CODE_RVA)
    try:
        legacy.Code=Emitter;legacy.CODE_RVA=rva;code,record=ORIGINAL_BUILD()
    finally:legacy.Code,legacy.CODE_RVA=previous
    record['symbols']['MmIsAddressValid']=valid
    record.update({'kernel_site_policy':'validated opcode, UP and ordinary-memory admission; not a fixed-image whitelist',
        'cpu_emulation':['CPUID: max leaf 1, family 4, FPU only, unknown vendor','RDTSC: defined synthetic-cycle helper'],
        'cpu_emulation_does_not_claim_msr_or_simd_support':True,'cycle_helper_rva':cycle_rva,
        'admitted_cx8_encodings':['f00fc70e','f00fc70f','f00fc74d00','0fc70e','0fc70f','0fc74d00'],
        'native_memory_manager_execution_validated':False})
    return code,record
