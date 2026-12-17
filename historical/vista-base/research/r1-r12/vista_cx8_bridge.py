"""Vista-specific CPL3 #UD/CX8 bridge prototype, emitted as separate code.

No input PE is modified. Packaging/early CPU support/physical MM remain separate.
Only UP/non-PAE/flat ordinary RAM and three exact opcode forms are admitted.
User and pageable kernel admission require PASSIVE_LEVEL, IF and an MDL.
Resident kernel fast path requires pinned kernel sites and valid writable PTEs.
"""
import struct
from common import *
import vista_symbols as vs
import cx8_primitive_v2 as primitive
import pefile

CODE_RVA=0x3ac000
HOOK=0x5957e
EXIT=0x58368
ORIGINAL=bytes.fromhex('8b5d60 8b7d68')


class Code:
    def __init__(self,rva):self.rva=rva;self.data=bytearray();self.labels={};self.fixups=[]
    def emit(self,raw):self.data.extend(bytes.fromhex(raw))
    def label(self,name):self.labels[name]=self.rva+len(self.data)
    def branch(self,op,target):
        self.emit(op);self.fixups.append((len(self.data),target));self.data.extend(bytes(4))
    def address(self,target):
        # PIC call/pop/add, no new base relocation or hard-coded image base.
        self.emit('e80000000058 05');self.fixups.append((len(self.data),target,'address'));self.data.extend(bytes(4))
    def finish(self):
        for fix in self.fixups:
            off,target,*kind=fix
            dest=self.labels[target] if isinstance(target,str) else target
            origin=self.rva+off-2 if kind else self.rva+off+4
            struct.pack_into('<i',self.data,off,dest-origin)
        return bytes(self.data)


def build():
    report=json.loads((REPORTS/'etapa3-simbolos-kernel.json').read_text(encoding='utf-8'))
    raw=vs.KERNEL.read_bytes()
    if sha256(raw)!=vs.KERNEL_SHA:raise ValueError('Exact Vista source required')
    pe=pefile.PE(data=raw)
    if pe.get_data(HOOK,6)!=ORIGINAL:raise ValueError('Dispatch bytes mismatch')
    trap=report['types']['_KTRAP_FRAME']['members']
    expected={'Eax':0x44,'Edx':0x3c,'Ecx':0x40,'Ebx':0x5c,'Edi':0x54,'Esi':0x58,
              'Ebp':0x60,'Eip':0x68,'SegCs':0x6c,'EFlags':0x70,'HardwareSegSs':0x78,'SegDs':0x38}
    if any(trap[k]['offset']!=v for k,v in expected.items()):raise ValueError('Unexpected native Vista trap layout')
    mdl=report['types']['_MDL']
    if mdl['bytes']!=28 or mdl['members']['MdlFlags']['offset']!=6 or mdl['members']['ByteOffset']['offset']!=24:
        raise ValueError('Unexpected Vista MDL layout')
    if report['types']['_KPCR']['members']['Irql']['offset']!=0x24:
        raise ValueError('Unexpected Vista IRQL location')
    syms={n:v['rva'] for n,v in report['symbols'].items()}
    static=json.loads((REPORTS/'etapa3-auditoria-kernel.json').read_text(encoding='utf-8'))
    if static['kernel_sha256']!=vs.KERNEL_SHA:raise ValueError('Kernel audit identity mismatch')
    kernel_sites={int(hit['rva'],16):bytes.fromhex(hit['bytes']) for hit in static['sites'] if hit['category']=='cmpxchg8b'}
    forms={bytes.fromhex('f00fc70e'):'esi',bytes.fromhex('f00fc70f'):'edi',bytes.fromhex('f00fc74d00'):'ebp'}
    if len(kernel_sites)!=55 or any(raw not in forms for raw in kernel_sites.values()):
        raise ValueError('Kernel instruction inventory changed')
    if any(pe.get_data(site,len(raw))!=raw for site,raw in kernel_sites.items()):
        raise ValueError('Kernel site bytes changed')
    c=Code(CODE_RVA)
    # Native entry already saved full frame in EBP; preserve it for native exit.
    c.label('wrapper');c.emit('55');c.branch('e8','worker');c.emit('85c0');c.branch('0f84','fallback')
    c.branch('e9',EXIT)
    c.label('fallback');c.data.extend(ORIGINAL);c.branch('e9',HOOK+6)
    c.label('worker')
    c.emit('55 89e5 81ec90000000 53 56 57 8965e8')
    for off in [0xe4,0xe0,0xdc,0xd4]:c.emit(f'c745{off:02x}00000000')
    c.emit('8b4508 8945d8 64a100000000 8945f0')
    c.address(syms['_except_handler3']);c.emit('8945f4 c74580ffffffff')
    c.address('filter');c.emit('894584');c.address('exception');c.emit('894588')
    c.emit('8d4580 8945f8 c745fc00000000 8d45f0 64a300000000')
    # All paths require one initialized CPU; high IRQL is resident-fast-path only.
    c.address(syms['KeNumberProcessors']);c.emit('803801');c.branch('0f85','cleanup')
    c.emit('8b75d8 f7467000000200');c.branch('0f85','cleanup')
    c.emit('66837e6c08');c.branch('0f84','kernel')
    c.emit('64803d2400000000');c.branch('0f85','cleanup')
    c.emit('66837e6c1b');c.branch('0f85','cleanup')
    c.emit('66837e7823');c.branch('0f85','cleanup')
    c.emit('66837e3823');c.branch('0f85','cleanup')
    c.emit('f7467000000200');c.branch('0f85','cleanup')
    c.emit('f7467000020000');c.branch('0f84','cleanup')
    c.emit('fb 8b7e68 6a01 6a04 57');c.branch('e8',syms['ProbeForRead'])
    c.emit('813ff00fc70e');c.branch('0f84','operand_esi')
    c.emit('813ff00fc70f');c.branch('0f84','operand_edi')
    c.emit('813ff00fc74d');c.branch('0f85','cleanup')
    c.emit('6a01 6a05 57');c.branch('e8',syms['ProbeForRead'])
    c.emit('807f0400');c.branch('0f85','cleanup')
    c.emit('c745d005000000 8b7e60');c.branch('e9','admit')
    c.label('operand_esi');c.emit('c745d004000000 8b7e58');c.branch('e9','admit')
    c.label('operand_edi');c.emit('c745d004000000 8b7e54')
    c.label('admit');c.emit('f7c707000000');c.branch('0f85','cleanup')
    c.emit('81ff00000100');c.branch('0f82','cleanup')
    c.address(syms['MmUserProbeAddress']);c.emit('8b00 83e808 39c7');c.branch('0f87','cleanup')
    c.emit('897dcc c745c801000000')
    c.label('allocate');c.emit('8b7dcc 6a00 6a00 6a00 6a08 57');c.branch('e8',syms['IoAllocateMdl'])
    c.emit('8945e4 85c0');c.branch('0f84','cleanup')
    c.emit('6a02 ff75c8 50');c.branch('e8',syms['MmProbeAndLockPages'])
    c.emit('c745e001000000 8b45e4 66f740060008');c.branch('0f85','cleanup') # MDL_IO_SPACE
    c.emit('66f740060200');c.branch('0f84','cleanup') # require MDL_PAGES_LOCKED
    c.emit('6a10 6a00 6a00 6a01 6a00 ff75e4');c.branch('e8',syms['MmMapLockedPagesSpecifyCache'])
    c.emit('8945dc 8945c4 85c0');c.branch('0f84','cleanup')
    c.label('commit');c.emit('fa 8b7dc4 8b75d8 8b4644 8b563c 8b5e5c 8b4e40')
    c.branch('e8','atomic')
    c.emit('894644 89563c 9c59 83e140 836670bf 094e70 8b45d0 014668 c745d401000000')
    c.branch('e9','cleanup')
    c.label('exception');c.emit('8b65e8')
    c.label('cleanup');c.emit('c745fcffffffff 837de400');c.branch('0f84','done')
    c.emit('fb 837ddc00');c.branch('0f84','unlock')
    c.emit('ff75e4 ff75dc');c.branch('e8',syms['MmUnmapLockedPages'])
    c.label('unlock');c.emit('837de000');c.branch('0f84','free')
    c.emit('ff75e4');c.branch('e8',syms['MmUnlockPages'])
    c.label('free');c.emit('ff75e4');c.branch('e8',syms['IoFreeMdl'])
    c.label('done');c.emit('fa 8b45f0 64a300000000 8b45d4 8b65e8 5f5e5b c9 c20400')
    c.label('kernel')
    c.emit('8b7e68');c.address(0);c.emit('29c7')
    for site,raw in kernel_sites.items():
        c.emit('81ff');c.data.extend(struct.pack('<I',site));c.branch('0f84','kernel_'+forms[raw])
    c.branch('e9','cleanup')
    for operand,offset,length in [('esi',0x58,4),('edi',0x54,4),('ebp',0x60,5)]:
        c.label('kernel_'+operand);c.emit(f'c745d0{length:02x}000000 8b7e{offset:02x}')
        c.branch('e9','kernel_pointer')
    c.label('kernel_pointer');c.emit('f7c707000000');c.branch('0f85','cleanup')
    c.emit('81ff00000080');c.branch('0f82','cleanup')
    c.emit('81fff8ffffff');c.branch('0f87','cleanup')
    c.emit('897dcc c745c800000000')
    # Exact non-PAE self-map, one aligned 8-byte operand within a single page.
    c.emit('89f8 c1e814 25fc0f0000 05000030c0 8b00 a901000000');c.branch('0f84','kernel_slow')
    c.emit('a980000000');c.branch('0f85','cleanup')
    c.emit('89f8 c1e80a 25fcff3f00 05000000c0 8b00 a918000000');c.branch('0f85','cleanup')
    c.emit('83e003 83f803');c.branch('0f85','kernel_slow')
    c.emit('897dc4');c.branch('e9','commit')
    c.label('kernel_slow');c.emit('64803d2400000000');c.branch('0f85','cleanup')
    c.emit('f7467000020000');c.branch('0f84','cleanup')
    c.emit('fb');c.branch('e9','allocate')
    c.label('filter');c.emit('b801000000c3')
    c.label('atomic');c.data.extend(primitive.build()[0])
    code=c.finish()
    detour=b'\xe9'+struct.pack('<i',CODE_RVA-HOOK-5)+b'\x90'
    return code,{'code_rva':CODE_RVA,'hook_rva':HOOK,'hook_original':ORIGINAL.hex(),
        'hook_detour':detour.hex(),'native_exit_rva':EXIT,'labels':c.labels,'symbols':syms,
        'trap_offsets':expected,'kernel_sha256':vs.KERNEL_SHA,'bridge_sha256':sha256(code),
        'native_entry_rva':syms['KiTrap06'],'fallback_rva':HOOK+6,
        'kernel_sites':{hex(k):{'bytes':v.hex(),'operand':forms[v],'length':len(v)} for k,v in kernel_sites.items()}}


def main():
    code,record=build();CANDIDATES.mkdir(exist_ok=True)
    (CANDIDATES/'vista-cx8-user-bridge.experimental.bin').write_bytes(code)
    write_json('etapa3-puente-cx8.json',{'generated_utc':utc_now(),'status':'isolated_candidate',
        **record,'code_bytes':len(code),'kernel_pe_modified':False,
        'packaged_as_bootable_kernel':False,'memory_apis_native_execution_validated':False,
        'contract':'UP, non-PAE flat aligned ordinary RAM; resident kernel fast path or PASSIVE/IF/MDL admission',
        'limitations':['Early CPU admission before this #UD handler is active is not handled.',
            'NMI/SMI/DMA exclusion remains an external consumer/platform requirement.',
            'MMIO rejection checks MDL_IO_SPACE; not a proof for every possible driver mapping.',
            'Resident kernel PTE flags reject PWT/PCD/large pages; ordinary-RAM ownership still needs consumer audit.',
            'Fault/cleanup and native trap-path tests are required before integration.']})
    print(json.dumps({'bridge_bytes':len(code),'sha256':sha256(code)}))


if __name__=='__main__':main()
