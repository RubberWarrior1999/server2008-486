"""Windows 7-specific UP/non-PAE CX8 trap worker, ported from Vista.

User memory uses native SEH3 and an MDL; resident kernel memory uses guarded
non-PAE self-map checks. Real MM, NMI/SMI/DMA behavior remains unvalidated.
"""
from common import *
import cx8_primitive_v2 as primitive
import pefile

CODE_RVA=0x404000
HOOK=0x3757a
EXIT=0x36288
ORIGINAL=bytes.fromhex('8b5d60 8b7d68')

def build(rva=None,user_alignment=8):
    global CODE_RVA
    if rva is not None: CODE_RVA=rva
    raw=pinned('ntoskrnl.exe');source_hash=sha(raw);pe=pefile.PE(data=raw)
    symbols=json.loads((REPORTS/'symbols-ntoskrnl.exe.json').read_text())
    assert symbols['source_sha256']==sha(raw)
    names=['KiTrap06','KiExceptionExit','KeNumberProcessors','_except_handler3',
        'ProbeForRead','IoAllocateMdl','MmProbeAndLockPages','MmMapLockedPagesSpecifyCache',
        'MmUnmapLockedPages','MmUnlockPages','IoFreeMdl','MmUserProbeAddress','RtlUnwind']
    syms={n:symbols['symbols'][n]['rva'] for n in names}
    assert syms['KiTrap06']==0x370ac and syms['KiExceptionExit']==EXIT
    expected={'Eax':0x44,'Edx':0x3c,'Ecx':0x40,'Ebx':0x5c,'Edi':0x54,'Esi':0x58,
        'Ebp':0x60,'Eip':0x68,'SegCs':0x6c,'EFlags':0x70,'HardwareSegSs':0x78,'SegDs':0x38}
    assert all(symbols['types']['_KTRAP_FRAME']['members'][n]['offset']==o for n,o in expected.items())
    assert symbols['types']['_KTRAP_FRAME']['bytes']==0x8c
    assert symbols['types']['_MDL']['bytes']==28
    assert symbols['types']['_MDL']['members']['MdlFlags']['offset']==6
    assert symbols['types']['_MDL']['members']['ByteOffset']['offset']==24
    assert symbols['types']['_KPCR']['members']['Irql']['offset']==0x24
    assert pe.get_data(HOOK,6)==ORIGINAL
    audit=json.loads((REPORTS/'isa-audit.json').read_text())['components']['ntoskrnl.exe']
    assert audit['source_sha256']==sha(raw)
    kernel_sites={s['rva']:bytes.fromhex(s['bytes']) for s in audit['sites'] if s['category']=='cmpxchg8b'}
    forms={bytes.fromhex('f00fc70e'):'esi',bytes.fromhex('f00fc70f'):'edi',bytes.fromhex('f00fc74d00'):'ebp'}
    assert len(kernel_sites)==66 and all(v in forms for v in kernel_sites.values())
    assert all(pe.get_data(s,len(v))==v for s,v in kernel_sites.items())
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
    assert user_alignment in [4,8]
    c.label('admit');c.emit('f7c7'+struct.pack('<I',user_alignment-1).hex());c.branch('0f85','cleanup')
    if user_alignment==4:
        # Experimental opt-in: a four-byte operand remains MDL pinned and UP.
        # Do not handle an eight-byte-misaligned operand with user AC set.
        c.emit('f7c704000000');c.branch('0f84','user_alignment_admitted')
        c.emit('f7467000000400');c.branch('0f85','cleanup')
        c.label('user_alignment_admitted')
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
    c.label('kernel_pointer');c.emit('f7c703000000');c.branch('0f85','cleanup')
    c.emit('89f8 25ff0f0000 3df80f0000');c.branch('0f87','cleanup')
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
        'trap_offsets':expected,'kernel_sha256':source_hash,'bridge_sha256':sha256(code),
        'native_entry_rva':syms['KiTrap06'],'fallback_rva':HOOK+6,
        'kernel_sites':{hex(k):{'bytes':v.hex(),'operand':forms[v],'length':len(v)} for k,v in kernel_sites.items()}}

